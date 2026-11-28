package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
	"time"
)

func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c := New(server.URL + "/")
	c.RetryWait = time.Millisecond
	return c
}

func TestMaliciousKeepsOnlyMaliciousPackageRecords(t *testing.T) {
	requests := 0
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		var body struct {
			Queries []struct {
				Package   struct{ Name, Ecosystem string }
				PageToken string `json:"page_token"`
			}
		}
		if r.URL.Path != "/v1/querybatch" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if len(body.Queries) > batchSize {
			t.Errorf("%d queries in one request, OSV accepts %d", len(body.Queries), batchSize)
		}
		var results []map[string]any
		for _, q := range body.Queries {
			result := map[string]any{}
			switch {
			case q.Package.Name == "pkg-7":
				result["vulns"] = []map[string]string{
					{"id": "GHSA-aaaa-bbbb-cccc", "modified": "2025-01-01T00:00:00Z"},
					{"id": "MAL-2026-7", "modified": "2026-02-03T04:05:06.5Z"},
				}
			// A long list is answered in pages.
			case q.Package.Name == "pkg-1500" && q.PageToken == "":
				result["vulns"] = []map[string]string{{"id": "MAL-2026-2", "modified": "2026-01-01T00:00:00Z"}}
				result["next_page_token"] = "more"
			case q.Package.Name == "pkg-1500" && q.PageToken == "more":
				result["vulns"] = []map[string]string{{"id": "MAL-2026-1", "modified": "2026-01-01T00:00:00Z"}}
			}
			results = append(results, result)
		}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})

	names := make([]string, 2001)
	for i := range names {
		names[i] = fmt.Sprintf("pkg-%d", i)
	}
	found, err := c.Malicious(context.Background(), names)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for name, refs := range found {
		for _, ref := range refs {
			got = append(got, name+" "+ref.ID)
		}
	}
	sort.Strings(got)
	want := []string{"pkg-1500 MAL-2026-1", "pkg-1500 MAL-2026-2", "pkg-7 MAL-2026-7"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if want := time.Date(2026, 2, 3, 4, 5, 6, 500_000_000, time.UTC); !found["pkg-7"][0].Modified.Equal(want) {
		t.Errorf("modified = %v", found["pkg-7"][0].Modified)
	}
	// 2001 names need three requests; the second page rides along in the
	// last one.
	if requests != 3 {
		t.Errorf("made %d requests, want 3", requests)
	}
}

func TestRecordRetriesTemporaryFailures(t *testing.T) {
	calls := 0
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{"id":"MAL-2026-7","summary":"Malicious code in pkg-7 (npm)","modified":"2026-02-03T04:05:06Z",
			"affected":[{"package":{"name":"pkg-7","ecosystem":"npm"},"versions":["1.0.1"],
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}],
			"database_specific":{"iocs":{"domains":["bad.invalid"]}}}`)
	})
	record, err := c.Record(context.Background(), "MAL-2026-7")
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || record.ID != "MAL-2026-7" || !record.Affected[0].WholePackage() ||
		record.Database.IOCs.Domains[0] != "bad.invalid" {
		t.Errorf("calls = %d, record = %+v", calls, record)
	}
}

func TestRecordDoesNotRetryAPermanentFailure(t *testing.T) {
	calls := 0
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Error(w, `{"code":5,"message":"Vulnerability not found"}`, http.StatusNotFound)
	})
	if _, err := c.Record(context.Background(), "MAL-0000-1"); err == nil || calls != 1 {
		t.Errorf("err = %v after %d calls", err, calls)
	}
}

func TestWholePackage(t *testing.T) {
	for _, tt := range []struct {
		events []Event
		want   bool
	}{
		{[]Event{{Introduced: "0"}}, true},
		{[]Event{{Introduced: "0"}, {Fixed: "1.2.0"}}, false},
		{[]Event{{Introduced: "0"}, {LastAffected: "1.2.0"}}, false},
		{[]Event{{Introduced: "1.0.0"}}, false},
		{nil, false},
	} {
		a := Affected{Ranges: []Range{{Type: "SEMVER", Events: tt.events}}}
		if got := a.WholePackage(); got != tt.want {
			t.Errorf("WholePackage(%+v) = %v", tt.events, got)
		}
	}
}

func TestRecordsReadsEveryPage(t *testing.T) {
	var asked []string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Package   struct{ Name, Ecosystem string }
			PageToken string `json:"page_token"`
		}
		if r.URL.Path != "/v1/query" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		asked = append(asked, body.Package.Ecosystem+" "+body.Package.Name+" "+body.PageToken)
		if body.PageToken == "" {
			fmt.Fprint(w, `{"vulns":[{"id":"MAL-2026-9","affected":[{"package":{"name":"pkg","ecosystem":"npm"},"versions":["1.0.0"]}]}],"next_page_token":"two"}`)
			return
		}
		fmt.Fprint(w, `{"vulns":[
			{"id":"GHSA-aaaa-bbbb-cccc","database_specific":{"cwe_ids":["CWE-79","CWE-506"]}},
			{"id":"GHSA-dddd-eeee-ffff","database_specific":{"cwe_ids":["CWE-79"]}}]}`)
	})
	records, err := c.Records(context.Background(), "npm", "pkg")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, []string{"npm pkg ", "npm pkg two"}) {
		t.Errorf("asked %q", asked)
	}
	var got []string
	for _, r := range records {
		got = append(got, fmt.Sprintf("%s %v", r.ID, r.Malicious()))
	}
	want := []string{"GHSA-aaaa-bbbb-cccc true", "GHSA-dddd-eeee-ffff false", "MAL-2026-9 true"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("records = %q, want %q", got, want)
	}
}

func TestRecordThatIsNotThere(t *testing.T) {
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"code":5,"message":"Vulnerability not found"}`, http.StatusNotFound)
	})
	if _, err := c.Record(context.Background(), "MAL-2026-0"); !errors.Is(err, ErrNoRecord) {
		t.Errorf("err = %v, want ErrNoRecord", err)
	}
}
