package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	feedData     = "../../testdata/feed"
	expectedFeed = "../../testdata/expected-feed-report.txt"
)

// fakeFeed stands in for OSV and the npm registry, serving the made-up
// records in testdata/feed.
type fakeFeed struct {
	t      *testing.T
	server *httptest.Server

	mu      sync.Mutex
	records map[string]map[string]any // by record ID
	asked   []string                  // every package name OSV was asked about
	fetched []string                  // every record that was fetched
	broken  bool                      // answer every OSV question with an error
	failed  int                       // how many questions were answered that way
	missing string                    // a record that is listed but cannot be fetched
}

func newFakeFeed(t *testing.T) *fakeFeed {
	t.Helper()
	f := &fakeFeed{t: t, records: map[string]map[string]any{}}
	files, err := filepath.Glob(filepath.Join(feedData, "osv", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no records in %s: %v", feedData, err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var record map[string]any
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		f.records[record["id"].(string)] = record
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /osv/v1/querybatch", f.query)
	mux.HandleFunc("GET /osv/v1/vulns/{id}", f.record)
	mux.HandleFunc("GET /registry/{name}", func(w http.ResponseWriter, r *http.Request) {
		data, err := os.ReadFile(filepath.Join(feedData, "registry", r.PathValue("name")+".json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeFeed) query(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken {
		f.failed++
		http.Error(w, "the database is resting", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		Queries []struct {
			Package struct{ Name, Ecosystem string }
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	type ref struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	}
	type result struct {
		Vulns []ref `json:"vulns,omitempty"`
	}
	results := make([]result, len(body.Queries))
	for i, q := range body.Queries {
		if q.Package.Ecosystem != "npm" {
			f.t.Errorf("asked about ecosystem %q", q.Package.Ecosystem)
		}
		f.asked = append(f.asked, q.Package.Name)
		// A record of an honest bug, which the feed must leave alone.
		if q.Package.Name == "web-kit" {
			results[i].Vulns = append(results[i].Vulns, ref{"GHSA-made-up-0001", "2025-01-01T00:00:00Z"})
		}
		for id, record := range f.records {
			for _, affected := range record["affected"].([]any) {
				name := affected.(map[string]any)["package"].(map[string]any)["name"]
				if name == q.Package.Name {
					results[i].Vulns = append(results[i].Vulns, ref{id, record["modified"].(string)})
				}
			}
		}
	}
	json.NewEncoder(w).Encode(map[string]any{"results": results})
}

func (f *fakeFeed) record(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := r.PathValue("id")
	record, ok := f.records[id]
	if !ok || id == f.missing {
		http.Error(w, `{"code":5,"message":"Vulnerability not found"}`, http.StatusNotFound)
		return
	}
	f.fetched = append(f.fetched, id)
	json.NewEncoder(w).Encode(record)
}

// add publishes one more made-up record.
func (f *fakeFeed) add(id, name, modified string, versions ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[id] = map[string]any{
		"id": id, "summary": "Malicious code in " + name + " (npm)", "modified": modified,
		"affected": []any{map[string]any{
			"package":  map[string]any{"name": name, "ecosystem": "npm"},
			"versions": versions,
		}},
	}
}

func (f *fakeFeed) take() (asked, fetched []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	asked, fetched = f.asked, f.fetched
	f.asked, f.fetched = nil, nil
	sort.Strings(asked)
	sort.Strings(fetched)
	return asked, fetched
}

// feed runs "mad-act feed" against the fake servers and the planted
// organisation.
func (f *fakeFeed) feed(t *testing.T, wantStatus int, state string, extra ...string) (stdout, stderr string) {
	t.Helper()
	args := []string{"feed", "--state", state, "--incident", incidents,
		"--osv-url", f.server.URL + "/osv", "--registry-url", f.server.URL + "/registry"}
	return mustRun(t, wantStatus, append(append(args, extra...), org)...)
}

// The planted organisation, checked against the two made-up incident files
// and the made-up feed, must produce exactly the report in
// testdata/expected-feed-report.txt. Run "go test ./cmd/mad-act -update"
// after an intended change, and read the difference before committing.
func TestFeedReportForPlantedOrganisation(t *testing.T) {
	f := newFakeFeed(t)
	state := t.TempDir()
	out, _ := f.feed(t, 1, state)
	if *update {
		if err := os.WriteFile(expectedFeed, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		want, err := os.ReadFile(expectedFeed)
		if err != nil {
			t.Fatal(err)
		}
		if out != string(want) {
			t.Errorf("report differs from %s\n--- got ---\n%s", expectedFeed, out)
		}
	}

	asked, fetched := f.take()
	for _, name := range []string{"fast-cache", "markdown-thing", "some-linter", "tiny-queue", "web-kit"} {
		if !contains(asked, name) {
			t.Errorf("OSV was not asked about %s; it was asked about %v", name, asked)
		}
	}
	if want := "MAL-0000-101 MAL-0000-102 MAL-0000-103 MAL-0000-104 MAL-0000-105"; strings.Join(fetched, " ") != want {
		t.Errorf("fetched %v, want %s", fetched, want)
	}

	// Each converted record is a valid incident file that "check" accepts.
	saved := filepath.Join(state, "incidents")
	validated, _ := mustRun(t, 0, "validate", saved)
	for _, id := range []string{"mal-0000-101", "mal-0000-102", "mal-0000-103", "mal-0000-104"} {
		if !strings.Contains(validated, "ok  "+id) {
			t.Errorf("%s was not saved as a valid incident file:\n%s", id, validated)
		}
	}
	if strings.Contains(validated, "mal-0000-105") {
		t.Error("a record with no usable version must not become an incident file")
	}
	file, err := os.ReadFile(filepath.Join(saved, "mal-0000-102.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"start: 2026-05-02T08:10:00Z", // the registry's publish time of 2.4.0
		"target: unknown",
		"queue-stats.invalid",
		"https://osv.dev/vulnerability/MAL-0000-102",
		"summary: tiny-queue 2.4.0 was published from a stolen maintainer account. Made up for the tests.\n",
	} {
		if !strings.Contains(string(file), want) {
			t.Errorf("mal-0000-102.yaml lacks %q:\n%s", want, file)
		}
	}
	whole, err := os.ReadFile(filepath.Join(saved, "mal-0000-103.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The placeholder npm left behind is not a poisoned version, and the
	// time it was published is when the package came down.
	if strings.Contains(string(whole), "0.0.1-security") || !strings.Contains(string(whole), "all_versions: true") ||
		!strings.Contains(string(whole), "end: 2026-04-03T16:45:00Z") {
		t.Errorf("mal-0000-103.yaml:\n%s", whole)
	}
}

func TestFeedSecondRunReportsOnlyWhatIsNew(t *testing.T) {
	f := newFakeFeed(t)
	state := t.TempDir()
	f.feed(t, 1, state)
	f.take()

	// Nothing changed: no record is fetched again, and --new stays quiet.
	out, _ := f.feed(t, 0, state, "--new")
	if _, fetched := f.take(); len(fetched) != 0 {
		t.Errorf("unchanged records were fetched again: %v", fetched)
	}
	if out != "" {
		t.Errorf("a run with nothing new should print nothing:\n%s", out)
	}
	// Without --new the full report is repeated and still fails the check.
	out, _ = f.feed(t, 1, state)
	if !strings.Contains(out, "Nothing new since the last run") || !strings.Contains(out, "LISTED    checkout-api\n") {
		t.Errorf("unexpected full report:\n%s", out)
	}

	// A new record names the web-kit version two lockfiles hold.
	f.add("MAL-0000-106", "web-kit", "2026-06-01T00:00:00Z", "2.3.0")
	out, _ = f.feed(t, 1, state, "--new")
	if _, fetched := f.take(); strings.Join(fetched, " ") != "MAL-0000-106" {
		t.Errorf("fetched %v, want only the new record", fetched)
	}
	for _, want := range []string{
		"1 incident (mal-0000-106); 4 projects newly",
		"Checked 14 projects against 6 known incidents",
		"Only what the last run did not report is shown.",
		"POSSIBLE  mobile-backend  (new since the last run)",
		"LISTED    checkout-api  (new since the last run)",
		"LISTED    data-pipeline  (new since the last run)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "mal-0000-102") || strings.Contains(out, "admin-portal") {
		t.Errorf("--new repeated something the last run reported:\n%s", out)
	}

	// Once reported, it is not new any more.
	f.feed(t, 0, state, "--new")

	// A record that changes is read again. This one now names a version
	// nobody uses, so its findings go away.
	f.add("MAL-0000-106", "web-kit", "2026-06-02T00:00:00Z", "9.9.9")
	out, _ = f.feed(t, 1, state)
	if _, fetched := f.take(); strings.Join(fetched, " ") != "MAL-0000-106" {
		t.Errorf("fetched %v, want the changed record", fetched)
	}
	if !strings.Contains(out, "mal-0000-106       3 unknown, 11 clear") {
		t.Errorf("no project should be listed for the corrected record:\n%s", out)
	}
	// If the record is corrected back, the finding is new again.
	f.add("MAL-0000-106", "web-kit", "2026-06-03T00:00:00Z", "2.3.0")
	out, _ = f.feed(t, 1, state, "--new")
	if !strings.Contains(out, "LISTED    data-pipeline  (new since the last run)") {
		t.Errorf("a finding that came back should be reported as new:\n%s", out)
	}
}

func TestFeedJSON(t *testing.T) {
	f := newFakeFeed(t)
	out, _ := f.feed(t, 1, t.TempDir(), "--json")
	var got struct {
		Feed struct {
			Asked   int `json:"package_names_asked"`
			Records int `json:"records"`
			Covered []struct {
				Record string `json:"record"`
				By     string `json:"covered_by"`
			} `json:"already_covered"`
			Skipped []struct {
				Record string `json:"record"`
			} `json:"not_converted"`
		} `json:"feed"`
		Incidents []struct {
			Incident struct {
				ID string `json:"id"`
			} `json:"incident"`
			Secrets []struct {
				Name string `json:"name"`
				Kind string `json:"kind"`
				Rank int    `json:"rank"`
			} `json:"secrets_to_replace"`
			Results []struct {
				Project string   `json:"project"`
				Verdict string   `json:"verdict"`
				Advice  []string `json:"advice"`
			} `json:"results"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if got.Feed.Records != 5 || len(got.Feed.Covered) != 1 || got.Feed.Covered[0].By != "2026-fast-cache" ||
		len(got.Feed.Skipped) != 1 || got.Feed.Skipped[0].Record != "MAL-0000-105" {
		t.Errorf("feed summary = %+v", got.Feed)
	}
	if len(got.Incidents) != 5 {
		t.Fatalf("got %d incidents, want the 2 incident files and 3 from the feed", len(got.Incidents))
	}
	fastCache := got.Incidents[0]
	if fastCache.Incident.ID != "2026-fast-cache" || len(fastCache.Secrets) == 0 ||
		fastCache.Secrets[0].Name != "AWS_DEPLOY_KEY" || fastCache.Secrets[0].Kind != "cloud account" {
		t.Errorf("the first secret to replace = %+v", fastCache.Secrets)
	}
	if first := fastCache.Results[0]; first.Project != "admin-portal" || len(first.Advice) == 0 {
		t.Errorf("admin-portal should come with advice: %+v", first)
	}
}

func TestFeedOffline(t *testing.T) {
	f := newFakeFeed(t)
	state := t.TempDir()
	online, _ := f.feed(t, 1, state)
	f.take()

	offline, _ := f.feed(t, 1, state, "--offline")
	if asked, fetched := f.take(); len(asked)+len(fetched) != 0 {
		t.Errorf("--offline contacted the feed: asked %v, fetched %v", asked, fetched)
	}
	if !strings.Contains(offline, "Offline: used the incident files saved") {
		t.Errorf("the report should say it ran offline:\n%s", offline)
	}
	// Apart from the opening lines, the answer is the same.
	_, wantBody, _ := strings.Cut(online, "\nChecked ")
	_, gotBody, _ := strings.Cut(offline, "\nChecked ")
	if gotBody != wantBody {
		t.Errorf("offline report differs:\n%s", offline)
	}

	// With nothing saved, only the incident files are checked.
	out, _ := f.feed(t, 1, t.TempDir(), "--offline")
	if !strings.Contains(out, "0 saved records name") || !strings.Contains(out, "against 2 known incidents") {
		t.Errorf("unexpected report:\n%s", out)
	}
}

func TestFeedExcludeKeepsNamesPrivate(t *testing.T) {
	f := newFakeFeed(t)
	out, _ := f.feed(t, 1, t.TempDir(), "--exclude", "tiny-*", "--exclude", "@planted/*")
	asked, _ := f.take()
	for _, name := range asked {
		if strings.HasPrefix(name, "tiny-") || strings.HasPrefix(name, "@planted/") {
			t.Errorf("%s was sent although it is excluded", name)
		}
	}
	if !contains(asked, "web-kit") || strings.Contains(out, "mal-0000-102") {
		t.Errorf("asked %v\n%s", asked, out)
	}
	// The report says so, because a name that was not sent was not checked.
	if !strings.Contains(out, "1 name was held back by --exclude") || !strings.Contains(out, "1 package name held back by --exclude.") {
		t.Errorf("the report should count the names it held back:\n%s", out)
	}
	_, stderr := f.feed(t, 2, t.TempDir(), "--exclude", "[")
	if !strings.Contains(stderr, "not a valid pattern") {
		t.Errorf("stderr = %q", stderr)
	}
}

// A feed that cannot be read must fail the run. A clean report would say the
// projects are fine when nothing was checked.
func TestFeedFailureIsNotAPass(t *testing.T) {
	osvRetryWait = time.Millisecond
	t.Cleanup(func() { osvRetryWait = 0 })

	f := newFakeFeed(t)
	f.broken = true
	state := t.TempDir()
	out, stderr := f.feed(t, 2, state)
	if out != "" || !strings.Contains(stderr, "asking OSV") || !strings.Contains(stderr, "503") {
		t.Errorf("stdout %q, stderr %q", out, stderr)
	}
	if f.failed != 3 {
		t.Errorf("OSV should be tried three times, was tried %d times", f.failed)
	}
	if _, err := os.Stat(filepath.Join(state, "state.json")); err == nil {
		t.Error("a failed run must not be remembered as a run")
	}

	// One record that cannot be fetched fails the run as well.
	f.broken, f.missing = false, "MAL-0000-102"
	_, stderr = f.feed(t, 2, state)
	if !strings.Contains(stderr, "reading MAL-0000-102 from OSV") {
		t.Errorf("stderr = %q", stderr)
	}
}

// A saved feed incident can be copied, filled in by hand and passed with
// --incident. The copy then stands in for the record.
func TestFeedEditedCopyReplacesTheRecord(t *testing.T) {
	f := newFakeFeed(t)
	state := t.TempDir()
	f.feed(t, 1, state)

	saved, err := os.ReadFile(filepath.Join(state, "incidents", "mal-0000-102.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.NewReplacer(
		"target: unknown", "target: build-secrets",
		"versions: [2.4.0]", "versions: [2.4.0, 2.4.1]\n    starts_from: install-script",
	).Replace(string(saved))
	copyPath := filepath.Join(t.TempDir(), "tiny-queue.yaml")
	if err := os.WriteFile(copyPath, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}

	out, _ := f.feed(t, 1, state, "--incident", copyPath)
	for _, want := range []string{
		"2 are already covered by an incident file", "(mal-0000-102)",
		"Poisoned: tiny-queue 2.4.0, 2.4.1",
		"It starts from an install script",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "Incident mal-0000-102:") != 1 {
		t.Errorf("the incident should appear once:\n%s", out)
	}
}

func TestFeedFlagErrors(t *testing.T) {
	mustRun(t, 2, "feed", "--no-such-option")
	_, stderr := mustRun(t, 2, "feed", "--state", t.TempDir(), "--offline", filepath.Join(org, "does-not-exist"))
	if !strings.Contains(stderr, "does-not-exist") {
		t.Errorf("stderr = %q", stderr)
	}
}

func contains(list []string, item string) bool {
	for _, have := range list {
		if have == item {
			return true
		}
	}
	return false
}
