package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
)

const (
	newData     = "../../testdata/new"
	expectedNew = "../../testdata/expected-new-incident.yaml"
)

// fakeRecord stands in for OSV and the npm registry, serving the made-up
// public record in testdata/new. It returns the two addresses and the list
// of what was asked.
func fakeRecord(t *testing.T) (osvURL, registryURL string, asked *[]string) {
	t.Helper()
	records := map[string]map[string]any{}
	files, err := filepath.Glob(filepath.Join(newData, "osv", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no records in %s: %v", newData, err)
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
		records[record["id"].(string)] = record
	}

	asked = new([]string)
	// The command asks for several things at once.
	var mu sync.Mutex
	note := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		*asked = append(*asked, what)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /osv/v1/query", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Package struct{ Name, Ecosystem string }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		note("osv " + body.Package.Ecosystem + " " + body.Package.Name)
		var found []map[string]any
		for _, record := range records {
			for _, affected := range record["affected"].([]any) {
				pkg := affected.(map[string]any)["package"].(map[string]any)
				if pkg["name"] == body.Package.Name && pkg["ecosystem"] == body.Package.Ecosystem {
					found = append(found, record)
					break
				}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"vulns": found})
	})
	mux.HandleFunc("GET /osv/v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		note("osv " + r.PathValue("id"))
		record, ok := records[r.PathValue("id")]
		if !ok {
			http.Error(w, `{"code":5,"message":"Vulnerability not found"}`, http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(record)
	})
	mux.HandleFunc("GET /registry/{name}", func(w http.ResponseWriter, r *http.Request) {
		note("registry " + r.PathValue("name"))
		data, err := os.ReadFile(filepath.Join(newData, "registry", r.PathValue("name")+".json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL + "/osv", server.URL + "/registry", asked
}

func newArgs(t *testing.T, args ...string) []string {
	t.Helper()
	osvURL, registryURL, _ := fakeRecord(t)
	fixToday(t)
	return append([]string{"new", "--osv-url", osvURL, "--registry-url", registryURL}, args...)
}

func fixToday(t *testing.T) {
	t.Helper()
	old := today
	today = func() time.Time { return time.Date(2026, 1, 13, 8, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { today = old })
}

// The made-up public record must produce exactly the file in
// testdata/expected-new-incident.yaml.
func TestNewIncidentFromThePublicRecord(t *testing.T) {
	out, stderr := mustRun(t, 0, newArgs(t, "fast-cache@6.0.0", "acme/release-step@v2")...)
	if *update {
		if err := os.WriteFile(expectedNew, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expectedNew)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("file differs from %s\n--- got ---\n%s", expectedNew, out)
	}
	for _, note := range []string{
		"MAL-0000-202 also names the package fast-cache-cli",
		"ordinary bug reports that cover fast-cache 6.0.0: GHSA-0000-made-up02",
		"STILL ON THE REGISTRY: a poisoned version of fast-cache-cli can be installed today",
	} {
		if !strings.Contains(stderr, note) {
			t.Errorf("stderr should say %q:\n%s", note, stderr)
		}
	}

	inc, err := incident.Parse([]byte(out))
	if err != nil {
		t.Fatalf("the file does not read back: %v", err)
	}
	// A script in the registry's answer holds a line break followed by
	// "id: not-a-field". It must stay inside its comment.
	if inc.ID != "2026-01-fast-cache" {
		t.Errorf("id = %q", inc.ID)
	}
	// The honest bug that shares an alias with the attack names every
	// version from 5.0.0 on. None of that may reach the file.
	if inc.IsBad("fast-cache", "5.2.0") || inc.IsBad("fast-cache", "6.0.1") || !inc.IsBad("fast-cache", "6.0.0") {
		t.Errorf("fast-cache versions are wrong: %+v", inc.Packages)
	}
	// The run of versions "1.4.0 up to 1.4.2" becomes the versions the
	// registry lists inside it.
	if !inc.IsBad("fast-cache-cli", "1.4.0") || !inc.IsBad("fast-cache-cli", "1.4.1") || inc.IsBad("fast-cache-cli", "1.3.9") ||
		len(inc.Packages) != 2 || len(inc.Packages[1].Ranges) != 0 {
		t.Errorf("fast-cache-cli versions are wrong: %+v", inc.Packages)
	}
}

// A file started from the public record must find the same projects as the
// file that was written by hand for the same made-up attack.
func TestNewIncidentFindsWhatTheHandWrittenOneFinds(t *testing.T) {
	file := filepath.Join(t.TempDir(), "started.yaml")
	_, stderr := mustRun(t, 0, newArgs(t, "fast-cache@6.0.0", "--out", file)...)
	if !strings.Contains(stderr, "Wrote "+file) {
		t.Errorf("stderr should name the file: %q", stderr)
	}
	mustRun(t, 0, "validate", file)

	verdicts := func(incidentFile string) map[string]string {
		out, _ := mustRun(t, 1, "check", "--json", "--all", "--no-history", "--incident", incidentFile, org)
		var got struct {
			Incidents []struct {
				Results []struct {
					Project string `json:"project"`
					Verdict string `json:"verdict"`
				} `json:"results"`
			} `json:"incidents"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil || len(got.Incidents) != 1 {
			t.Fatalf("unexpected report (%v): %s", err, out)
		}
		byProject := map[string]string{}
		for _, r := range got.Incidents[0].Results {
			byProject[r.Project] = r.Verdict
		}
		return byProject
	}
	started, byHand := verdicts(file), verdicts(filepath.Join(incidents, "2026-fast-cache.yaml"))
	if len(byHand) < 10 {
		t.Fatalf("only %d projects were checked", len(byHand))
	}
	for name, want := range byHand {
		if started[name] != want {
			t.Errorf("%s: %s with the started file, %s with the hand-written one", name, started[name], want)
		}
	}

	// An existing file is never replaced.
	_, stderr = mustRun(t, 2, newArgs(t, "fast-cache@6.0.0", "--out", file)...)
	if !strings.Contains(stderr, "is already there") {
		t.Errorf("stderr should say the file exists: %q", stderr)
	}
}

func TestNewIncidentAsksOnlyAboutWhatWasTyped(t *testing.T) {
	osvURL, registryURL, asked := fakeRecord(t)
	fixToday(t)
	mustRun(t, 0, "new", "--osv-url", osvURL, "--registry-url", registryURL, "GHSA-0000-made-up03")
	if got := strings.Join(*asked, "; "); got != "osv GHSA-0000-made-up03" {
		t.Errorf("asked %q", got)
	}
}

func TestNewIncidentRefusals(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "mad-act new starts an incident file"},
		{[]string{"tiny-queue@2.4.0"}, "Give a link to a report with --source"},
		{[]string{"tiny-queue@2.4.0", "--source", "http://example.com/report"}, "must be an https link"},
		{[]string{"tiny-queue"}, "Say which versions are poisoned"},
		{[]string{"tiny-queue@2.x"}, "is not an exact version"},
		{[]string{"Not A Package@1.0.0"}, "is not the name of an npm package"},
		{[]string{"acme/release-step@1111111"}, "Give all 40 characters"},
		{[]string{"CVE-2026-0001"}, "MAL- and GHSA- IDs"},
		{[]string{"MAL-0000-999"}, "there is no record with that ID"},
		{[]string{"fast-cache@6.0.0", "--target", "servers"}, "--target"},
		{[]string{"fast-cache@6.0.0", "--starts-from", "magic"}, "--starts-from"},
	} {
		_, stderr := mustRun(t, 2, newArgs(t, c.args...)...)
		if !strings.Contains(stderr, c.want) {
			t.Errorf("mad-act new %s: stderr should say %q, got %q", strings.Join(c.args, " "), c.want, stderr)
		}
	}
}

// With no record in OSV, the versions are the ones typed in, and the
// source given is the file's public source.
func TestNewIncidentBeforeAnyRecordExists(t *testing.T) {
	out, stderr := mustRun(t, 0, newArgs(t, "fast-cache@6.0.1", "--source", "https://example.com/first-report",
		"--target", "build-secrets", "--starts-from", "install-script", "--id", "my-id", "--title", "My title")...)
	inc, err := incident.Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	p := inc.Packages[0]
	if inc.ID != "my-id" || inc.Title != "My title" || inc.Target != incident.TargetBuildSecrets ||
		len(inc.Packages) != 1 || p.StartsFrom != incident.StartsFromInstallScript ||
		p.Window.Start == nil || p.Window.Start.Format(time.RFC3339) != "2026-01-12T15:00:00Z" ||
		len(inc.References) != 1 || inc.References[0] != "https://example.com/first-report" {
		t.Errorf("unexpected file:\n%s", out)
	}
	if !strings.Contains(stderr, "No record in OSV calls fast-cache 6.0.1 malicious") {
		t.Errorf("stderr should say no record exists: %q", stderr)
	}
	if !strings.Contains(out, "no OSV record names this yet: what is poisoned is as it was typed in") || !strings.Contains(out, "STILL ON THE REGISTRY on 2026-01-13: 6.0.1 can be installed today") {
		t.Errorf("the comments should say where the file came from and that the version is still there:\n%s", out)
	}
}
