package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/balaji87-z/mad-act/internal/testrepo"
)

const (
	releaseTimes     = "../../testdata/versions/release-times.json"
	expectedVersions = "../../testdata/expected-versions.txt"
	// At this moment tiny-queue 2.4.0 is two days old, and no feed record
	// names it yet.
	asOf = "2026-05-04T12:00:00Z"
)

// fakeRegistry serves the made-up release times in testdata the way the npm
// registry does, and counts the requests.
func fakeRegistry(t *testing.T) (address string, requests *atomic.Int64) {
	t.Helper()
	data, err := os.ReadFile(releaseTimes)
	if err != nil {
		t.Fatal(err)
	}
	var times map[string]map[string]string
	if err := json.Unmarshal(data, &times); err != nil {
		t.Fatal(err)
	}
	requests = new(atomic.Int64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		name, _ := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/"))
		versions, ok := times[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"name": name, "time": versions})
	}))
	t.Cleanup(server.Close)
	return server.URL, requests
}

// shops builds three made-up git checkouts, which testdata cannot hold:
// quick-shop updates within hours of a release, slow-shop months after, and
// new-shop has only its first commit.
func shops(t *testing.T) []string {
	t.Helper()
	base := t.TempDir()
	lock := func(repo *testrepo.Repo, when, message string, versions map[string]string) {
		repo.Write("package-lock.json", testrepo.NPMLock(versions))
		repo.Commit(when, message)
	}

	quick := testrepo.New(t, filepath.Join(base, "quick-shop"))
	quick.Write("package.json", `{"name": "quick-shop"}`)
	lock(quick, "2025-08-01T10:00:00Z", "start", map[string]string{"web-kit": "2.2.0", "tiny-queue": "2.2.0", "fast-cache": "5.2.0"})
	lock(quick, "2025-11-20T17:00:00Z", "update tiny-queue", map[string]string{"web-kit": "2.2.0", "tiny-queue": "2.3.0", "fast-cache": "5.2.0"})
	lock(quick, "2026-04-30T15:00:00Z", "update web-kit, add date-bits", map[string]string{"web-kit": "2.3.0", "tiny-queue": "2.3.0", "fast-cache": "5.2.0", "date-bits": "1.0.0"})
	lock(quick, "2026-05-02T11:10:00Z", "update tiny-queue", map[string]string{"web-kit": "2.3.0", "tiny-queue": "2.4.0", "fast-cache": "5.2.0", "date-bits": "1.0.0"})

	slow := testrepo.New(t, filepath.Join(base, "slow-shop"))
	slow.Write("package.json", `{"name": "slow-shop"}`)
	lock(slow, "2025-06-15T10:00:00Z", "start", map[string]string{"web-kit": "2.1.0", "fast-cache": "4.5.4"})
	lock(slow, "2026-01-15T10:00:00Z", "yearly update", map[string]string{"web-kit": "2.3.0", "fast-cache": "5.2.0"})

	fresh := testrepo.New(t, filepath.Join(base, "new-shop"))
	fresh.Write("package.json", `{"name": "new-shop"}`)
	lock(fresh, "2026-05-01T10:00:00Z", "start", map[string]string{"web-kit": "2.3.0", "@acme/design-kit": "3.1.0"})

	return []string{quick.Root, slow.Root, fresh.Root}
}

// The planted organisation and the three shops must produce exactly the
// report in testdata/expected-versions.txt. Run "go test ./cmd/mad-act
// -update" after an intended change to the output, and read the difference
// before committing.
func TestVersionsReport(t *testing.T) {
	registry, _ := fakeRegistry(t)
	args := append([]string{"versions", "--incident", incidents, "--as-of", asOf, "--registry-url", registry, "--state", t.TempDir(), org}, shops(t)...)
	out, _ := mustRun(t, 1, args...)
	if *update {
		if err := os.WriteFile(expectedVersions, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expectedVersions)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("report differs from %s\n--- got ---\n%s", expectedVersions, out)
	}
}

func TestVersionsExitStatus(t *testing.T) {
	registry, requests := fakeRegistry(t)
	common := []string{"--as-of", asOf, "--registry-url", registry, "--state", t.TempDir()}
	// admin-portal names the poisoned fast-cache, so it is checked against
	// the other incident alone to see what its fresh version does.
	stepOnly := filepath.Join(incidents, "2026-release-step.yaml")
	versions := func(wantStatus int, args ...string) (stdout, stderr string) {
		t.Helper()
		return mustRun(t, wantStatus, append(append([]string{"versions"}, common...), args...)...)
	}

	// Every version is fine.
	out, _ := versions(0, filepath.Join(org, "near-miss"), "--incident", incidents)
	if !strings.Contains(out, "Projects: 1 fine.") {
		t.Errorf("unexpected report:\n%s", out)
	}
	// The release time was kept, so a second run asks for nothing.
	before := requests.Load()
	versions(0, filepath.Join(org, "near-miss"), "--incident", incidents)
	if asked := requests.Load() - before; asked != 0 {
		t.Errorf("the second run asked the registry %d times, want 0", asked)
	}

	// Too fresh fails the check, and a shorter waiting period lets it pass.
	out, _ = versions(1, filepath.Join(org, "admin-portal"), "--incident", stepOnly)
	if !strings.Contains(out, "TOO FRESH  tiny-queue 2.4.0") {
		t.Errorf("unexpected report:\n%s", out)
	}
	versions(0, filepath.Join(org, "admin-portal"), "--incident", stepOnly, "--days", "2")

	// A day stands for its last second: by the end of 2026-05-09 tiny-queue
	// 2.4.0 is seven days old.
	versions(1, filepath.Join(org, "admin-portal"), "--incident", stepOnly, "--as-of", "2026-05-08")
	versions(0, filepath.Join(org, "admin-portal"), "--incident", stepOnly, "--as-of", "2026-05-09")

	_, stderr := versions(2, filepath.Join(org, "near-miss"), "--as-of", "last tuesday")
	if !strings.Contains(stderr, "last tuesday") {
		t.Errorf("stderr should name the bad date: %q", stderr)
	}
	versions(2, filepath.Join(org, "near-miss"), "--days", "0")
	versions(2, filepath.Join(org, "does-not-exist"))
	if out, _ := mustRun(t, 0, "versions", "--help"); out != "" {
		t.Errorf("help goes to stderr, got %q on stdout", out)
	}
}

// A registry that cannot be reached must not look like a clean result.
func TestVersionsWhenTheRegistryIsDown(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	address := server.URL
	server.Close()

	args := []string{"versions", "--incident", incidents, "--as-of", asOf, "--registry-url", address, "--state", t.TempDir()}
	out, stderr := mustRun(t, 2, append(args, filepath.Join(org, "near-miss"))...)
	if !strings.Contains(out, "could not be read from the registry") || !strings.Contains(stderr, "could not be read") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, stderr)
	}
	// A poisoned version is found without the registry.
	out, _ = mustRun(t, 1, append(args, filepath.Join(org, "locked-down"))...)
	if !strings.Contains(out, "POISONED   fast-cache 6.0.0") {
		t.Errorf("unexpected report:\n%s", out)
	}
}

func TestVersionsJSON(t *testing.T) {
	registry, _ := fakeRegistry(t)
	args := append([]string{"versions", "--json", "--incident", incidents, "--as-of", asOf, "--registry-url", registry, "--state", t.TempDir(), org}, shops(t)...)
	out, _ := mustRun(t, 1, args...)
	var got struct {
		AsOf     string  `json:"as_of"`
		WaitDays float64 `json:"waiting_period_days"`
		Projects []struct {
			Project string `json:"project"`
			Label   string `json:"label"`
			Items   []struct {
				Label   string `json:"label"`
				Kind    string `json:"kind"`
				Name    string `json:"name"`
				Version string `json:"version"`
				Taken   string `json:"taken"`
			} `json:"items"`
			History string `json:"history"`
			Pace    *struct {
				Updates int     `json:"updates"`
				Median  float64 `json:"median_hours_after_release"`
				Early   int     `json:"updates_within_waiting_period"`
			} `json:"pace"`
		} `json:"projects"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if got.AsOf != asOf || got.WaitDays != 7 || len(got.Projects) != 17 {
		t.Fatalf("as of %q, waiting %v days, %d projects", got.AsOf, got.WaitDays, len(got.Projects))
	}
	// Projects come worst first, then by name.
	if first := got.Projects[0]; first.Project != "admin-portal" || first.Label != "POISONED" || first.History != "none" || first.Pace != nil {
		t.Errorf("first project = %+v", first)
	}
	for _, p := range got.Projects {
		if p.Project != "quick-shop" {
			continue
		}
		if p.Label != "TOO FRESH" || p.History != "read" || p.Pace == nil || p.Pace.Updates != 3 || p.Pace.Median != 3 || p.Pace.Early != 2 {
			t.Errorf("quick-shop = %+v, pace %+v", p, p.Pace)
		}
		if len(p.Items) != 2 || p.Items[1].Name != "tiny-queue" || p.Items[1].Taken != "2026-05-02T11:10:00Z" {
			t.Errorf("quick-shop items = %+v", p.Items)
		}
		return
	}
	t.Error("quick-shop is missing")
}

// What "mad-act feed" saved is used without asking the feed again: the
// version that was only too fresh becomes poisoned once a record names it.
func TestVersionsUseTheIncidentsTheFeedSaved(t *testing.T) {
	registry, _ := fakeRegistry(t)
	state := t.TempDir()
	args := []string{"versions", "--incident", incidents, "--as-of", asOf, "--registry-url", registry, "--state", state,
		filepath.Join(org, "checkout-api"), filepath.Join(org, "near-miss")}

	out, _ := mustRun(t, 1, args...)
	if !strings.Contains(out, "TOO FRESH  tiny-queue 2.4.0") || !strings.Contains(out, "it has not been run here") {
		t.Errorf("before the feed has run:\n%s", out)
	}

	f := newFakeFeed(t)
	f.feed(t, 1, state)
	f.take()
	out, _ = mustRun(t, 1, args...)
	for _, want := range []string{
		"against 3 known incidents (1 picked up by",
		"POISONED   tiny-queue 2.4.0  named in incident mal-0000-102",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("after the feed has run, the report does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "TOO FRESH  ") {
		t.Errorf("a poisoned version is not also too fresh:\n%s", out)
	}
	if asked, fetched := f.take(); len(asked)+len(fetched) != 0 {
		t.Errorf("versions asked the feed about %q and fetched %q; it must only read what was saved", asked, fetched)
	}
	// Read on a later day, the saved incidents are out of date, and the
	// report says so.
	out, _ = mustRun(t, 1, append(args, "--as-of", "2030-01-01")...)
	if !strings.Contains(out, "last picked up new incidents.") {
		t.Errorf("a stale feed is not mentioned:\n%s", out)
	}
}
