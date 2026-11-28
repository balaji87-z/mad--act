package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// treeRegistry is a made-up npm registry for the packages of the planted
// organisation: the publish time of every version, and what each version
// that can still be downloaded asks for. fast-cache 6.0.0 has been removed.
var treeRegistry = map[string]string{
	"web-kit": `{"time": {"2.2.0": "2025-03-01T00:00:00Z", "2.3.0": "2025-11-01T00:00:00Z"},
		"versions": {"2.2.0": {"dependencies": {"fast-cache": "^5.0.0"}}, "2.3.0": {"dependencies": {"fast-cache": "^5.0.0 || ^6.0.0"}}}}`,
	"fast-cache": `{"time": {"4.5.4": "2024-01-01T00:00:00Z", "5.2.0": "2025-06-01T00:00:00Z", "6.0.0": "2026-01-12T09:35:00Z", "6.0.1": "2026-01-12T14:00:00Z"},
		"versions": {"4.5.4": {}, "5.2.0": {}, "6.0.1": {}}}`,
	"markdown-thing": `{"time": {"3.0.0": "2025-01-01T00:00:00Z"}, "versions": {"3.0.0": {}}}`,
}

func fakeTreeRegistry(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		doc, ok := treeRegistry[strings.TrimPrefix(req.URL.Path, "/")]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Write([]byte(doc))
	}))
	t.Cleanup(server.Close)
	// What the registry says is kept in the user's cache folder.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	return server.URL
}

// The two projects of the planted organisation without a lockfile that do
// not ask for a poisoned version themselves are UNKNOWN from their files.
// With the registry's publish times one of them turns out to get the
// poisoned version through another package, and the other to have no way
// to it.
func TestRebuildTree(t *testing.T) {
	registry := fakeTreeRegistry(t)
	folders := []string{filepath.Join(org, "docs-site"), filepath.Join(org, "legacy-widget"), filepath.Join(org, "mobile-backend")}
	args := append([]string{"check", "--incident", filepath.Join(incidents, "2026-fast-cache.yaml"), "--all", "--json"}, folders...)

	verdicts := func(wantStatus int, extra ...string) map[string]scanResult {
		t.Helper()
		out, _ := mustRun(t, wantStatus, append(append([]string{}, args[:1]...), append(extra, args[1:]...)...)...)
		var got scanJSON
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("output is not JSON: %v\n%s", err, out)
		}
		results := map[string]scanResult{}
		for _, r := range got.Incidents[0].Results {
			results[r.Project] = r
		}
		return results
	}

	plain := verdicts(1)
	if plain["docs-site"].Verdict != "UNKNOWN" || plain["legacy-widget"].Verdict != "UNKNOWN" || plain["mobile-backend"].Verdict != "POSSIBLE" {
		t.Fatalf("without the registry: %+v", plain)
	}

	got := verdicts(1, "--rebuild-tree", "--registry-url", registry)
	docs := got["docs-site"]
	if docs.Verdict != "CLEAR" || !strings.Contains(strings.Join(docs.Notes, "\n"),
		"package.json has no lockfile. Worked out from the registry as it was on 2026-01-12 at 13:00 UTC, what it would have installed (1 package) holds no poisoned version. That is a calculation, not a record.") {
		t.Errorf("docs-site: %s, %q", docs.Verdict, docs.Notes)
	}
	// legacy-widget keeps its own fast-cache to 4.x, and asks for web-kit,
	// whose newest version during the attack accepted 6.0.0.
	widget := got["legacy-widget"]
	want := `package.json has no lockfile, and web-kit 2.3.0, which it would have installed, asks for fast-cache "^5.0.0 || ^6.0.0", which accepts the poisoned 6.0.0 (worked out from the registry as it was on 2026-01-12 at 13:00 UTC)`
	if widget.Verdict != "POSSIBLE" || len(widget.Findings) != 1 || widget.Findings[0].Text != want {
		t.Errorf("legacy-widget: %s, %+v", widget.Verdict, widget.Findings)
	}
	if got["mobile-backend"].Verdict != "POSSIBLE" {
		t.Errorf("mobile-backend: %+v", got["mobile-backend"])
	}

	// A registry that does not know the packages settles nothing.
	empty := httptest.NewServer(http.NotFoundHandler())
	defer empty.Close()
	got = verdicts(1, "--rebuild-tree", "--registry-url", empty.URL)
	docs = got["docs-site"]
	if docs.Verdict != "UNKNOWN" || !strings.Contains(docs.Findings[0].Text, "what they would have brought in could not be worked out: markdown-thing: the registry does not know the package") {
		t.Errorf("docs-site with an empty registry: %s, %+v", docs.Verdict, docs.Findings)
	}
}

// The scan uses the same calculation, at the commit of each build as well.
func TestScanRebuildsTheTree(t *testing.T) {
	g := newFakeGitHub(t)
	registry := fakeTreeRegistry(t)
	verdicts, got := g.verdicts(t, 1, "--rebuild-tree", "--registry-url", registry, "acme/docs-site", "acme/legacy-widget", "acme/mobile-backend")
	fast := verdicts["2026-fast-cache"]
	if fast["docs-site"] != "CLEAR" || fast["legacy-widget"] != "POSSIBLE" || fast["mobile-backend"] != "POSSIBLE" {
		t.Errorf("verdicts = %v", fast)
	}
	notes := strings.Join(got.result(t, "2026-fast-cache", "docs-site").Notes, "\n")
	if !strings.Contains(notes, "That is a calculation, not a record.") {
		t.Errorf("docs-site notes = %q", notes)
	}
}
