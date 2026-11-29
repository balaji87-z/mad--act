package draft

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/osv"
	"github.com/balaji87-z/mad-act/internal/registry"
)

// Everything served here is made up.
type fake struct {
	mu       sync.Mutex
	records  []map[string]any
	packages map[string]string // registry answers, by package name
	fetched  []string
	broken   map[string]bool // packages the registry fails on
}

func record(id string, fields map[string]any, affected ...map[string]any) map[string]any {
	r := map[string]any{"id": id, "modified": "2026-01-01T00:00:00Z", "published": "2026-01-01T00:00:00Z", "affected": affected}
	for k, v := range fields {
		r[k] = v
	}
	return r
}

func pkg(ecosystem, name string, versions ...string) map[string]any {
	return map[string]any{"package": map[string]any{"name": name, "ecosystem": ecosystem}, "versions": versions}
}

func run(pkgName string, events ...map[string]string) map[string]any {
	return map[string]any{
		"package": map[string]any{"name": pkgName, "ecosystem": "npm"},
		"ranges":  []any{map[string]any{"type": "SEMVER", "events": events}},
	}
}

func (f *fake) start(t *testing.T) Sources {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /osv/v1/query", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Package   struct{ Name, Ecosystem string }
			PageToken string `json:"page_token"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		var found []map[string]any
		for _, rec := range f.records {
			for _, affected := range rec["affected"].([]map[string]any) {
				p := affected["package"].(map[string]any)
				if p["name"] == body.Package.Name && p["ecosystem"] == body.Package.Ecosystem {
					found = append(found, rec)
					break
				}
			}
		}
		// Answered one record to a page, as OSV does with long lists.
		page := 0
		fmt.Sscan(body.PageToken, &page)
		answer := map[string]any{}
		if page < len(found) {
			answer["vulns"] = found[page : page+1]
		}
		if page+1 < len(found) {
			answer["next_page_token"] = fmt.Sprint(page + 1)
		}
		json.NewEncoder(w).Encode(answer)
	})
	mux.HandleFunc("GET /osv/v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.fetched = append(f.fetched, r.PathValue("id"))
		f.mu.Unlock()
		for _, rec := range f.records {
			if rec["id"] == r.PathValue("id") {
				json.NewEncoder(w).Encode(rec)
				return
			}
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /registry/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if f.broken[name] {
			http.Error(w, "resting", http.StatusBadGateway)
			return
		}
		doc, ok := f.packages[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, doc)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client := osv.New(server.URL + "/osv")
	client.RetryWait = time.Millisecond
	return Sources{OSV: client, Registry: registry.New(server.URL + "/registry")}
}

var day = time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)

func mustStart(t *testing.T, f *fake, ask Asked) (*Draft, *incident.Incident, string) {
	t.Helper()
	ask.Today = day
	d, err := Start(context.Background(), ask, f.start(t))
	if err != nil {
		t.Fatal(err)
	}
	data, err := d.YAML()
	if err != nil {
		t.Fatal(err)
	}
	inc, err := incident.Parse(data)
	if err != nil {
		t.Fatalf("the file does not read back: %v\n%s", err, data)
	}
	return d, inc, string(data)
}

func noted(d *Draft, text string) bool {
	for _, note := range d.Notes {
		if strings.Contains(note, text) {
			return true
		}
	}
	return false
}

const tinyQueue = `{"dist-tags":{"latest":"2.3.0"},
	"time":{"created":"2025-01-10T10:00:00Z","2.3.0":"2025-11-20T14:00:00Z","2.4.0":"2026-05-02T08:10:00Z","2.4.1":"2026-05-02T09:00:00Z"},
	"versions":{"2.3.0":{}}}`

func TestRecordsAreFoundByVersionAndFollowedThroughAliases(t *testing.T) {
	f := &fake{
		records: []map[string]any{
			record("MAL-0000-1", map[string]any{"aliases": []string{"MAL-0000-2", "GHSA-0000-honest", "MAL-0000-gone"}},
				pkg("npm", "tiny-queue", "2.4.0", "2.4.1")),
			// Points back at the first, which must not loop.
			record("MAL-0000-2", map[string]any{"aliases": []string{"MAL-0000-1"}}, pkg("npm", "tiny-helper", "1.0.1")),
			// An honest bug that an alias points at, and that covers 2.4.0.
			record("GHSA-0000-honest", map[string]any{"database_specific": map[string]any{"cwe_ids": []string{"CWE-79"}}},
				run("tiny-queue", map[string]string{"introduced": "0"}, map[string]string{"fixed": "3.0.0"})),
			// An earlier attack on the same package, which names other versions.
			record("MAL-0000-3", nil, pkg("npm", "tiny-queue", "1.0.5")),
			// A record that was taken back.
			record("MAL-0000-4", map[string]any{"withdrawn": "2026-02-01T00:00:00Z"}, pkg("npm", "tiny-queue", "2.4.0")),
		},
		packages: map[string]string{
			"tiny-queue":  tinyQueue,
			"tiny-helper": `{"time":{"1.0.1":"2026-05-02T08:12:00Z"},"versions":{}}`,
		},
	}
	d, inc, text := mustStart(t, f, Asked{Packages: []Package{{Name: "tiny-queue", Versions: []string{"2.4.0"}}}})

	if got := strings.Join(inc.PackageNames(), ","); got != "tiny-queue,tiny-helper" {
		t.Errorf("packages = %s", got)
	}
	for _, bad := range [][2]string{{"tiny-queue", "2.4.0"}, {"tiny-queue", "2.4.1"}, {"tiny-helper", "1.0.1"}} {
		if !inc.IsBad(bad[0], bad[1]) {
			t.Errorf("%s %s should be named", bad[0], bad[1])
		}
	}
	for _, fine := range []string{"1.0.5", "2.3.0", "2.9.9"} {
		if inc.IsBad("tiny-queue", fine) {
			t.Errorf("tiny-queue %s should not be named:\n%s", fine, text)
		}
	}
	if start := inc.PackageWindow("tiny-queue").Start; start == nil || start.Format(time.RFC3339) != "2026-05-02T08:10:00Z" {
		t.Errorf("window start = %v", start)
	}
	if inc.Target != incident.TargetUnknown || inc.ID != "2026-05-tiny-queue" {
		t.Errorf("target %q, id %q", inc.Target, inc.ID)
	}
	for _, want := range []string{"MAL-0000-1 also names tiny-queue 2.4.1", "MAL-0000-2 also names the package tiny-helper 1.0.1", "GHSA-0000-honest"} {
		if !noted(d, want) {
			t.Errorf("no note says %q: %q", want, d.Notes)
		}
	}
	for _, ref := range inc.References {
		if strings.Contains(ref, "MAL-0000-3") || strings.Contains(ref, "MAL-0000-4") || strings.Contains(ref, "honest") {
			t.Errorf("reference %s should not be there", ref)
		}
	}
	if !strings.Contains(text, "npm has removed these versions") {
		t.Errorf("the file should say the versions are gone:\n%s", text)
	}
}

func TestANameAloneTakesEveryMaliciousRecord(t *testing.T) {
	f := &fake{
		records: []map[string]any{
			record("MAL-0000-1", nil, pkg("npm", "tiny-queue", "2.4.0")),
			record("MAL-0000-3", nil, pkg("npm", "tiny-queue", "1.0.5")),
			record("GHSA-0000-honest", nil, pkg("npm", "tiny-queue", "2.3.0")),
		},
		packages: map[string]string{"tiny-queue": tinyQueue},
	}
	d, inc, text := mustStart(t, f, Asked{Packages: []Package{{Name: "tiny-queue"}}})
	if !inc.IsBad("tiny-queue", "2.4.0") || !inc.IsBad("tiny-queue", "1.0.5") || inc.IsBad("tiny-queue", "2.3.0") {
		t.Errorf("wrong versions:\n%s", text)
	}
	if !noted(d, "If they are separate attacks") {
		t.Errorf("two unrelated records should be pointed out: %q", d.Notes)
	}
	// 1.0.5 is not in the registry's list.
	if !noted(d, "no record that tiny-queue 1.0.5 was ever published") || !strings.Contains(text, "CHECK: the npm registry has no record that 1.0.5") {
		t.Errorf("a version the registry never had should be pointed out: %q\n%s", d.Notes, text)
	}

	_, err := Start(context.Background(), Asked{Packages: []Package{{Name: "tiny-helper"}}, Today: day}, f.start(t))
	if err == nil || !strings.Contains(err.Error(), "Say which versions") {
		t.Errorf("a name without a record or a version should be refused: %v", err)
	}
}

func TestWholePackageAndOpenRun(t *testing.T) {
	f := &fake{
		records: []map[string]any{
			record("MAL-0000-5", nil, run("look-alike", map[string]string{"introduced": "0"})),
			record("MAL-0000-6", nil, run("tiny-queue", map[string]string{"introduced": "2.4.0"})),
		},
		packages: map[string]string{
			"look-alike": `{"dist-tags":{"latest":"0.0.1-security"},
				"time":{"1.0.0":"2026-04-01T10:00:00Z","1.0.1":"2026-04-01T11:00:00Z","0.0.1-security":"2026-04-02T09:00:00Z"},
				"versions":{"0.0.1-security":{}}}`,
			"tiny-queue": tinyQueue,
		},
	}
	_, inc, text := mustStart(t, f, Asked{Records: []string{"MAL-0000-5", "MAL-0000-6"}})
	whole := inc.Packages[0]
	if !whole.AllVersions || whole.Window.Start == nil || whole.Window.End == nil ||
		whole.Window.End.Format(time.RFC3339) != "2026-04-02T09:00:00Z" || inc.IsBad("look-alike", "0.0.1-security") {
		t.Errorf("whole package is wrong:\n%s", text)
	}
	// A run with no end stays a run, since a later version would be in it,
	// and the versions already published are listed too.
	open := inc.Packages[1]
	if len(open.Ranges) != 1 || open.Ranges[0].From != "2.4.0" || strings.Join(open.Versions, ",") != "2.4.0,2.4.1" || !inc.IsBad("tiny-queue", "2.5.0") {
		t.Errorf("open run is wrong:\n%s", text)
	}
	if strings.Contains(text, "STILL ON THE REGISTRY") {
		t.Errorf("nothing poisoned is still on the registry:\n%s", text)
	}
}

func TestBuildStepFromARecordAndFromTheCommandLine(t *testing.T) {
	f := &fake{records: []map[string]any{
		record("GHSA-0000-step", map[string]any{
			"database_specific": map[string]any{"cwe_ids": []string{"CWE-506"}},
			"details":           "### Summary\n\nThe label v2 was moved.\n\n### Details\nMore.",
			"references": []map[string]string{
				{"type": "WEB", "url": "https://github.com/Acme/Release-Step/commit/1111111111111111111111111111111111111111"},
				{"type": "ADVISORY", "url": "https://example.com/advisory-2"},
			},
		}, pkg("GitHub Actions", "acme/release-step", "2")),
		// A bug in the same build step that is not an attack.
		record("GHSA-0000-bug", nil, pkg("GitHub Actions", "acme/release-step", "1")),
	}}
	bad := "1111111111111111111111111111111111111111"
	_, inc, text := mustStart(t, f, Asked{Actions: []Action{{Name: "Acme/Release-Step", Commits: []string{bad}, Tags: []string{"v2"}}}})
	if len(inc.Actions) != 1 || len(inc.Packages) != 0 {
		t.Fatalf("want one build step:\n%s", text)
	}
	a := inc.Actions[0]
	if a.AllTags || !a.HasCommit(bad) || !a.TagMoved("v2") || a.TagMoved("v3") || inc.Summary != "The label v2 was moved." {
		t.Errorf("build step is wrong:\n%s", text)
	}
	if inc.ID != "2026-01-acme-release-step" || strings.Contains(strings.Join(inc.References, " "), "GHSA-0000-bug") {
		t.Errorf("id %q, references %q", inc.ID, inc.References)
	}

	// From the record alone: no commit, and every label counts as moved.
	_, inc, text = mustStart(t, f, Asked{Records: []string{"GHSA-0000-step"}})
	if a := inc.Actions[0]; !a.AllTags || len(a.Commits) != 0 || !strings.Contains(text, bad) {
		t.Errorf("the record's commit link should be offered in a comment, not used:\n%s", text)
	}

	// No record at all, and no source: refused.
	_, err := Start(context.Background(), Asked{Actions: []Action{{Name: "acme/other"}}, Today: day}, f.start(t))
	if err == nil || !strings.Contains(err.Error(), "--source") {
		t.Errorf("want a request for a source, got %v", err)
	}
}

// Text from the public services ends up in comments and in the summary. It
// must not be able to add a field to the file or change one.
func TestHostileTextStaysText(t *testing.T) {
	evil := "node x.js\nid: evil\ntarget: browser\u2028references: []\r\n- injected"
	doc, _ := json.Marshal(map[string]any{
		"dist-tags": map[string]string{"latest": "2.4.0"},
		"time":      map[string]string{"2.3.0": "2025-11-20T14:00:00Z", "2.4.0": "2026-05-02T08:10:00Z"},
		"versions": map[string]any{
			"2.3.0": map[string]any{"scripts": "not a map", "dependencies": []string{"odd"}},
			"2.4.0": map[string]any{
				"scripts":      map[string]any{"postinstall": evil, "preinstall": 7},
				"dependencies": map[string]any{"dep\n- name: evil": "1.0.0\nid: evil", "odd": 3},
			},
		},
	})
	f := &fake{
		records: []map[string]any{record("MAL-0000-1", map[string]any{
			"details": "First line: with a colon # and a hash\n  indented: line\n\"quoted\" 'text' {braces} [brackets] & * ! | > % @ `\n\nSecond paragraph.",
			"summary": "x\nid: evil",
			"references": []map[string]string{
				{"type": "WEB", "url": "https://example.com/a\nid: evil"},
			},
			"database_specific": map[string]any{"iocs": map[string]any{"domains": []string{"evil.invalid\"]\nid: evil"}}},
		}, pkg("npm", "tiny-queue", "2.4.0"))},
		packages: map[string]string{"tiny-queue": string(doc)},
	}
	d, inc, text := mustStart(t, f, Asked{Packages: []Package{{Name: "tiny-queue", Versions: []string{"2.4.0"}}}})
	if inc.ID != "2026-05-tiny-queue" || inc.Target != incident.TargetUnknown || len(inc.Packages) != 1 || len(inc.Actions) != 0 {
		t.Errorf("the file was changed by the text in it:\n%s", text)
	}
	if want := "First line: with a colon # and a hash indented: line \"quoted\" 'text' {braces} [brackets] & * ! | > % @ `"; inc.Summary != want {
		t.Errorf("summary = %q\nwant      %q", inc.Summary, want)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "evil") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			t.Errorf("text from a service outside a comment: %q", line)
		}
	}
	if len(inc.References) != 1 || len(inc.Traces.Domains) != 0 {
		t.Errorf("a link or host name with a line break in it should be dropped: %q %q", inc.References, inc.Traces.Domains)
	}
	if !strings.Contains(text, "2.4.0 runs a script during an install that 2.3.0 did not") || !noted(d, "STILL ON THE REGISTRY") {
		t.Errorf("the install script and the open attack should be pointed out:\n%s", text)
	}
}

func TestAServiceThatFailsIsNotAGap(t *testing.T) {
	f := &fake{
		records:  []map[string]any{record("MAL-0000-1", nil, pkg("npm", "tiny-queue", "2.4.0"), pkg("npm", "tiny-helper", "1.0.1"))},
		packages: map[string]string{"tiny-queue": tinyQueue},
		broken:   map[string]bool{"tiny-helper": true},
	}
	_, err := Start(context.Background(), Asked{Records: []string{"MAL-0000-1"}, Today: day}, f.start(t))
	if err == nil || !strings.Contains(err.Error(), "tiny-helper") {
		t.Errorf("want an error that names the package, got %v", err)
	}

	// A package the registry does not know is different: the file is
	// written, without a window, and says so. It is asked of a registry
	// of its own: the first one may still be answering a request that was
	// given up when the other failed, and must not be changed under it.
	known := &fake{records: f.records, packages: f.packages}
	d, inc, _ := mustStart(t, known, Asked{Records: []string{"MAL-0000-1"}})
	if w := inc.PackageWindow("tiny-helper"); w.Start != nil || !noted(d, "does not know the package tiny-helper") {
		t.Errorf("window %v, notes %q", w, d.Notes)
	}

	_, err = Start(context.Background(), Asked{Records: []string{"MAL-0000-4"}, Today: day}, (&fake{records: []map[string]any{
		record("MAL-0000-4", map[string]any{"withdrawn": "2026-02-01T00:00:00Z"}, pkg("npm", "tiny-queue", "2.4.0")),
	}}).start(t))
	if err == nil || !strings.Contains(err.Error(), "withdrawn") {
		t.Errorf("a withdrawn record should be refused: %v", err)
	}
}

func TestRecordsReadAreBounded(t *testing.T) {
	f := &fake{packages: map[string]string{}}
	var aliases []string
	for i := 0; i < maxRecords+20; i++ {
		id := fmt.Sprintf("MAL-0000-%d", 1000+i)
		aliases = append(aliases, id)
		name := fmt.Sprintf("worm-%d", i)
		f.records = append(f.records, record(id, nil, pkg("npm", name, "1.0.0")))
		f.packages[name] = `{"time":{"1.0.0":"2026-05-02T08:10:00Z"},"versions":{}}`
	}
	f.records = append(f.records, record("MAL-0000-1", map[string]any{"aliases": aliases}, pkg("npm", "worm-0", "1.0.0")))
	d, inc, _ := mustStart(t, f, Asked{Records: []string{"MAL-0000-1"}})
	if len(f.fetched) > maxRecords+1 || len(inc.PackageNames()) > maxRecords {
		t.Errorf("%d records fetched, %d packages", len(f.fetched), len(inc.PackageNames()))
	}
	if !noted(d, "may be incomplete") {
		t.Errorf("the cut should be pointed out: %q", d.Notes)
	}
}
