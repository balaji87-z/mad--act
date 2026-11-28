package tree

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/manifest"
	"github.com/balaji87-z/mad-act/internal/registry"
)

// store is a made-up registry: for each package, the publish time of every
// version and the description of the ones that can still be downloaded.
var store = map[string]string{
	"web-kit": `{"time": {"2.2.0": "2025-03-01T00:00:00Z", "2.3.0": "2025-11-01T00:00:00Z", "2.4.0": "2026-02-01T00:00:00Z"},
		"versions": {
			"2.2.0": {"dependencies": {"fast-cache": "^5.0.0"}},
			"2.3.0": {"dependencies": {"fast-cache": "^5.0.0 || ^6.0.0", "tiny-queue": "~2.4.0"}},
			"2.4.0": {"dependencies": {"fast-cache": "^6.0.1"}}}}`,
	// 6.0.0 was removed: its time is kept, its description is gone.
	"fast-cache": `{"time": {"5.2.0": "2025-06-01T00:00:00Z", "6.0.0": "2026-01-12T09:35:00Z", "6.0.1": "2026-01-12T14:00:00Z", "7.0.0-beta.1": "2026-01-05T00:00:00Z"},
		"versions": {"5.2.0": {}, "6.0.1": {}, "7.0.0-beta.1": {}}}`,
	"tiny-queue": `{"time": {"2.4.0": "2025-01-01T00:00:00Z", "2.4.1": "2025-02-01T00:00:00Z", "2.5.0": "2025-03-01T00:00:00Z"},
		"versions": {"2.4.0": {}, "2.4.1": {"peerDependencies": {"left-over": "1.x", "not-needed": "*"}, "peerDependenciesMeta": {"not-needed": {"optional": true}}}, "2.5.0": {}}}`,
	"left-over": `{"time": {"1.0.0": "2024-01-01T00:00:00Z", "1.1.0": "2024-06-01T00:00:00Z"},
		"versions": {"1.0.0": {}}}`,
	"markdown-thing": `{"time": {"3.0.0": "2025-01-01T00:00:00Z"}, "versions": {"3.0.0": {}}}`,
	"@acme/tool":     `{"time": {"1.0.0": "2025-01-01T00:00:00Z"}, "versions": {"1.0.0": {"dependencies": {"cache": "npm:fast-cache@^6.0.0"}}}}`,
}

func resolver(t *testing.T) (*Resolver, *atomic.Int64) {
	t.Helper()
	asked := &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		asked.Add(1)
		name := strings.Replace(strings.TrimPrefix(req.URL.EscapedPath(), "/"), "%2F", "/", 1)
		doc, ok := store[name]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Write([]byte(doc))
	}))
	t.Cleanup(server.Close)
	return &Resolver{Source: registry.New(server.URL), Now: day("2026-02-20T12:00:00Z")}, asked
}

func day(stamp string) time.Time {
	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		panic(err)
	}
	return at
}

func rules(t *testing.T, packageJSON string) []manifest.Rule {
	t.Helper()
	mf, err := manifest.Parse([]byte(packageJSON))
	if err != nil {
		t.Fatal(err)
	}
	return mf.Rules
}

func TestWalk(t *testing.T) {
	r, _ := resolver(t)
	wanted := []string{"fast-cache"}
	during := day("2026-01-12T13:00:00Z")

	// The project asks for web-kit only. During the attack the newest
	// web-kit was 2.3.0, which accepts the poisoned 6.0.0.
	res := r.Walk(context.Background(), rules(t, `{"dependencies": {"web-kit": "^2.0.0"}}`), during, wanted)
	want := []Edge{{Name: "fast-cache", Rule: "^5.0.0 || ^6.0.0", Via: []string{"web-kit 2.3.0"}}}
	if !reflect.DeepEqual(res.Edges, want) {
		t.Errorf("edges = %+v, want %+v", res.Edges, want)
	}
	// tiny-queue "~2.4.0" took 2.4.1, whose peer left-over 1.x took 1.1.0,
	// which has been removed since, so the tree is not whole.
	if res.Whole() || !strings.Contains(strings.Join(res.Problems, "\n"), "left-over 1.1.0 is no longer on the registry") {
		t.Errorf("problems = %q", res.Problems)
	}
	// The removed fast-cache 6.0.0 is the poisoned version itself: that
	// its description is gone is no problem.
	if strings.Contains(strings.Join(res.Problems, "\n"), "fast-cache") {
		t.Errorf("problems = %q", res.Problems)
	}

	// Half a year earlier the newest web-kit was 2.2.0, which keeps to 5.x.
	res = r.Walk(context.Background(), rules(t, `{"dependencies": {"web-kit": "^2.0.0"}}`), day("2025-07-01T00:00:00Z"), wanted)
	want = []Edge{{Name: "fast-cache", Rule: "^5.0.0", Via: []string{"web-kit 2.2.0"}}}
	if !reflect.DeepEqual(res.Edges, want) || !res.Whole() || res.Packages != 2 {
		t.Errorf("half a year earlier: %+v", res)
	}

	// A project that asks for nothing that leads to the package.
	res = r.Walk(context.Background(), rules(t, `{"devDependencies": {"markdown-thing": "^3.0.0"}}`), during, wanted)
	if len(res.Edges) != 0 || !res.Whole() || res.Packages != 1 {
		t.Errorf("no route: %+v", res)
	}

	// A package installed under another name is followed by its real one.
	res = r.Walk(context.Background(), rules(t, `{"dependencies": {"@acme/tool": "1.0.0"}}`), during, wanted)
	want = []Edge{{Name: "fast-cache", Rule: "^6.0.0", Via: []string{"@acme/tool 1.0.0"}}}
	if !reflect.DeepEqual(res.Edges, want) {
		t.Errorf("alias: %+v", res.Edges)
	}

	// What the registry cannot answer is said, and the tree is not whole.
	res = r.Walk(context.Background(), rules(t, `{"dependencies": {"private-thing": "^1.0.0", "forked": "github:acme/forked", "web-kit": "next"}}`), during, wanted)
	problems := strings.Join(res.Problems, "\n")
	for _, fragment := range []string{"private-thing: the registry does not know the package", `forked comes from "github:acme/forked"`, `web-kit "next": the rule is a release channel`} {
		if !strings.Contains(problems, fragment) {
			t.Errorf("problems lack %q:\n%s", fragment, problems)
		}
	}
}

func TestPick(t *testing.T) {
	var doc struct {
		Time map[string]time.Time `json:"time"`
	}
	if err := json.Unmarshal([]byte(store["fast-cache"]), &doc); err != nil {
		t.Fatal(err)
	}
	p := &pack{Times: doc.Time}
	for _, c := range []struct{ rule, at, want string }{
		{"^5.0.0 || ^6.0.0", "2026-01-12T09:34:00Z", "5.2.0"},
		{"^5.0.0 || ^6.0.0", "2026-01-12T09:36:00Z", "6.0.0"},
		{"^5.0.0 || ^6.0.0", "2026-01-13T00:00:00Z", "6.0.1"},
		{"*", "2026-01-12T09:36:00Z", "6.0.0"},
		{"latest", "2026-01-11T00:00:00Z", "5.2.0"},
		{"", "2026-01-11T00:00:00Z", "5.2.0"},
		{"^7.0.0", "2026-01-13T00:00:00Z", ""},
		{">=7.0.0-beta.0", "2026-01-13T00:00:00Z", "7.0.0-beta.1"},
		{"5.2.0", "2025-01-01T00:00:00Z", ""},
	} {
		if got, _ := pick(p, c.rule, day(c.at)); got != c.want {
			t.Errorf("pick(%q at %s) = %q, want %q", c.rule, c.at, got, c.want)
		}
	}
}

// What the registry said is kept for a day, and the same question is not
// asked twice in one check.
func TestAnswersAreKept(t *testing.T) {
	r, asked := resolver(t)
	r.Cache = t.TempDir()
	trees := &Trees{Resolver: r}
	manifestRules := rules(t, `{"dependencies": {"web-kit": "^2.0.0"}}`)
	first := trees.Walk(manifestRules, day("2026-01-12T13:00:00Z"), []string{"fast-cache"})
	n := asked.Load()
	if n == 0 || trees.Walk(manifestRules, day("2026-01-12T13:00:00Z"), []string{"fast-cache"}) != first || asked.Load() != n {
		t.Errorf("asked %d times, then %d", n, asked.Load())
	}

	again, askedAgain := resolver(t)
	again.Cache = r.Cache
	res := again.Walk(context.Background(), manifestRules, day("2026-01-12T13:00:00Z"), []string{"fast-cache"})
	if askedAgain.Load() != 0 || !reflect.DeepEqual(res, first) {
		t.Errorf("a second check asked the registry %d times; %+v", askedAgain.Load(), res)
	}
	again.Now = again.Now.Add(48 * time.Hour)
	again.packs = nil
	again.Walk(context.Background(), manifestRules, day("2026-01-12T13:00:00Z"), []string{"fast-cache"})
	if askedAgain.Load() == 0 {
		t.Error("an answer two days old was used again")
	}
}
