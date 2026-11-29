package checker

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/github"
)

func TestProject(t *testing.T) {
	for typed, want := range map[string]string{
		"expressjs/express":                               "expressjs/express",
		"  expressjs/express  ":                           "expressjs/express",
		"expressjs/express/":                              "expressjs/express",
		"https://github.com/expressjs/express":            "expressjs/express",
		"https://github.com/expressjs/express.git":        "expressjs/express",
		"http://www.github.com/expressjs/express/":        "expressjs/express",
		"github.com/expressjs/express/tree/master/lib":    "expressjs/express",
		"HTTPS://GitHub.com/expressjs/express/issues?q=x": "expressjs/express",
		"https://github.com/expressjs/express#readme":     "expressjs/express",
		"a/b.c_d-e": "a/b.c_d-e",
	} {
		if got, err := Project(typed); err != nil || got != want {
			t.Errorf("Project(%q) = %q, %v; want %q", typed, got, err, want)
		}
	}
	for _, typed := range []string{
		"", "  ", "express", "expressjs/", "/express", "expressjs/express/lib",
		"expressjs/..", "expressjs/.", "../express", "-x/express", "--upload-pack=x/y",
		"expressjs/express name", "expressjs/express;rm", "expressjs/ex$press", "expressjs/express\nx/y",
		"https://gitlab.com/a/b", "https://github.com.evil.example/a/b", "https://evil.example/github.com/a/b",
		"file:///etc/passwd", "git@github.com:a/b.git", strings.Repeat("a", 40) + "/b", "a/" + strings.Repeat("b", 101),
	} {
		if got, err := Project(typed); err == nil {
			t.Errorf("Project(%q) = %q; want it refused", typed, got)
		}
	}
}

// slowGitHub answers every question about a project with "not found", and
// only when it is let.
type slowGitHub struct {
	server *httptest.Server
	hold   chan struct{}
	mu     sync.Mutex
	asked  []string
}

func newSlowGitHub(t *testing.T) *slowGitHub {
	g := &slowGitHub{hold: make(chan struct{})}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		g.mu.Lock()
		g.asked = append(g.asked, req.URL.Path)
		g.mu.Unlock()
		<-g.hold
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	}))
	t.Cleanup(g.server.Close)
	return g
}

func (g *slowGitHub) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.asked)
}

type site struct {
	t   *testing.T
	web *httptest.Server
}

func (s site) ask(project string) int {
	s.t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.PostForm(s.web.URL+"/check", url.Values{"project": {project}})
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (s site) page(path string) (string, bool) {
	s.t.Helper()
	resp, err := http.Get(s.web.URL + path)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body), resp.Header.Get("Refresh") != ""
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited in vain for %s", what)
}

// One check runs at a time here, and one more may wait. A third project is
// turned away; a project that is already being checked is not.
func TestOnlySoManyChecksAtOnce(t *testing.T) {
	g := newSlowGitHub(t)
	server := &Server{NewClient: func() *github.Client { return github.New(g.server.URL, "") },
		Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: time.Minute, Checks: 1, Waiting: 1}
	s := site{t, httptest.NewServer(server.Handler())}
	defer server.Close()
	defer s.web.Close()

	if status := s.ask("acme/one"); status != http.StatusSeeOther {
		t.Fatalf("first project: status %d", status)
	}
	until(t, "the first check to reach GitHub", func() bool { return g.count() == 1 })
	if status := s.ask("acme/two"); status != http.StatusSeeOther {
		t.Fatalf("second project: status %d", status)
	}
	if status := s.ask("acme/three"); status != http.StatusServiceUnavailable {
		t.Errorf("third project: status %d, want it turned away", status)
	}
	for _, again := range []string{"acme/one", "ACME/Two"} {
		if status := s.ask(again); status != http.StatusSeeOther {
			t.Errorf("%s, asked for again: status %d", again, status)
		}
	}

	if page, loading := s.page("/check/acme/one"); !loading || !strings.Contains(page, "Reading the project and its build records.") {
		t.Errorf("the page of the running check:\n%s", page)
	}
	if page, loading := s.page("/check/acme/two"); !loading || !strings.Contains(page, "Waiting for a free place.") || !strings.Contains(page, "It is next.") {
		t.Errorf("the page of the waiting check:\n%s", page)
	}
	if page, loading := s.page("/check/acme/three"); loading || !strings.Contains(page, "This project has not been checked") {
		t.Errorf("the page of the project that was turned away:\n%s", page)
	}
	// The second check has not started: GitHub heard of one project only.
	if n := g.count(); n != 1 {
		t.Errorf("GitHub was asked %d times", n)
	}

	close(g.hold)
	for _, path := range []string{"/check/acme/one", "/check/acme/two"} {
		until(t, "the check to end", func() bool { _, loading := s.page(path); return !loading })
		if page, _ := s.page(path); !strings.Contains(page, "GitHub has no public project called "+strings.TrimPrefix(path, "/check/")+".") {
			t.Errorf("%s:\n%s", path, page)
		}
	}
	// With both ended there is room again.
	if status := s.ask("acme/three"); status != http.StatusSeeOther {
		t.Errorf("third project, later: status %d", status)
	}
}

// An answer is kept for a while and then forgotten.
func TestAnswersAreKeptForAWhile(t *testing.T) {
	g := newSlowGitHub(t)
	close(g.hold)
	var mu sync.Mutex
	now := time.Date(2026, 2, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	server := &Server{NewClient: func() *github.Client { return github.New(g.server.URL, "") },
		Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: 15 * time.Minute, Checks: 1, Waiting: 1, Now: clock}
	s := site{t, httptest.NewServer(server.Handler())}
	defer server.Close()
	defer s.web.Close()

	s.ask("acme/one")
	until(t, "the check to end", func() bool { _, loading := s.page("/check/acme/one"); return !loading })
	mu.Lock()
	now = now.Add(14 * time.Minute)
	mu.Unlock()
	s.ask("acme/one")
	if page, _ := s.page("/check/acme/one"); !strings.Contains(page, "GitHub has no public project called acme/one.") || g.count() != 1 {
		t.Errorf("after 14 minutes, with %d requests to GitHub:\n%s", g.count(), page)
	}
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if page, _ := s.page("/check/acme/one"); !strings.Contains(page, "This project has not been checked in the last 15 minutes.") {
		t.Errorf("after 16 minutes:\n%s", page)
	}
	s.ask("acme/one")
	until(t, "the second check to reach GitHub", func() bool { return g.count() == 2 })
}

// Closing the server ends a check that is under way and one that waits,
// and a copy left behind by an earlier run is cleared away at the start.
func TestCloseEndsTheChecks(t *testing.T) {
	g := newSlowGitHub(t)
	defer close(g.hold)
	cache := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cache, "check-left-behind", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	server := &Server{NewClient: func() *github.Client { return github.New(g.server.URL, "") },
		Cache: cache, MaxSize: 500, Timeout: time.Minute, Keep: time.Minute, Checks: 1, Waiting: 1}
	s := site{t, httptest.NewServer(server.Handler())}
	defer s.web.Close()
	if left, _ := os.ReadDir(cache); len(left) != 0 {
		t.Errorf("%d folders of an earlier run are left", len(left))
	}

	s.ask("acme/one")
	until(t, "the first check to reach GitHub", func() bool { return g.count() == 1 })
	s.ask("acme/two")
	closed := make(chan struct{})
	go func() { server.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not close while a check was waiting for GitHub")
	}
	if n := g.count(); n != 1 {
		t.Errorf("GitHub was asked %d times: the waiting check ran after all", n)
	}
}
