package checker

import (
	"bytes"
	"fmt"
	"io"
	stdlog "log"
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

// from sends the form with the given request headers, and returns the
// status, the Retry-After header and the page.
func (s site) from(project string, headers ...string) (int, string, string) {
	s.t.Helper()
	req, err := http.NewRequest("POST", s.web.URL+"/check", strings.NewReader(url.Values{"project": {project}}.Encode()))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Retry-After"), string(body)
}

// logged collects what a server writes to its log.
type logged struct {
	mu    sync.Mutex
	lines []string
}

func (l *logged) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logged) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// One visitor starts two checks an hour here. The third is turned away
// with the time to wait; a project whose answer is kept costs nothing; and
// an hour after the first check there is room for one more.
func TestOneVisitorStartsOnlySoManyChecks(t *testing.T) {
	g := newSlowGitHub(t)
	close(g.hold)
	var mu sync.Mutex
	now := time.Date(2026, 2, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	later := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	var log logged
	server := &Server{NewClient: func() *github.Client { return github.New(g.server.URL, "") },
		Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: 15 * time.Minute, Checks: 2, Waiting: 4,
		PerVisitor: 2, Now: clock, Log: log.add}
	s := site{t, httptest.NewServer(server.Handler())}
	defer s.web.Close()

	if page, _ := s.page("/"); !strings.Contains(page, "One visitor may start 2 checks an hour.") {
		t.Errorf("the first page does not say how many checks one visitor may start:\n%s", page)
	}
	if status := s.ask("acme/one"); status != http.StatusSeeOther {
		t.Fatalf("first project: status %d", status)
	}
	later(10 * time.Minute)
	if status := s.ask("acme/two"); status != http.StatusSeeOther {
		t.Fatalf("second project: status %d", status)
	}
	status, retry, page := s.from("acme/three")
	if status != http.StatusTooManyRequests || retry != "3000" {
		t.Errorf("third project: status %d, Retry-After %q; want 429 and the 50 minutes until the first check is an hour old", status, retry)
	}
	for _, want := range []string{"2 checks were started from your address in the last hour", "Try again in 50 minutes.", "mad-act scan acme/three"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of the third project lacks %q:\n%s", want, page)
		}
	}
	// Asking again for a project that has an answer starts no check, so
	// it is not counted and not refused.
	for _, again := range []string{"acme/one", "ACME/Two"} {
		if status := s.ask(again); status != http.StatusSeeOther {
			t.Errorf("%s, asked for again: status %d", again, status)
		}
	}
	// A name that is no project is not counted either.
	if status := s.ask("not a project"); status != http.StatusBadRequest {
		t.Errorf("a name that is no project: status %d", status)
	}

	later(50 * time.Minute)
	if status := s.ask("acme/three"); status != http.StatusSeeOther {
		t.Errorf("third project, an hour after the first: status %d", status)
	}
	if status, retry, _ := s.from("acme/four"); status != http.StatusTooManyRequests || retry != "600" {
		t.Errorf("fourth project: status %d, Retry-After %q; want 429 and the 10 minutes until the second check is an hour old", status, retry)
	}
	until(t, "the checks to end", func() bool {
		for _, path := range []string{"/check/acme/one", "/check/acme/two", "/check/acme/three"} {
			if _, loading := s.page(path); loading {
				return false
			}
		}
		return g.count() == 3
	})

	server.Close()
	text := log.text()
	if want := "3 checks since the start: 0 answered, 3 not, 0 waiting or under way; visitors turned away 2 times at the limit for one visitor and 0 times for want of room"; !strings.Contains(text, want) {
		t.Errorf("the log lacks the counts %q:\n%s", want, text)
	}
	if strings.Contains(text, "127.0.0.1") {
		t.Errorf("the log holds the address of the visitor:\n%s", text)
	}
}

// Behind a proxy the visitor is the address the proxy gives in its header,
// and nothing else in the request changes who they are.
func TestVisitorsAreToldApartByTheHeaderOfTheProxy(t *testing.T) {
	g := newSlowGitHub(t)
	close(g.hold)
	var log logged
	server := &Server{NewClient: func() *github.Client { return github.New(g.server.URL, "") },
		Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: time.Minute, Checks: 2, Waiting: 20,
		PerVisitor: 1, VisitorHeader: "CF-Connecting-IP", Log: log.add}
	s := site{t, httptest.NewServer(server.Handler())}
	defer s.web.Close()
	defer server.Close()

	n := 0
	ask := func(headers ...string) int {
		n++
		status, _, _ := s.from(fmt.Sprintf("acme/p%d", n), headers...)
		return status
	}
	const ok, refused = http.StatusSeeOther, http.StatusTooManyRequests
	for _, c := range []struct {
		what    string
		headers []string
		want    int
	}{
		{"a first visitor", []string{"CF-Connecting-IP", "203.0.113.7"}, ok},
		{"the same visitor again", []string{"CF-Connecting-IP", "203.0.113.7"}, refused},
		{"the same visitor, who also sends an address of their own choosing", []string{"CF-Connecting-IP", "203.0.113.7", "X-Forwarded-For", "198.51.100.1"}, refused},
		{"a second visitor", []string{"CF-Connecting-IP", "203.0.113.8"}, ok},
		{"a list: the last address is the one the proxy wrote", []string{"CF-Connecting-IP", "192.0.2.99, 203.0.113.9"}, ok},
		{"a list whose last address has been seen", []string{"CF-Connecting-IP", "192.0.2.100, 203.0.113.9"}, refused},
		{"a long address", []string{"CF-Connecting-IP", "2001:db8:1:2:aaaa::1"}, ok},
		{"another address of the same network", []string{"CF-Connecting-IP", "2001:db8:1:2:bbbb::2"}, refused},
		{"a long address of another network", []string{"CF-Connecting-IP", "2001:db8:1:3::1"}, ok},
		{"no header: the visitor is whoever connects", nil, ok},
		{"a header without an address: the same", []string{"CF-Connecting-IP", "unknown"}, refused},
	} {
		if got := ask(c.headers...); got != c.want {
			t.Errorf("%s: status %d, want %d", c.what, got, c.want)
		}
	}

	text := log.text()
	if n := strings.Count(text, "a request came without an address in the header CF-Connecting-IP"); n != 1 {
		t.Errorf("the log says %d times that the header was missing, want once:\n%s", n, text)
	}
	for _, address := range []string{"203.0.113.", "2001:db8", "127.0.0.1"} {
		if strings.Contains(text, address) {
			t.Errorf("the log holds an address of a visitor (%s):\n%s", address, text)
		}
	}
}

// Without a limit nobody is counted and the page says nothing of one.
func TestNoLimitForOneVisitorUnlessAsked(t *testing.T) {
	g := newSlowGitHub(t)
	close(g.hold)
	server := &Server{NewClient: func() *github.Client { return github.New(g.server.URL, "") },
		Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: time.Minute, Checks: 2, Waiting: 20}
	s := site{t, httptest.NewServer(server.Handler())}
	defer s.web.Close()
	defer server.Close()
	for _, project := range []string{"acme/one", "acme/two", "acme/three", "acme/four"} {
		if status := s.ask(project); status != http.StatusSeeOther {
			t.Errorf("%s: status %d", project, status)
		}
	}
	if page, _ := s.page("/"); strings.Contains(page, "One visitor") || strings.Contains(page, "is remembered") {
		t.Errorf("the first page speaks of a limit or of addresses:\n%s", page)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.visits) != 0 {
		t.Errorf("%d visitors are remembered", len(server.visits))
	}
}

// The visitors of more than an hour ago are forgotten.
func TestVisitorsAreForgottenAfterAnHour(t *testing.T) {
	old := tallyEvery
	tallyEvery = 5 * time.Millisecond
	defer func() { tallyEvery = old }()
	g := newSlowGitHub(t)
	close(g.hold)
	var mu sync.Mutex
	now := time.Date(2026, 2, 20, 12, 0, 0, 0, time.UTC)
	var log logged
	server := &Server{NewClient: func() *github.Client { return github.New(g.server.URL, "") },
		Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: time.Minute, Checks: 2, Waiting: 20,
		PerVisitor: 3, Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }, Log: log.add}
	s := site{t, httptest.NewServer(server.Handler())}
	defer s.web.Close()
	defer server.Close()

	s.ask("acme/one")
	remembered := func() int { server.mu.Lock(); defer server.mu.Unlock(); return len(server.visits) }
	if n := remembered(); n != 1 {
		t.Fatalf("%d visitors are remembered after one check", n)
	}
	// The counts reach the log by themselves, without the server closing.
	until(t, "the counts to be logged", func() bool { return strings.Contains(log.text(), "1 check since the start") })
	mu.Lock()
	now = now.Add(time.Hour)
	mu.Unlock()
	until(t, "the visitor to be forgotten", func() bool { return remembered() == 0 })
}

// A page that breaks off is answered, and the log says so without the
// address the request came from. The web server would write that address
// if the page were left to it.
func TestAPageThatBreaksOffLeavesNoAddressInTheLog(t *testing.T) {
	var log logged
	server := &Server{Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: time.Minute, Log: log.add}
	server.init()
	defer server.Close()
	web := httptest.NewUnstartedServer(server.guarded(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("a planted mistake")
	})))
	// What the web server writes to the log by itself.
	var own bytes.Buffer
	web.Config.ErrorLog = stdlog.New(&own, "", 0)
	web.Start()

	resp, err := http.Get(web.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body), "The page could not be written.") {
		t.Errorf("status %d, page %q", resp.StatusCode, body)
	}
	// Closing waits for the request to end, so nothing is written after it.
	web.Close()

	if own.Len() != 0 {
		t.Errorf("the web server wrote to the log itself:\n%s", own.String())
	}
	text := log.text()
	if !strings.Contains(text, "a page broke off: a planted mistake") {
		t.Errorf("the log does not say that a page broke off:\n%s", text)
	}
	if strings.Contains(text+own.String(), "127.0.0.1") {
		t.Errorf("the log holds the address of the visitor:\n%s\n%s", text, own.String())
	}
}

// The pages the server hands out are guarded in that way.
func TestThePagesAreGuarded(t *testing.T) {
	var log logged
	server := &Server{Cache: t.TempDir(), MaxSize: 500, Timeout: time.Minute, Keep: time.Minute, Log: log.add}
	handler := server.Handler()
	defer server.Close()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(&brokenWriter{ResponseWriter: recorder}, httptest.NewRequest("GET", "/", nil))
	if text := log.text(); !strings.Contains(text, "a page broke off: the writer is broken") {
		t.Errorf("a page that broke off went past the guard:\n%s", text)
	}
}

// brokenWriter breaks off the first time a page is written to it.
type brokenWriter struct {
	http.ResponseWriter
	broke bool
}

func (w *brokenWriter) Write(page []byte) (int, error) {
	if !w.broke {
		w.broke = true
		panic("the writer is broken")
	}
	return w.ResponseWriter.Write(page)
}
