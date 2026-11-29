package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/checker"
	"github.com/balaji87-z/mad-act/internal/github"
)

// fakeChecker is the checker in front of the stand-in for GitHub.
type fakeChecker struct {
	t     *testing.T
	g     *fakeGitHub
	web   *httptest.Server
	cache string
}

func newFakeChecker(t *testing.T) *fakeChecker {
	t.Helper()
	g := newFakeGitHub(t)
	known, err := loadIncidents(paths{incidents})
	if err != nil {
		t.Fatal(err)
	}
	c := &fakeChecker{t: t, g: g, cache: filepath.Join(t.TempDir(), "checker")}
	server := &checker.Server{
		NewClient: func() *github.Client { return github.New(g.server.URL, "test-token") },
		Incidents: known, Cache: c.cache, MaxSize: 500, Timeout: time.Minute, Keep: 15 * time.Minute, Checks: 2, Waiting: 4, Tool: "test",
		Now: func() time.Time { return time.Date(2026, 2, 20, 12, 0, 0, 0, time.UTC) },
	}
	c.web = httptest.NewServer(server.Handler())
	t.Cleanup(func() {
		c.web.Close()
		server.Close()
	})
	return c
}

// ask sends the form and returns the answer without following it.
func (c *fakeChecker) ask(typed string) *http.Response {
	c.t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.PostForm(c.web.URL+"/check", url.Values{"project": {typed}})
	if err != nil {
		c.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (c *fakeChecker) get(path string) (*http.Response, string) {
	c.t.Helper()
	resp, err := http.Get(c.web.URL + path)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp, string(body)
}

// check asks for a project and waits for its page to stop loading again.
func (c *fakeChecker) check(typed, wantPath string) string {
	c.t.Helper()
	resp := c.ask(typed)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != wantPath {
		c.t.Fatalf("asking for %q: status %d, sent to %q", typed, resp.StatusCode, resp.Header.Get("Location"))
	}
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		resp, page := c.get(wantPath)
		if resp.Header.Get("Refresh") == "" {
			return page
		}
		if !strings.Contains(page, "This page loads again by itself every 3 seconds.") {
			c.t.Fatalf("the page of a check that is not finished:\n%s", page)
		}
	}
	c.t.Fatalf("the check of %s did not finish", typed)
	return ""
}

// asked lists what GitHub was asked since the stand-in was made.
func (c *fakeChecker) asked() []string {
	c.g.mu.Lock()
	defer c.g.mu.Unlock()
	return append([]string(nil), c.g.requests...)
}

func wellFormed(t *testing.T, page string) {
	t.Helper()
	decoder := xml.NewDecoder(strings.NewReader(page))
	decoder.Entity = xml.HTMLEntity
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatalf("the page is not well-formed: %v\n%s", err, page)
		}
		if start, ok := token.(xml.StartElement); ok {
			switch start.Name.Local {
			case "script", "img", "link", "iframe", "object", "embed":
				t.Errorf("the page holds a <%s>", start.Name.Local)
			}
		}
	}
}

func TestCheckerAnswersForAPublicProject(t *testing.T) {
	c := newFakeChecker(t)

	_, home := c.get("/")
	lacks(t, "the first page", home, "<h1>Did a poisoned package reach this project?</h1>", `<form class="check" method="post" action="/check">`,
		"compares them with 2 known attacks", "<code>2026-fast-cache</code> fast-cache 6.0.0 poisoned")
	wellFormed(t, home)

	// The address of a page of the project is as good as its name.
	page := c.check("https://github.com/acme/checkout-api/tree/main", "/check/acme/checkout-api")
	lacks(t, "the answer for checkout-api", page,
		"<title>acme/checkout-api: CONFIRMED</title>",
		`<div class="verdict confirmed"><span class="badge confirmed">CONFIRMED</span> <strong>A build of this project ran poisoned code.</strong>`,
		"That is so for 1 of the 2 known attacks.",
		"The project is clear of the other 1.",
		`<article class="card" id="2026-fast-cache">`,
		`1 build installed fast-cache 6.0.0: build 41 of ci.yml on 2026-01-12 at 09:52 UTC (<a href="https://github.example/acme/checkout-api/actions/runs/1002" rel="noreferrer">build</a>)`,
		"secrets in reach: AWS_DEPLOY_KEY, NPM_TOKEN, STRIPE_API_KEY",
		`<li class="todo">Replace <code>NPM_TOKEN</code> (publishes packages or images)</li>`,
		"<summary>How to replace these secrets</summary>",
		"<summary>Clear of 1 known attack: the files rule the poisoned code out</summary>",
		"Which secrets GitHub stores for the project, and whether any was replaced since an attack.",
		"Run <code>mad-act scan acme/checkout-api</code> yourself",
	)
	wellFormed(t, page)

	// What only an owner may read is neither asked for nor shown: the
	// stand-in would have answered with the dates of the secrets.
	for _, said := range []string{"replaced on", "NOT REPLACED", "last changed", "(organisation secret)", "date not read"} {
		if strings.Contains(page, said) {
			t.Errorf("the answer says %q", said)
		}
	}
	for _, path := range c.asked() {
		if strings.Contains(path, "secrets") || strings.Contains(path, "environments") {
			t.Errorf("GitHub was asked for %s", path)
		}
	}

	// The copy of the project is gone.
	if left, _ := os.ReadDir(c.cache); len(left) != 0 {
		t.Errorf("%d folders are left in the cache", len(left))
	}

	// Asking again within the time an answer is kept does not check again.
	before := len(c.asked())
	if again := c.check("ACME/Checkout-API", "/check/ACME/Checkout-API"); again != page {
		t.Error("the second answer differs from the first")
	}
	if after := len(c.asked()); after != before {
		t.Errorf("asking again sent %d more requests to GitHub", after-before)
	}
}

func TestCheckerVerdicts(t *testing.T) {
	c := newFakeChecker(t)
	for project, want := range map[string][]string{
		"docs-site": {"<title>acme/docs-site: UNKNOWN</title>", "<strong>No known attack was found, and not all could be ruled out.</strong>",
			"Nothing was found, but for 1 of the 2 known attacks the files of the project do not record enough to rule it out.",
			"<strong>Why:</strong> package.json has no lockfile"},
		"careful-app": {"<title>acme/careful-app: CLEAR</title>", "<strong>None of the known attacks reached this project.</strong>",
			"The files of the project rule out all 2 known attacks. That says nothing about attacks nobody has reported."},
		"admin-portal": {"<title>acme/admin-portal: LISTED</title>", "<strong>The files of this project name poisoned code.</strong>",
			"yarn.lock names fast-cache 6.0.0"},
		"mobile-backend": {"<title>acme/mobile-backend: POSSIBLE</title>", "<strong>A build of this project may have fetched poisoned code.</strong>"},
	} {
		page := c.check("acme/"+project, "/check/acme/"+project)
		lacks(t, "the answer for "+project, page, want...)
		wellFormed(t, page)
	}
}

// A project that the token can see and the public cannot is answered word
// for word like one that does not exist, and is never fetched.
func TestCheckerDoesNotSayThatAPrivateProjectExists(t *testing.T) {
	c := newFakeChecker(t)
	c.g.repo("checkout-api").private = true
	private := c.check("acme/checkout-api", "/check/acme/checkout-api")
	missing := c.check("acme/no-such-project", "/check/acme/no-such-project")
	lacks(t, "the page for a private project", private, `<p class="problem">GitHub has no public project called acme/checkout-api.</p>`)
	if strings.ReplaceAll(private, "checkout-api", "no-such-project") != missing {
		t.Errorf("a private project and a missing one are answered differently:\n%s\n----\n%s", private, missing)
	}
	for _, path := range c.asked() {
		if path != "/repos/acme/checkout-api" && path != "/repos/acme/no-such-project" {
			t.Errorf("GitHub was asked for %s", path)
		}
	}
	if left, _ := os.ReadDir(c.cache); len(left) != 0 {
		t.Errorf("%d folders are left in the cache", len(left))
	}
}

func TestCheckerRefusesWhatItCannotCheck(t *testing.T) {
	c := newFakeChecker(t)

	// Too large, going by what GitHub says.
	c.g.repo("checkout-api").size = 600 * 1024
	page := c.check("acme/checkout-api", "/check/acme/checkout-api")
	lacks(t, "the page for a large project", page,
		"This project is too large to check here: GitHub gives its size as 600 MB, and this page stops at 500 MB.",
		"You can still check it on your own computer: mad-act scan acme/checkout-api")

	// Not the name of a project. Nothing of it reaches GitHub or git.
	before := len(c.asked())
	for _, typed := range []string{"", "acme", "acme/", "../../etc/passwd", "acme/..", "--upload-pack=touch/x", "acme/checkout api", "https://evil.example/acme/checkout-api",
		"acme/checkout-api?x=<script>", strings.Repeat("a", 300) + "/b"} {
		resp := c.ask(typed)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: status %d, sent to %q", typed, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	// Opening the page of a project does not start a check of it.
	resp, page := c.get("/check/acme/data-pipeline")
	if resp.Header.Get("Refresh") != "" || !strings.Contains(page, "This project has not been checked in the last 15 minutes.") {
		t.Errorf("the page of a project nobody asked for:\n%s", page)
	}
	for _, path := range []string{"/check/acme/a%20b", "/check/-acme/x", "/check/acme/..", "/check/acme/checkout-api/more"} {
		if resp, _ := c.get(path); resp.StatusCode == http.StatusOK {
			t.Errorf("%s: status %d", path, resp.StatusCode)
		}
	}
	if after := len(c.asked()); after != before {
		t.Errorf("%d requests went to GitHub", after-before)
	}

	// Every page tells the browser to load and run nothing.
	resp, _ = c.get("/")
	if policy := resp.Header.Get("Content-Security-Policy"); !strings.Contains(policy, "default-src 'none'") || !strings.Contains(policy, "form-action 'self'") {
		t.Errorf("content security policy: %q", policy)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", resp.Header)
	}
}

func TestCheckerSaysWhenGitHubWillNotAnswer(t *testing.T) {
	c := newFakeChecker(t)
	c.g.limited = true
	page := c.check("acme/checkout-api", "/check/acme/checkout-api")
	lacks(t, "the page", page, "GitHub will not answer more questions from this page until ", "Try again after that.")
}

func TestServeArguments(t *testing.T) {
	for _, args := range [][]string{{"serve", "acme"}, {"serve", "--checks", "0"}, {"serve", "--max-size", "0"}, {"serve", "--addr", "not an address"},
		{"serve", "--per-visitor", "-1"}, {"serve", "--visitor-header", "CF-Connecting-IP"}, {"serve", "--per-visitor", "5", "--visitor-header", "not a header"}} {
		if _, stderr := mustRun(t, 2, args...); !strings.Contains(stderr, "mad-act:") {
			t.Errorf("%v: %s", args, stderr)
		}
	}
	if _, stderr := mustRun(t, 0, "serve", "--help"); !strings.Contains(stderr, "mad-act serve runs the public checker") {
		t.Errorf("help: %s", stderr)
	}
}

// The first line names an address that opens the page. A checker that
// listens on every address of its computer has none of its own, and names
// the one that reaches it from that computer.
func TestStartLineNamesAnAddressToOpen(t *testing.T) {
	for _, c := range []struct {
		listening net.Addr
		want      string
	}{
		{&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8321}, "The checker is at http://127.0.0.1:8321/ and knows 11 incidents. Stop it with Ctrl-C."},
		{&net.TCPAddr{IP: net.IPv6loopback, Port: 8321}, "The checker is at http://[::1]:8321/ and knows 11 incidents. Stop it with Ctrl-C."},
		{&net.TCPAddr{IP: net.IPv4(192, 0, 2, 5), Port: 80}, "The checker is at http://192.0.2.5:80/ and knows 11 incidents. Stop it with Ctrl-C."},
		{&net.TCPAddr{IP: net.IPv6unspecified, Port: 10000}, "The checker is at http://127.0.0.1:10000/ on this computer, and at port 10000 of every address this computer has. It knows 11 incidents. Stop it with Ctrl-C."},
		{&net.TCPAddr{IP: net.IPv4zero, Port: 8321}, "The checker is at http://127.0.0.1:8321/ on this computer, and at port 8321 of every address this computer has. It knows 11 incidents. Stop it with Ctrl-C."},
	} {
		if got := startLine(c.listening, 11); got != c.want {
			t.Errorf("listening on %s:\n got %s\nwant %s", c.listening, got, c.want)
		}
	}
}

// lockedBuffer is written by the checker while the test reads it.
type lockedBuffer struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

// Started as the command starts it, the checker prints an address that
// answers with its first page, and ends by itself when it is stopped.
func TestServeStartsAnswersAndStops(t *testing.T) {
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errs lockedBuffer
	ended := make(chan int, 1)
	go func() {
		ended <- serve(stop, []string{"--addr", "127.0.0.1:0", "--cache", t.TempDir(), "--per-visitor", "5"}, &out, &errs)
	}()

	printed := regexp.MustCompile(`(?m)^The checker is at (http://\S+/) and knows \d+ incidents\. Stop it with Ctrl-C\.$`)
	at := ""
	for end := time.Now().Add(10 * time.Second); at == ""; time.Sleep(10 * time.Millisecond) {
		if m := printed.FindStringSubmatch(out.String()); m != nil {
			at = m[1]
			break
		}
		select {
		case status := <-ended:
			t.Fatalf("the checker ended with status %d before it printed its address\nstdout: %s\nstderr: %s", status, out.String(), errs.String())
		default:
		}
		if time.Now().After(end) {
			t.Fatalf("the checker did not print its address\nstdout: %s\nstderr: %s", out.String(), errs.String())
		}
	}

	resp, err := http.Get(at)
	if err != nil {
		t.Fatalf("the address the checker printed, %s, does not open: %v", at, err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "One visitor may start 5 checks an hour.") {
		t.Errorf("%s: status %d\n%s", at, resp.StatusCode, page)
	}

	cancel()
	select {
	case status := <-ended:
		if status != 0 {
			t.Errorf("stopped, the checker ended with status %d\nstderr: %s", status, errs.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the checker did not end when it was stopped")
	}
}
