// Package checker serves the public checker: a few web pages on which
// anyone names a public project on GitHub and reads whether a known attack
// reached it.
//
// It is built to be reachable by strangers. A check costs requests to
// GitHub, disk and time, so every one of those has a limit; a project that
// is not public is answered exactly like one that does not exist; and
// nothing a visitor sends is used for anything but the name of a project.
package checker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/report"
	"github.com/balaji87-z/mad-act/internal/scan"
)

// Server checks public projects on request.
type Server struct {
	// NewClient makes the client for one check. Each check has its own, so
	// that its requests are counted apart.
	NewClient func() *github.Client
	Incidents []*incident.Incident
	// Cache is the folder a project is fetched into for its check. The
	// copy is deleted when the check ends.
	Cache string
	// MaxSize is the largest project that is checked, in megabytes, going
	// by the size GitHub gives for it.
	MaxSize int
	// Timeout is how long one check may take.
	Timeout time.Duration
	// Keep is how long an answer is shown before the project is checked
	// afresh.
	Keep time.Duration
	// Checks is how many projects are checked at once, and Waiting how
	// many more may wait for a place.
	Checks, Waiting int
	// PerVisitor is how many checks one visitor may start in an hour; 0
	// means any number. Opening a page, or asking for a project whose
	// answer is still kept, starts none.
	PerVisitor int
	// VisitorHeader names the request header in which the proxy in front
	// of this server gives the visitor's address. Empty means there is no
	// proxy, and the address of the connection is the visitor's. Name a
	// header only when every request comes through a proxy that writes it:
	// a visitor who reaches the server directly can write anything in it.
	VisitorHeader string
	// Tool is the version of the tool.
	Tool string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Log is told about each check; nil means nobody is.
	Log func(format string, args ...any)

	once  sync.Once
	site  report.CheckerSite
	slots chan struct{}
	// life ends when the server is closed, and every check with it.
	life    context.Context
	end     context.CancelFunc
	working sync.WaitGroup

	mu   sync.Mutex
	jobs map[string]*job
	seq  int
	// visits holds, for each visitor, when they started a check in the
	// last hour. It is kept in memory only and never written to the log.
	visits map[string][]time.Time
	tally  tally
	// told is the tally the log last had.
	told tally
	// noHeader is set once the log has said that a request came without
	// the header that should name the visitor.
	noHeader sync.Once
}

// perVisitorWindow is the time over which a visitor's checks are counted.
const perVisitorWindow = time.Hour

// tallyEvery is how often the log is given the counts, when they changed.
var tallyEvery = time.Minute

// tally counts what the checker did since it started. It counts checks
// and never who asked for them.
type tally struct {
	started, answered, unanswered int
	// overLimit and busy count the times a visitor was turned away: for
	// having started as many checks as one visitor may, and for there
	// being no room.
	overLimit, busy int
}

func (t tally) String() string {
	return fmt.Sprintf("%s since the start: %d answered, %d not, %d waiting or under way; visitors turned away %s at the limit for one visitor and %s for want of room",
		countOf(t.started, "check"), t.answered, t.unanswered, t.started-t.answered-t.unanswered, times(t.overLimit), times(t.busy))
}

// refresh is how often, in seconds, the page of a running check loads
// again.
const refresh = 3

const (
	waiting = iota
	running
	done
	failed
)

// job is one check of one project.
type job struct {
	key  string // owner/project in small letters
	name string // as the visitor wrote it, or as GitHub spells it once known
	seq  int

	state    int
	started  time.Time
	finished time.Time
	// page is the answer, and problem and hint say why there is none.
	page, problem, hint string
}

func (s *Server) init() {
	s.once.Do(func() {
		if s.Checks < 1 {
			s.Checks = 2
		}
		if s.Waiting < 0 {
			s.Waiting = 0
		}
		if s.Now == nil {
			s.Now = time.Now
		}
		if s.Log == nil {
			s.Log = func(string, ...any) {}
		}
		s.slots = make(chan struct{}, s.Checks)
		s.jobs = map[string]*job{}
		s.visits = map[string][]time.Time{}
		s.life, s.end = context.WithCancel(context.Background())
		// A copy left behind by a run that was killed is of no use to
		// this one.
		if left, err := filepath.Glob(filepath.Join(s.Cache, "check-*")); err == nil {
			for _, dir := range left {
				os.RemoveAll(dir)
			}
		}
		limits := fmt.Sprintf("A check is stopped after %s, and a project that GitHub gives as larger than %d MB is not checked: run mad-act yourself for those.",
			report.Span(s.Timeout), s.MaxSize)
		s.site = report.NewCheckerSite(s.Tool, s.Incidents, s.Keep, limits)
		if s.PerVisitor > 0 {
			s.site.PerVisitor = fmt.Sprintf("One visitor may start %s an hour. To count them, the address a check was asked from is remembered for an hour, in memory; it is never written down, and the log of this page holds no address.",
				countOf(s.PerVisitor, "check"))
		}
		s.working.Add(1)
		go s.keepHouse()
	})
}

// keepHouse forgets the visitors whose checks are more than an hour old,
// and gives the log the counts when they changed.
func (s *Server) keepHouse() {
	defer s.working.Done()
	tick := time.NewTicker(tallyEvery)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
		case <-s.life.Done():
			return
		}
		s.mu.Lock()
		now := s.Now()
		for who := range s.visits {
			s.recent(who, now)
		}
		s.tell()
		s.mu.Unlock()
	}
}

// tell gives the log the counts if they changed since it last had them.
// The caller holds the lock.
func (s *Server) tell() {
	if s.tally != s.told {
		s.told = s.tally
		s.Log("%s", s.tally)
	}
}

// Close stops the checks that are running or waiting, and waits for them
// to delete the copies they made.
func (s *Server) Close() {
	s.init()
	s.end()
	s.working.Wait()
	s.mu.Lock()
	s.tell()
	s.mu.Unlock()
}

// Handler serves the pages.
func (s *Server) Handler() http.Handler {
	s.init()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("POST /check", s.start)
	mux.HandleFunc("GET /check/{owner}/{project}", s.show)
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "User-agent: *\nDisallow: /check\n")
	})
	return s.guarded(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		// The pages hold names that come out of other people's projects.
		// They are escaped, and the browser is told as well that nothing
		// but the page's own style and its own form may be used.
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		req.Body = http.MaxBytesReader(w, req.Body, 4096)
		mux.ServeHTTP(w, req)
	}))
}

// guarded serves the pages of next, and when one of them breaks off it
// says so in the log itself. Left to the web server, the log would get the
// address the request came from, which the first page says it never holds.
func (s *Server) guarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		defer func() {
			broke := recover()
			if broke == nil {
				return
			}
			if broke == http.ErrAbortHandler {
				panic(broke)
			}
			s.Log("a page broke off: %v\n%s", broke, debug.Stack())
			http.Error(w, "The page could not be written.", http.StatusInternalServerError)
		}()
		next.ServeHTTP(w, req)
	})
}

func (s *Server) send(w http.ResponseWriter, status int, page string, err error) {
	if err != nil {
		s.Log("writing a page: %v", err)
		http.Error(w, "The page could not be written.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprint(w, page)
}

func (s *Server) home(w http.ResponseWriter, _ *http.Request) {
	page, err := report.CheckerHome(s.site, "", "")
	s.send(w, http.StatusOK, page, err)
}

// start takes the form: it starts a check, unless one for the project is
// running or was finished a short while ago, and sends the visitor to the
// page of the project.
func (s *Server) start(w http.ResponseWriter, req *http.Request) {
	typed := strings.TrimSpace(req.PostFormValue("project"))
	name, err := Project(typed)
	if err != nil {
		if len(typed) > 200 {
			typed = ""
		}
		page, pageErr := report.CheckerHome(s.site, typed, capital(err.Error())+".")
		s.send(w, http.StatusBadRequest, page, pageErr)
		return
	}
	switch room, wait := s.submit(name, s.visitor(req)); room {
	case noRoom:
		page, pageErr := report.CheckerProblem(s.site, name, "Too many projects are being checked just now.", "Try again in a few minutes.")
		w.Header().Set("Retry-After", "120")
		s.send(w, http.StatusServiceUnavailable, page, pageErr)
	case atLimit:
		minutes := int((wait + time.Minute - 1) / time.Minute)
		problem := fmt.Sprintf("%s started from your address in the last hour, and this page starts no more than that for one visitor.",
			countVerb(s.PerVisitor, "check was", "checks were"))
		hint := fmt.Sprintf("Try again in %s. People who share your network count as one visitor. You can still check it on your own computer: mad-act scan %s",
			countOf(minutes, "minute"), name)
		page, pageErr := report.CheckerProblem(s.site, name, problem, hint)
		w.Header().Set("Retry-After", fmt.Sprint(minutes*60))
		s.send(w, http.StatusTooManyRequests, page, pageErr)
	default:
		http.Redirect(w, req, pathOf(name), http.StatusSeeOther)
	}
}

// visitor says who a request is from, for counting the checks they start:
// their address, or for the long addresses, of which one visitor has many,
// the part that their network was given.
func (s *Server) visitor(req *http.Request) string {
	if s.PerVisitor <= 0 {
		return ""
	}
	if s.VisitorHeader != "" {
		if values := req.Header.Values(s.VisitorHeader); len(values) > 0 {
			// A list of addresses grows at its end, by one for each proxy
			// the request came through. The last was written by the proxy
			// in front of this server; the ones before it may have been
			// sent by the visitor.
			list := strings.Split(values[len(values)-1], ",")
			if addr, err := netip.ParseAddr(strings.TrimSpace(list[len(list)-1])); err == nil {
				return network(addr)
			}
		}
		s.noHeader.Do(func() {
			s.Log("a request came without an address in the header %s: until the proxy sends it, all visitors are counted as the one the connection comes from", s.VisitorHeader)
		})
	}
	if at, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		return network(at.Addr())
	}
	return req.RemoteAddr
}

func network(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

func pathOf(name string) string {
	owner, project, _ := strings.Cut(name, "/")
	return "/check/" + url.PathEscape(owner) + "/" + url.PathEscape(project)
}

// show is the page of one project: its answer, or how far its check is.
// Opening the page never starts a check, so that a link to an answer, or a
// program that follows links, cannot be used to make this server work.
func (s *Server) show(w http.ResponseWriter, req *http.Request) {
	name, err := Project(req.PathValue("owner") + "/" + req.PathValue("project"))
	if err != nil {
		http.NotFound(w, req)
		return
	}
	s.mu.Lock()
	j := s.fresh(strings.ToLower(name))
	var view job
	ahead := 0
	if j != nil {
		view = *j
		for _, other := range s.jobs {
			if other.state == waiting && other.seq < j.seq {
				ahead++
			}
		}
	}
	now := s.Now()
	s.mu.Unlock()

	switch {
	case j == nil:
		page, err := report.CheckerProblem(s.site, name, "This project has not been checked in the last "+s.site.Keep+".", "Press Check to check it now.")
		s.send(w, http.StatusOK, page, err)
	case view.state == waiting:
		detail := "It is next."
		if ahead > 0 {
			detail = fmt.Sprintf("%s ahead of it.", countVerb(ahead, "check is", "checks are"))
		}
		w.Header().Set("Refresh", fmt.Sprint(refresh))
		page, err := report.CheckerWait(s.site, view.name, pathOf(view.name), "Waiting for a free place.", detail, refresh)
		s.send(w, http.StatusOK, page, err)
	case view.state == running:
		detail := fmt.Sprintf("Started %s ago. A small project takes under a minute; a large one can take several.", report.Span(now.Sub(view.started).Round(time.Second)))
		w.Header().Set("Refresh", fmt.Sprint(refresh))
		page, err := report.CheckerWait(s.site, view.name, pathOf(view.name), "Reading the project and its build records.", detail, refresh)
		s.send(w, http.StatusOK, page, err)
	case view.state == failed:
		page, err := report.CheckerProblem(s.site, view.name, view.problem, view.hint)
		s.send(w, http.StatusOK, page, err)
	default:
		s.send(w, http.StatusOK, view.page, nil)
	}
}

// fresh is the job for a project, unless it ended longer ago than answers
// are kept. The caller holds the lock.
func (s *Server) fresh(key string) *job {
	j := s.jobs[key]
	if j != nil && j.state >= done && s.Now().Sub(j.finished) > s.Keep {
		delete(s.jobs, key)
		return nil
	}
	return j
}

// recent lists when a visitor started a check in the last hour, and
// forgets the earlier ones. The caller holds the lock.
func (s *Server) recent(who string, now time.Time) []time.Time {
	starts := s.visits[who]
	for len(starts) > 0 && now.Sub(starts[0]) >= perVisitorWindow {
		starts = starts[1:]
	}
	if len(starts) == 0 {
		delete(s.visits, who)
		return nil
	}
	s.visits[who] = starts
	return starts
}

// What submit found.
const (
	hasJob = iota
	noRoom
	atLimit
)

// submit makes sure there is a job for the project. When there is none it
// starts one, unless there is no room for another, or the visitor has
// started as many as one visitor may; then it also says how long until
// they may start the next.
func (s *Server) submit(name, who string) (int, time.Duration) {
	key := strings.ToLower(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fresh(key) != nil {
		return hasJob, 0
	}
	now := s.Now()
	if s.PerVisitor > 0 {
		if starts := s.recent(who, now); len(starts) >= s.PerVisitor {
			s.tally.overLimit++
			return atLimit, starts[len(starts)-s.PerVisitor].Add(perVisitorWindow).Sub(now)
		}
	}
	busy := 0
	for other, j := range s.jobs {
		switch {
		case j.state < done:
			busy++
		case s.Now().Sub(j.finished) > s.Keep:
			delete(s.jobs, other)
		}
	}
	if busy >= s.Checks+s.Waiting {
		s.tally.busy++
		return noRoom, 0
	}
	if s.PerVisitor > 0 {
		s.visits[who] = append(s.visits[who], now)
	}
	s.tally.started++
	s.seq++
	j := &job{key: key, name: name, seq: s.seq}
	s.jobs[key] = j
	s.working.Add(1)
	go s.run(j)
	return hasJob, 0
}

// run waits for a place and checks the project.
func (s *Server) run(j *job) {
	defer s.working.Done()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-s.life.Done():
		s.mu.Lock()
		s.tally.unanswered++
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	j.state, j.started = running, s.Now()
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(s.life, s.Timeout)
	defer cancel()
	client := s.NewClient()
	answer, err := func() (a *answer, err error) {
		// One project that the tool trips over must not take the page
		// down for everyone else.
		defer func() {
			if r := recover(); r != nil {
				a, err = nil, fmt.Errorf("the check broke off: %v", r)
			}
		}()
		return s.check(ctx, client, j.name)
	}()

	s.mu.Lock()
	defer s.mu.Unlock()
	j.finished = s.Now()
	took := j.finished.Sub(j.started).Round(time.Second)
	if err != nil {
		s.tally.unanswered++
		j.state = failed
		j.problem, j.hint = s.explain(ctx, j.name, err)
		s.Log("%s: not checked after %s and %d requests: %v", j.name, took, client.Requests(), err)
		return
	}
	s.tally.answered++
	j.state, j.name, j.page = done, answer.name, answer.page
	s.Log("%s: %s after %s and %d requests", j.name, answer.verdict, took, client.Requests())
}

type answer struct {
	name, page string
	verdict    check.Verdict
}

// Reasons a project is not checked that the visitor is told in words of
// their own.
var (
	errNotPublic = errors.New("not a public project")
	errEmpty     = errors.New("no commits")
)

type tooLarge struct{ megabytes int }

func (e tooLarge) Error() string { return fmt.Sprintf("%d MB", e.megabytes) }

// check reads one project and writes its answer.
func (s *Server) check(ctx context.Context, client *github.Client, name string) (*answer, error) {
	repo, err := client.Repo(ctx, name)
	var none *github.NoProject
	switch {
	case errors.As(err, &none), err == nil && repo.Private:
		// The same answer for a project that does not exist and for one
		// that this server's token happens to see: a visitor must not
		// learn from this page that a private project exists.
		return nil, errNotPublic
	case err != nil:
		return nil, err
	case repo.Size > s.MaxSize*1024:
		return nil, tooLarge{repo.Size / 1024}
	}

	if err := os.MkdirAll(s.Cache, 0o755); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(s.Cache, "check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	now := s.Now()
	opts := scan.Options{Client: client, Cache: dir, Forks: true, Logs: client.Token != "", Now: now, Workers: 1, PublicOnly: true}
	opts.Check.Now = now
	outcome, err := scan.Run(ctx, []string{repo.FullName}, s.Incidents, opts)
	switch {
	case err != nil:
		return nil, err
	case len(outcome.Summary.Empty) > 0:
		return nil, errEmpty
	case len(outcome.Summary.Failed) > 0:
		return nil, errors.New(outcome.Summary.Failed[0].Reason)
	case outcome.Summary.Projects != 1:
		return nil, errors.New("the project could not be read")
	}

	run := report.Run{Projects: 1, HistoryRead: 1, Scan: &outcome.Summary}
	for _, inc := range s.Incidents {
		run.Incidents = append(run.Incidents, report.NewIncident(inc, outcome.Results[inc.ID], nil))
	}
	page, verdict, err := report.CheckerResult(s.site, run, repo.FullName, repo.HTMLURL, now)
	if err != nil {
		return nil, err
	}
	return &answer{name: repo.FullName, page: page, verdict: verdict}, nil
}

// explain turns the reason a check failed into what the visitor reads.
func (s *Server) explain(ctx context.Context, name string, err error) (problem, hint string) {
	var large tooLarge
	var limited *github.RateLimited
	yourself := "You can still check it on your own computer: mad-act scan " + name
	switch {
	case errors.Is(err, errNotPublic):
		return "GitHub has no public project called " + name + ".", "Check the spelling. A private project cannot be checked here."
	case errors.Is(err, errEmpty):
		return "This project has no commits, so there is nothing to check.", ""
	case errors.As(err, &large):
		return fmt.Sprintf("This project is too large to check here: GitHub gives its size as %d MB, and this page stops at %d MB.", large.megabytes, s.MaxSize), yourself
	case errors.As(err, &limited):
		problem = "GitHub will not answer more questions from this page for now."
		if !limited.Until.IsZero() {
			problem = fmt.Sprintf("GitHub will not answer more questions from this page until %s.", limited.Until.UTC().Format("15:04 UTC"))
		}
		return problem, "Try again after that. " + yourself
	case errors.Is(err, context.DeadlineExceeded), ctx.Err() != nil:
		return fmt.Sprintf("The check took longer than %s and was stopped.", report.Span(s.Timeout)), "The project is probably too large for this page. " + yourself
	}
	return "The project could not be read.", "Try again in a few minutes. " + yourself
}

var (
	projectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
	gitHubPage  = regexp.MustCompile(`^(?i:https?://)?(?i:www\.)?(?i:github\.com)/([^/?#]+)/([^/?#]+)`)
)

// Project reads what a visitor typed as the name of a project on GitHub:
// owner/project, or the address of one of the project's pages. Nothing
// else gets past it, so what is handed on is a name and never an address,
// an option or a path.
func Project(typed string) (string, error) {
	name := strings.TrimSpace(typed)
	if name == "" {
		return "", errors.New("enter a project, as owner/project")
	}
	if m := gitHubPage.FindStringSubmatch(name); m != nil {
		name = m[1] + "/" + m[2]
	}
	name = strings.TrimSuffix(strings.TrimSuffix(name, "/"), ".git")
	_, project, _ := strings.Cut(name, "/")
	if !projectName.MatchString(name) || project == "." || project == ".." {
		return "", errors.New("that is not a project on GitHub: enter it as owner/project, such as expressjs/express")
	}
	return name, nil
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func countOf(n int, thing string) string {
	return countVerb(n, thing, thing+"s")
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

func countVerb(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
