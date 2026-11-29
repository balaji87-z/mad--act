package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
	"github.com/balaji87-z/mad-act/internal/history"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/report"
	"github.com/balaji87-z/mad-act/internal/scan"
)

const scanUsage = `mad-act scan checks the projects of a GitHub organisation or user.

Usage:
  mad-act scan [options] owner ...
  mad-act scan [options] owner/project ...

It reads every project's files from GitHub, on every branch and pull
request and in every earlier commit, as "mad-act check" reads them from
disk. Then it reads the build records:

  - which builds ran while the poisoned version could be downloaded, and
    on which commit, so the lockfile is read exactly as each build had it
  - whether the install step of each build finished, which is what makes a
    project CONFIRMED
  - the build logs, for traces of the malware, for the commit that a
    build step's label pointed at when the build ran, and for the list of
    installed packages when a build prints one ("npm ls --all")
  - the names of the stored secrets and the date each was last changed, to
    show which of the secrets in reach have been replaced since

Every request is a read. The tool never sees the value of a secret.

The token is taken from the environment: MAD_ACT_GITHUB_TOKEN, or GH_TOKEN,
or GITHUB_TOKEN. Make a fine-grained token with read-only access to
Contents, Actions, Secrets and Environments (and, for an organisation, its
Secrets). Read-only access to Checks and Commit statuses also lets it say
when another build system, such as CircleCI, built a commit whose lockfile
names a poisoned version. With the GitHub command-line tool installed, this
works too:

  GH_TOKEN=$(gh auth token) mad-act scan acme

Without a token only public projects are read, without logs or secret
dates, and GitHub allows 60 requests an hour.

Options:
  --incident path   an incident file, or a folder of them (may be repeated);
                    without it, the incidents built into the tool are used
  --forks           also scan copies of other people's projects
  --no-logs         do not read build logs
  --cache folder    where the projects' commits are kept between scans
                    (default: mad-act/repos in the user's cache folder)
  --api-url url     the API of a GitHub Enterprise Server, such as
                    https://github.example.com/api/v3
  --rebuild-tree    for a project without a lockfile, or one whose builds
                    installed with a package.json that its lockfile had not
                    caught up with, work out from the npm registry which
                    packages it would have installed during the attack; this
                    sends the names of its packages to the registry
  --registry-url url
                    (with --rebuild-tree) ask a mirror instead of
                    registry.npmjs.org
  --state folder    keep the tool's own record of builds there: every scan
                    writes down the builds it has not seen before (time,
                    commit, jobs, how their steps ended, the names of their
                    secrets, the commit each build step ran, and the list
                    of installed packages when a build prints one), and
                    reads builds from it that GitHub has deleted since
  --record-requests n
                    the most requests one scan spends on that record
                    (default 1500); a scan that runs out carries on next
                    time
  --as-of moment    scan as if it were this day (2026-01-14) or moment
                    (2026-01-14T10:00:00Z): builds made after it are not read
  --all             also list clear projects and incidents
  --guides          add, at the end, the steps for replacing each kind of
                    secret the report lists (see "mad-act guide --help")
  --json            print the results as JSON

Exit status: 0 when no project is CONFIRMED, LISTED or POSSIBLE, 1 when one
is, 2 when the scan could not run or a project could not be read.
`

// scanTimeout bounds one scan, so a scheduled job cannot hang.
const scanTimeout = 2 * time.Hour

var target = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(/[A-Za-z0-9._-]+)?$`)

// scanRetryWait is the pause before GitHub is asked again after a failure.
// Zero leaves the client's own pause; the tests shorten it.
var scanRetryWait time.Duration

func runScan(args []string, stdout, stderr io.Writer) int {
	var all, guides, asJSON *bool
	done, status := scanFor("scan", scanUsage, args, stderr, func(fs *flag.FlagSet) {
		all = fs.Bool("all", false, "")
		guides = fs.Bool("guides", false, "")
		asJSON = fs.Bool("json", false, "")
	})
	if done == nil {
		return status
	}
	defer done.done()
	if err := output(stdout, done.run, report.Options{All: *all, Guides: *guides}, *asJSON); err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	return done.status(stderr)
}

// scanned is a finished scan of GitHub.
type scanned struct {
	run       report.Run
	outcome   *scan.Outcome
	incidents []*incident.Incident
	client    *github.Client
	now       time.Time
	// ctx carries the time limit of the command, and done ends it.
	ctx  context.Context
	done context.CancelFunc
}

// status is the exit status of a command that scanned: 2 when a project
// could not be read, 1 when one is CONFIRMED, LISTED or POSSIBLE.
func (s *scanned) status(stderr io.Writer) int {
	switch {
	case len(s.outcome.Summary.Failed) > 0:
		fmt.Fprintf(stderr, "mad-act: %d of the projects could not be read; the report does not cover them\n", len(s.outcome.Summary.Failed))
		return 2
	case worst(s.outcome.Results) >= check.Possible:
		return 1
	}
	return 0
}

// scanFor runs a scan of GitHub for the command of the given name, which
// may add options of its own. When the scan did not run it returns nil and
// the exit status.
func scanFor(name, usage string, args []string, stderr io.Writer, more func(*flag.FlagSet)) (*scanned, int) {
	fs := newFlagSet(name, stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var incidentPaths paths
	fs.Var(&incidentPaths, "incident", "")
	forks := fs.Bool("forks", false, "")
	noLogs := fs.Bool("no-logs", false, "")
	cache := fs.String("cache", "", "")
	apiURL := fs.String("api-url", "", "")
	asOfText := fs.String("as-of", "", "")
	state := fs.String("state", "", "")
	recordRequests := fs.Int("record-requests", 0, "")
	rebuild := fs.Bool("rebuild-tree", false, "")
	registryURL := fs.String("registry-url", "", "")
	more(fs)
	targets, err := parse(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil, 0
	}
	if err != nil {
		return nil, 2
	}
	fail := func(err error) (*scanned, int) {
		fmt.Fprintln(stderr, "mad-act:", err)
		return nil, 2
	}
	if len(targets) == 0 {
		return fail(fmt.Errorf(`%s needs an organisation, a user or a project, as in "mad-act %s acme" (see "mad-act %s --help")`, name, name, name))
	}
	for _, t := range targets {
		if !target.MatchString(t) {
			return fail(fmt.Errorf("%q is not an organisation or user (acme) or a project (acme/checkout-api)", t))
		}
	}
	now := time.Now()
	if *asOfText != "" {
		if now, err = parseMoment(*asOfText); err != nil {
			return fail(fmt.Errorf("--as-of %q is not a day such as 2026-01-14 or a moment such as 2026-01-14T10:00:00Z", *asOfText))
		}
	}
	if *cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return fail(fmt.Errorf("no cache folder to keep the projects' commits in (%v); name one with --cache", err))
		}
		*cache = filepath.Join(dir, "mad-act", "repos")
	}
	incidents, err := loadIncidents(incidentPaths)
	if err != nil {
		return fail(err)
	}

	token := githubToken()
	logs := !*noLogs
	if token == "" {
		fmt.Fprintln(stderr, "mad-act: no token in MAD_ACT_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN: reading public projects only, without build logs or secret dates")
		logs = false
	}
	client := github.New(*apiURL, token)
	client.RetryWait = scanRetryWait

	progress := progressTo(stderr)

	// The time limit covers what the command does after the scan as well.
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	fail = func(err error) (*scanned, int) {
		cancel()
		fmt.Fprintln(stderr, "mad-act:", err)
		return nil, 2
	}
	options := scan.Options{Client: client, Cache: *cache, Forks: *forks, Logs: logs, Now: now, Progress: progress}
	options.Check.Now = now
	if *state != "" {
		options.History = &history.Store{Dir: *state}
		options.HistoryRequests = *recordRequests
	}
	if *rebuild {
		options.Check.Trees = newTrees(ctx, *registryURL, now)
	}
	outcome, err := scan.Run(ctx, targets, incidents, options)
	if err != nil {
		return fail(err)
	}
	if outcome.Summary.Projects == 0 && len(outcome.Summary.Failed) == 0 {
		return fail(errors.New("no project to scan: the owner has none, or the token may not see them"))
	}

	run := report.Run{Projects: outcome.Summary.Projects, HistoryRead: outcome.Summary.Projects, Scan: &outcome.Summary}
	for _, inc := range incidents {
		in := report.NewIncident(inc, outcome.Results[inc.ID], nil)
		in.Measure(now)
		run.Incidents = append(run.Incidents, in)
	}
	return &scanned{run: run, outcome: outcome, incidents: incidents, client: client, now: now, ctx: ctx, done: cancel}, 0
}

// githubToken takes the token for GitHub from the environment, or returns
// "" when there is none.
func githubToken() string {
	for _, name := range []string{"MAD_ACT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"} {
		if token := os.Getenv(name); token != "" {
			return token
		}
	}
	return ""
}

// progressTo returns what tells a person at a terminal what a scan is
// doing, or nil when stderr is not a terminal: it is not written into the
// output of a scheduled job.
func progressTo(stderr io.Writer) func(string, ...any) {
	f, ok := stderr.(*os.File)
	if !ok {
		return nil
	}
	if info, err := f.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(f, "mad-act: "+format+"\n", args...)
	}
}
