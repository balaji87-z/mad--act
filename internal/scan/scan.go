// Package scan checks the projects of a GitHub organisation, or of a user,
// against the known incidents. On top of what the files say it reads the
// build records: which builds ran, on which commit, how their steps ended
// and what their logs hold. That is what turns "the lockfile names the
// poisoned version" into "a build installed it", or into "no build did".
package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
	"github.com/balaji87-z/mad-act/internal/history"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/project"
)

const (
	// assumedLength is how long a poisoned version is taken to have been
	// downloadable when the incident does not record its removal. The
	// public stores usually remove one within hours.
	assumedLength = 72 * time.Hour

	// usuallyKept is how long GitHub keeps a build unless told otherwise.
	// For an attack older than this the scan first asks whether any build
	// that old is left, which for most projects saves the other questions.
	usuallyKept = 90 * 24 * time.Hour

	// queued is how long before the attack a build may have been created
	// and still have run during it, having waited for a machine.
	queued = 6 * time.Hour

	// logsAtOnce is how many logs of one project are read at the same time.
	logsAtOnce = 8

	// logLimit is the most logs read for one project, so that one very
	// busy project cannot use up the hour's requests.
	logLimit = 400

	// goneEnough is how many logs GitHub must say it no longer holds,
	// with none read, before the rest are taken to be gone as well.
	goneEnough = 8

	// jobsAtOnce is how many builds have their jobs read at the same time.
	jobsAtOnce = 8

	// commitsAsked is the most commits whose builds are asked for one by
	// one. Past that, reading every build of the period is cheaper.
	commitsAsked = 200

	// commitsChecked is the most commits for which the scan asks what
	// other systems reported on them, at two requests each.
	commitsChecked = 25
)

type Options struct {
	Client *github.Client
	// Cache is the folder the repositories are fetched into. A later scan
	// fetches only what changed.
	Cache string
	// Forks also scans repositories that are copies of someone else's.
	Forks bool
	// Logs reads the logs of the builds that ran during an attack.
	Logs bool
	// Now is the time of the scan.
	Now time.Time
	// Workers is how many projects are read at once.
	Workers int
	// Check holds the sources the check of each project may use beyond
	// its files and build records.
	Check check.Options
	// History is the tool's own record of builds, or nil to keep none.
	// With it the scan writes down every build it has not seen before,
	// and reads builds from it that GitHub has deleted since.
	History *history.Store
	// HistoryRequests is the most requests one scan spends on bringing
	// the record up to date. A scan that runs out carries on next time.
	HistoryRequests int
	// Progress is told what the scan is doing; nil means nobody is.
	Progress func(format string, args ...any)
	// PublicOnly keeps the scan to what anyone can read: GitHub is not
	// asked for the names and dates of the stored secrets, whatever the
	// token would be allowed to see.
	PublicOnly bool
}

// Outcome is the result of a scan.
type Outcome struct {
	// Results holds one result per project that was read, by incident ID,
	// in the same order for every incident.
	Results map[string][]check.Result
	Summary Summary
}

// Summary says what the scan covered.
type Summary struct {
	// Targets are the organisations, users and single projects asked for.
	Targets  []string `json:"asked_for"`
	Projects int      `json:"projects_read"`
	// Forks and Empty name the projects that were left out.
	Forks []string `json:"forks_left_out,omitempty"`
	Empty []string `json:"empty_projects,omitempty"`
	// Failed names the projects that could not be read, and why. The scan
	// did not cover them.
	Failed []Failure `json:"could_not_be_read,omitempty"`
	// NoRecords names the projects whose build records could not be read.
	NoRecords []Failure `json:"build_records_not_read,omitempty"`

	Builds   int `json:"builds_read"`
	Logs     int `json:"logs_searched"`
	LogsGone int `json:"logs_no_longer_held,omitempty"`
	// LogsSkipped counts logs left unread because a project had more than
	// the limit.
	LogsSkipped int  `json:"logs_over_the_limit,omitempty"`
	LogsOff     bool `json:"logs_not_asked_for,omitempty"`
	// SecretsUnread names the projects whose secret dates could not be read.
	SecretsUnread []Failure `json:"secret_dates_not_read,omitempty"`
	Requests      int       `json:"requests_to_github"`

	// OwnRecord is set when the scan kept its own record of builds.
	OwnRecord *OwnRecord `json:"own_record,omitempty"`
}

// OwnRecord says what the scan did with the tool's own record of builds.
type OwnRecord struct {
	Folder string `json:"folder"`
	// Added counts the builds written down by this scan, and Held all
	// the builds on record for the projects scanned.
	Added int `json:"builds_added"`
	Held  int `json:"builds_held"`
	// Used counts the builds read from the record because GitHub no
	// longer holds them.
	Used int `json:"builds_read_from_it,omitempty"`
	// Behind names the projects whose record this scan did not bring up
	// to date, having spent the requests it may.
	Behind []string `json:"not_yet_up_to_date,omitempty"`
}

type Failure struct {
	Project string `json:"project"`
	Reason  string `json:"reason"`
}

// Run scans the targets. A target is an organisation or user ("acme") or
// one project ("acme/checkout-api").
func Run(ctx context.Context, targets []string, incidents []*incident.Incident, opts Options) (*Outcome, error) {
	if opts.Workers < 1 {
		opts.Workers = 4
	}
	if opts.Progress == nil {
		opts.Progress = func(string, ...any) {}
	}
	out := &Outcome{Results: map[string][]check.Result{}, Summary: Summary{Targets: targets, LogsOff: !opts.Logs}}

	repos, owners, err := repositories(ctx, targets, opts, &out.Summary)
	if err != nil {
		return nil, err
	}

	s := &scanner{opts: opts, incidents: incidents, wanted: wantedIn(incidents), names: map[string]bool{}}
	if opts.History != nil {
		if opts.HistoryRequests < 1 {
			opts.HistoryRequests = 1500
		}
		s.historyLeft.Store(int64(opts.HistoryRequests))
		out.Summary.OwnRecord = &OwnRecord{Folder: opts.History.Dir}
	}
	for _, inc := range incidents {
		for _, name := range inc.PackageNames() {
			s.names[name] = true
		}
	}

	type done struct {
		results []check.Result // one per incident
		repo    *repoScan
		err     error
		empty   bool
	}
	all := make([]done, len(repos))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				name := repos[i].Name
				if len(owners) > 1 {
					name = repos[i].FullName
				}
				opts.Progress("reading %s (%d of %d)", repos[i].FullName, i+1, len(repos))
				r := &repoScan{scanner: s, repo: repos[i], name: name}
				results, err := r.scan(ctx)
				all[i] = done{results: results, repo: r, err: err, empty: errors.Is(err, errEmpty)}
			}
		}()
	}
	for i := range repos {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	for i, d := range all {
		full := repos[i].FullName
		var limited *github.RateLimited
		switch {
		case d.empty:
			out.Summary.Empty = append(out.Summary.Empty, full)
			continue
		case errors.As(d.err, &limited):
			// Nothing after this point was read either; a report with most
			// of the organisation missing would look like a clean one.
			return nil, d.err
		case d.err != nil:
			out.Summary.Failed = append(out.Summary.Failed, Failure{full, d.err.Error()})
			continue
		}
		out.Summary.Projects++
		for n, inc := range incidents {
			out.Results[inc.ID] = append(out.Results[inc.ID], d.results[n])
		}
		r := d.repo
		out.Summary.Builds += len(r.builds)
		out.Summary.Logs += r.logsRead
		out.Summary.LogsGone += r.logsGone
		out.Summary.LogsSkipped += r.logsSkipped
		if r.recordsProblem != "" {
			out.Summary.NoRecords = append(out.Summary.NoRecords, Failure{full, r.recordsProblem})
		}
		if r.stored != nil && r.stored.problem != "" {
			out.Summary.SecretsUnread = append(out.Summary.SecretsUnread, Failure{full, r.stored.problem})
		}
		if own := out.Summary.OwnRecord; own != nil && r.hist != nil {
			own.Added += r.recorded
			own.Held += len(r.hist.Builds)
			own.Used += len(r.fromRecord)
			if r.behind {
				own.Behind = append(own.Behind, full)
			}
		}
	}
	out.Summary.Requests = opts.Client.Requests()
	return out, nil
}

// repositories lists the repositories the targets name, each once, and the
// owners they belong to. The copies of other people's projects that are
// left out are written into the summary.
func repositories(ctx context.Context, targets []string, opts Options, sum *Summary) ([]github.Repo, map[string]bool, error) {
	var repos []github.Repo
	seen := map[string]bool{}
	owners := map[string]bool{}
	for _, target := range targets {
		var found []github.Repo
		if strings.Contains(target, "/") {
			repo, err := opts.Client.Repo(ctx, target)
			if err != nil {
				return nil, nil, err
			}
			found = []github.Repo{repo}
		} else {
			opts.Progress("listing the projects of %s", target)
			list, err := opts.Client.Repos(ctx, target)
			if err != nil {
				return nil, nil, err
			}
			for _, repo := range list {
				if repo.Fork && !opts.Forks {
					sum.Forks = append(sum.Forks, repo.FullName)
					continue
				}
				found = append(found, repo)
			}
		}
		for _, repo := range found {
			if key := strings.ToLower(repo.FullName); !seen[key] {
				seen[key] = true
				repos = append(repos, repo)
				owner, _, _ := strings.Cut(key, "/")
				owners[owner] = true
			}
		}
	}
	return repos, owners, nil
}

// scanner holds what every project of one scan shares.
type scanner struct {
	opts      Options
	incidents []*incident.Incident
	// wanted are the texts looked for in logs: every trace any incident
	// names.
	wanted [][]byte
	// names are the package names the incidents name.
	names map[string]bool
	// historyLeft is how many requests may still be spent on the tool's
	// own record of builds.
	historyLeft atomic.Int64
}

func wantedIn(incidents []*incident.Incident) [][]byte {
	seen := map[string]bool{}
	var wanted [][]byte
	for _, inc := range incidents {
		for _, list := range [][]string{inc.Traces.Domains, inc.Traces.Strings, inc.Traces.Files} {
			for _, text := range list {
				if text != "" && !seen[text] {
					seen[text] = true
					wanted = append(wanted, []byte(text))
				}
			}
		}
	}
	return wanted
}

var errEmpty = errors.New("the project has no commits")

// repoScan reads one repository. Every answer from GitHub is kept, because
// several incidents usually ask about the same builds.
type repoScan struct {
	*scanner
	repo github.Repo
	name string

	dir     string
	commits *project.Commits
	// missing are commits that GitHub would not hand over.
	missing map[string]bool

	runs   map[[2]int64][]github.Run
	before map[int64]int
	// ofCommit are the builds of single commits, and holding the commits
	// whose lockfile names a poisoned version of an incident, where they
	// are few enough to ask about one by one.
	ofCommit map[string][]github.Run
	holding  map[string][]string
	checks   map[string][]github.Check
	// noneBefore is a moment before which GitHub holds no build of the
	// repository.
	noneBefore time.Time
	jobs       map[int64][]github.Job
	logs       map[int64]*check.Log
	// builds are the builds that were read into any record.
	builds map[int64]bool
	stored *stored

	// hist is the tool's own record of the repository's builds, and
	// fromRecord the builds read from it that GitHub no longer lists.
	hist       *history.Repo
	fromRecord map[int64]*history.Build
	recorded   int
	behind     bool

	// mu guards the jobs, the logs and their counts, which are read
	// several at once.
	mu                                           sync.Mutex
	logsRead, logsGone, logsSkipped, logsStarted int
	recordsProblem                               string
}

// start makes ready what is kept of GitHub's answers about the repository.
func (r *repoScan) start() {
	r.missing = map[string]bool{}
	r.runs = map[[2]int64][]github.Run{}
	r.before = map[int64]int{}
	r.ofCommit = map[string][]github.Run{}
	r.holding = map[string][]string{}
	r.checks = map[string][]github.Check{}
	r.jobs = map[int64][]github.Job{}
	r.logs = map[int64]*check.Log{}
	r.builds = map[int64]bool{}
	r.fromRecord = map[int64]*history.Build{}
}

func (r *repoScan) scan(ctx context.Context) ([]check.Result, error) {
	r.start()

	dir, err := r.fetch(ctx)
	if err != nil {
		return nil, err
	}
	r.dir = dir
	if r.opts.History != nil {
		if r.hist, err = r.opts.History.Load(r.host(), r.repo.FullName); err != nil {
			return nil, fmt.Errorf("reading the tool's own record of builds: %w", err)
		}
	}
	r.commits = project.NewCommits(dir, r.name)
	p, err := r.commits.At("refs/remotes/origin/" + r.repo.DefaultBranch)
	if errors.Is(err, project.ErrNoCommit) {
		return nil, errEmpty
	}
	if err != nil {
		return nil, err
	}

	// Past lockfiles are only worth parsing when they mention a package
	// that some incident names.
	past, err := p.LockfileHistory(
		func(data []byte) bool {
			for name := range r.names {
				if bytes.Contains(data, []byte(name)) {
					return true
				}
			}
			return false
		},
		func(e lockfile.Entry) bool { return r.names[e.Name] })
	if err != nil {
		return nil, err
	}

	// The newest attack is asked about first: once GitHub says it holds no
	// build from before some moment, older attacks need no question at all.
	order := make([]int, len(r.incidents))
	for i := range order {
		order[i] = i
	}
	began := func(i int) time.Time {
		if start := r.incidents[i].Span().Start; start != nil {
			return *start
		}
		return time.Time{}
	}
	sort.SliceStable(order, func(a, b int) bool { return began(order[a]).After(began(order[b])) })
	records := make([]*check.Records, len(r.incidents))
	for _, i := range order {
		inc := r.incidents[i]
		if records[i], err = r.records(ctx, inc, r.opts.Check.FromFiles(inc, p, past), past); err != nil {
			return nil, err
		}
	}

	results := make([]check.Result, len(r.incidents))
	for i, inc := range r.incidents {
		result := r.opts.Check.Project(inc, p, past, records[i])
		result.Path = r.repo.HTMLURL
		if result.Verdict >= check.Possible && len(result.Jobs) > 0 {
			if r.opts.PublicOnly {
				result.StoredUnread = "the scan was kept to what anyone can read"
			} else if err := r.dates(ctx, &result); err != nil {
				return nil, err
			}
		}
		results[i] = result
	}
	if r.hist != nil {
		if err := r.keep(ctx); err != nil {
			return nil, err
		}
	}
	return results, nil
}

// records reads the builds that matter for one incident: the builds made
// during the attack, and, for a project whose files name or allow the
// poisoned version, the later builds of the commits whose lockfile names
// it. fromFiles is the verdict the files give.
func (r *repoScan) records(ctx context.Context, inc *incident.Incident, fromFiles check.Verdict, past []project.PastLockfile) (*check.Records, error) {
	span := inc.Span()
	if span.Start == nil {
		return &check.Records{Problem: "the incident does not say when the attack began"}, nil
	}
	now := r.opts.Now
	start := *span.Start
	during := start.Add(assumedLength)
	if span.End != nil {
		during = *span.End
	}
	if during.After(now) {
		during = now
	}
	to := during
	if fromFiles >= check.Possible {
		to = now
	}
	if !to.After(r.noneBefore) {
		return &check.Records{}, nil
	}
	if now.Sub(to) > usuallyKept {
		upTo := to.Add(time.Second)
		n, err := r.runsBefore(ctx, upTo)
		if err != nil {
			return r.unreadable(err)
		}
		if n == 0 && (r.hist == nil || r.hist.Before(upTo) == 0) {
			r.noneBefore = upTo
			return &check.Records{}, nil
		}
	}

	from := start.Add(-queued)
	runs, err := r.runsBetween(ctx, from, during)
	if err != nil {
		return r.unreadable(err)
	}
	if to.After(during) {
		later, err := r.runsAfter(ctx, inc, past, during, to)
		if err != nil {
			return r.unreadable(err)
		}
		runs = append(runs, later...)
	}
	runs = r.withRecord(runs, from, to)
	rec := &check.Records{}
	if fromFiles >= check.Possible || len(runs) > 0 {
		// Any build from before the attack began shows that the list has
		// no gap at its start, also one from the hours just before it,
		// which are among the builds read above.
		for _, run := range runs {
			if run.Created.Before(start) {
				rec.Complete = true
				break
			}
		}
		if r.hist != nil && r.hist.Before(start) > 0 {
			rec.Complete = true
		}
		if !rec.Complete {
			n, err := r.runsBefore(ctx, from)
			if err != nil {
				return r.unreadable(err)
			}
			rec.Complete = n > 0
		}
	}

	// The jobs of a build are one request each, so several are read at
	// once, before the builds are gone through in order.
	var ask []int64
	for _, run := range runs {
		if r.fromRecord[run.ID] != nil {
			continue
		}
		if run.Created.After(during) {
			if files := r.at(ctx, run.Commit); files == nil || r.opts.Check.FromFiles(inc, files, nil) < check.Possible {
				continue
			}
		}
		ask = append(ask, run.ID)
	}
	if err := r.readJobs(ctx, ask); err != nil {
		return r.unreadable(err)
	}

	if rec.Elsewhere, err = r.elsewhere(ctx, r.holding[inc.ID]); err != nil {
		return r.unreadable(err)
	}

	var wanted []logOf
	for _, run := range runs {
		files := r.at(ctx, run.Commit)
		inAttack := !run.Created.After(during)
		// After the attack only a build whose own files name or allow the
		// poisoned version can matter.
		if !inAttack && (files == nil || r.opts.Check.FromFiles(inc, files, nil) < check.Possible) {
			continue
		}
		out := check.Run{Number: run.Number, URL: run.HTMLURL, Workflow: run.Path, Commit: run.Commit, Started: run.Created, Files: files}
		if kept := r.fromRecord[run.ID]; kept != nil {
			r.builds[run.ID] = true
			out.Jobs = r.keptJobs(kept)
			rec.Kept++
			rec.Runs = append(rec.Runs, out)
			continue
		}
		jobs, err := r.jobsOf(ctx, run.ID)
		if err != nil {
			return r.unreadable(err)
		}
		r.builds[run.ID] = true
		for _, job := range jobs {
			rj := check.RunJob{Name: job.Name, Conclusion: job.Conclusion}
			if job.Started != nil {
				rj.Started = *job.Started
			}
			if job.Completed != nil {
				rj.Ended = *job.Completed
			}
			for _, step := range job.Steps {
				rj.Steps = append(rj.Steps, check.RunStep{Name: step.Name, Conclusion: step.Conclusion})
			}
			if inAttack && r.opts.Logs && job.Conclusion != "skipped" {
				wanted = append(wanted, logOf{len(rec.Runs), len(out.Jobs), job.ID})
			}
			out.Jobs = append(out.Jobs, rj)
		}
		rec.Runs = append(rec.Runs, out)
	}

	// The logs are the slow part, one request each, so several are read
	// at once.
	logs := make([]*check.Log, len(wanted))
	errs := make([]error, len(wanted))
	var wg sync.WaitGroup
	limit := make(chan struct{}, logsAtOnce)
	// The newest first: GitHub deletes logs by age, so once the newest are
	// gone the older ones need not be asked for.
	for i := len(wanted) - 1; i >= 0; i-- {
		w := wanted[i]
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			logs[i], errs[i] = r.log(ctx, w.id, true)
		}()
	}
	wg.Wait()
	for i, w := range wanted {
		if errs[i] != nil {
			return r.unreadable(errs[i])
		}
		rec.Runs[w.run].Jobs[w.job].Log = logs[i]
	}
	return rec, nil
}

// logOf says which job of which build a log belongs to.
type logOf struct {
	run, job int
	id       int64
}

// unreadable turns a refusal by GitHub into a record that says so. Any
// other failure stops the scan of the project, because a report made from
// half the records would look like a clean one.
func (r *repoScan) unreadable(err error) (*check.Records, error) {
	var limited *github.RateLimited
	if errors.As(err, &limited) || !(github.Denied(err) || github.NotFound(err)) {
		return nil, err
	}
	r.recordsProblem = "the token may not read this project's builds, or it has GitHub Actions switched off"
	return &check.Records{Problem: r.recordsProblem}, nil
}

func (r *repoScan) runsBetween(ctx context.Context, from, to time.Time) ([]github.Run, error) {
	key := [2]int64{from.Unix(), to.Unix()}
	if runs, ok := r.runs[key]; ok {
		return runs, nil
	}
	runs, err := r.opts.Client.Runs(ctx, r.repo.FullName, from, to)
	if err != nil {
		return nil, err
	}
	r.runs[key] = runs
	return runs, nil
}

// runsAfter returns the builds made after the attack, up to a moment, that
// can still matter: the ones of a commit whose lockfile names a poisoned
// version, which a cache or a mirror can hand out long after the public
// store removed it. They are asked for commit by commit. Where that would
// be more requests than reading every build since, every build is read.
func (r *repoScan) runsAfter(ctx context.Context, inc *incident.Incident, past []project.PastLockfile, after, to time.Time) ([]github.Run, error) {
	var named []project.PastLockfile
	for _, pl := range past {
		for _, e := range pl.Entries {
			if inc.IsBad(e.Name, e.Version) {
				named = append(named, pl)
				break
			}
		}
	}
	commits, ok, err := r.commits.Holding(named, commitsAsked)
	if err != nil {
		return nil, err
	}
	if !ok {
		return r.runsBetween(ctx, after.Add(time.Second), to)
	}
	r.holding[inc.ID] = commits
	var runs []github.Run
	seen := map[int64]bool{}
	for _, commit := range commits {
		of, err := r.runsOf(ctx, commit)
		if err != nil {
			return nil, err
		}
		for _, run := range of {
			if run.Created.After(after) && !run.Created.After(to) && !seen[run.ID] {
				seen[run.ID] = true
				runs = append(runs, run)
			}
		}
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].Created.Before(runs[j].Created) })
	return runs, nil
}

// elsewhere asks what systems other than GitHub Actions reported on the
// commits whose lockfile names a poisoned version. A project often builds
// somewhere else as well, or only there, and GitHub is told how it went.
// A token that may not read this is not a reason to stop.
func (r *repoScan) elsewhere(ctx context.Context, commits []string) ([]check.Elsewhere, error) {
	if len(commits) > commitsChecked {
		return nil, nil
	}
	var found []check.Elsewhere
	for _, commit := range commits {
		checks, ok := r.checks[commit]
		if !ok {
			var err error
			checks, err = r.opts.Client.ChecksOf(ctx, r.repo.FullName, commit)
			if github.Denied(err) || github.NotFound(err) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			r.checks[commit] = checks
		}
		for _, c := range checks {
			found = append(found, check.Elsewhere{Commit: commit, Name: c.Name, System: c.System, State: c.State, At: c.At})
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].At.Before(found[j].At) })
	return found, nil
}

func (r *repoScan) runsOf(ctx context.Context, commit string) ([]github.Run, error) {
	if runs, ok := r.ofCommit[commit]; ok {
		return runs, nil
	}
	runs, err := r.opts.Client.RunsOf(ctx, r.repo.FullName, commit)
	if err != nil {
		return nil, err
	}
	r.ofCommit[commit] = runs
	return runs, nil
}

// readJobs reads the jobs of the builds that are not read yet, several at
// once.
func (r *repoScan) readJobs(ctx context.Context, builds []int64) error {
	var wg sync.WaitGroup
	limit := make(chan struct{}, jobsAtOnce)
	errs := make([]error, len(builds))
	for i, id := range builds {
		r.mu.Lock()
		_, done := r.jobs[id]
		r.mu.Unlock()
		if done {
			continue
		}
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			_, errs[i] = r.jobsOf(ctx, id)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *repoScan) runsBefore(ctx context.Context, t time.Time) (int, error) {
	if n, ok := r.before[t.Unix()]; ok {
		return n, nil
	}
	n, err := r.opts.Client.RunsBefore(ctx, r.repo.FullName, t)
	if err != nil {
		return 0, err
	}
	r.before[t.Unix()] = n
	return n, nil
}

func (r *repoScan) jobsOf(ctx context.Context, run int64) ([]github.Job, error) {
	r.mu.Lock()
	jobs, ok := r.jobs[run]
	r.mu.Unlock()
	if ok {
		return jobs, nil
	}
	jobs, err := r.opts.Client.Jobs(ctx, r.repo.FullName, run)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.jobs[run] = jobs
	r.mu.Unlock()
	return jobs, nil
}

// at returns the project as a commit left it, or nil when the commit cannot
// be had. A build can run on a commit that no branch holds any more; GitHub
// usually still hands it over when asked for by its ID.
func (r *repoScan) at(ctx context.Context, commit string) *project.Project {
	if r.missing[commit] {
		return nil
	}
	p, err := r.commits.At(commit)
	if errors.Is(err, project.ErrNoCommit) && r.fetchCommit(ctx, commit) == nil {
		p, err = r.commits.At(commit)
	}
	if err != nil {
		r.missing[commit] = true
		return nil
	}
	return p
}

// stored is what GitHub records about the secrets a repository can use.
type stored struct {
	repo, org []github.Secret
	envs      map[string][]github.Secret
	problem   string
}

// dates adds, for every secret in reach of the result's jobs, when GitHub
// last recorded a change to it.
func (r *repoScan) dates(ctx context.Context, result *check.Result) error {
	refused := func(err error) (bool, error) {
		if err == nil {
			return false, nil
		}
		var limited *github.RateLimited
		if errors.As(err, &limited) || !(github.Denied(err) || github.NotFound(err)) {
			return false, err
		}
		return true, nil
	}
	if r.stored == nil {
		r.stored = &stored{envs: map[string][]github.Secret{}}
		var err error
		r.stored.repo, err = r.opts.Client.RepoSecrets(ctx, r.repo.FullName)
		if err == nil {
			r.stored.org, err = r.opts.Client.OrgSecrets(ctx, r.repo.FullName)
		}
		if no, err := refused(err); err != nil {
			return err
		} else if no {
			r.stored.problem = "the token may not read the names and dates of this project's secrets"
		}
	}
	if r.stored.problem != "" {
		result.StoredUnread = r.stored.problem
		return nil
	}

	seen := map[[2]string]bool{}
	add := func(s github.Secret, where string) {
		if !seen[[2]string{s.Name, where}] {
			seen[[2]string{s.Name, where}] = true
			result.Stored = append(result.Stored, check.Stored{Name: s.Name, Where: where, Changed: s.Updated})
		}
	}
	for _, job := range result.Jobs {
		var env []github.Secret
		if job.Environment != "" && !strings.Contains(job.Environment, "${{") {
			list, ok := r.stored.envs[job.Environment]
			if !ok {
				var err error
				list, err = r.opts.Client.EnvSecrets(ctx, r.repo.FullName, job.Environment)
				if no, err := refused(err); err != nil {
					return err
				} else if no {
					result.StoredUnread = "the token may not read the secrets of the project's deployment environments"
				}
				r.stored.envs[job.Environment] = list
			}
			env = list
		}
		// A job gets the environment's secret when one has the name, or
		// else the repository's, or else the organisation's.
		levels := []struct {
			list  []github.Secret
			where string
		}{{env, "environment " + job.Environment}, {r.stored.repo, "repository"}, {r.stored.org, "organisation"}}
		if job.AllSecrets {
			taken := map[string]bool{}
			for _, level := range levels {
				for _, s := range level.list {
					if !taken[s.Name] {
						taken[s.Name] = true
						add(s, level.where)
					}
				}
			}
			continue
		}
		for _, name := range job.Secrets {
		find:
			for _, level := range levels {
				for _, s := range level.list {
					if strings.EqualFold(s.Name, name) {
						s.Name = name
						add(s, level.where)
						break find
					}
				}
			}
		}
	}
	sort.SliceStable(result.Stored, func(i, j int) bool { return result.Stored[i].Name < result.Stored[j].Name })
	return nil
}

// describe is used in messages about one repository.
func (r *repoScan) describe(what string, err error) error {
	return fmt.Errorf("%s %s: %w", what, r.repo.FullName, err)
}
