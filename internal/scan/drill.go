package scan

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
	"github.com/balaji87-z/mad-act/internal/project"
)

// DrillBuilds is the most builds a drill reads for one project, the newest
// first, at one request each. A project that builds more often than that
// has shown how often it installs long before the list ends.
const DrillBuilds = 50

// Drilled is the result of a fire drill.
type Drilled struct {
	// Projects holds one exposure per project that was read.
	Projects []check.Exposure
	Summary  Summary
}

// Drill pretends a package is poisoned today and works out, for every
// project of the targets, which build jobs would run it and what they
// hold. It reads the files of each project's main branch as they are now.
// For the projects with a job that would run it, it also reads the builds
// of the last days, which show how often those jobs really install it, and
// the names of the stored secrets. days below 1 reads no builds.
//
// Like a scan, it sends GitHub nothing but requests to read.
func Drill(ctx context.Context, targets []string, pretend check.Pretend, days int, opts Options) (*Drilled, error) {
	if opts.Workers < 1 {
		opts.Workers = 4
	}
	if opts.Progress == nil {
		opts.Progress = func(string, ...any) {}
	}
	out := &Drilled{Summary: Summary{Targets: targets, LogsOff: true}}
	repos, owners, err := repositories(ctx, targets, opts, &out.Summary)
	if err != nil {
		return nil, err
	}

	all, err := readEach(ctx, repos, owners, opts, func(r *repoScan) (check.Exposure, error) {
		return r.drill(ctx, pretend, days)
	})
	if err != nil {
		return nil, err
	}
	for _, d := range covered(all, &out.Summary) {
		out.Projects = append(out.Projects, d.found)
		if d.found.StoredUnread != "" {
			out.Summary.SecretsUnread = append(out.Summary.SecretsUnread, Failure{d.repo.repo.FullName, d.found.StoredUnread})
		}
	}
	out.Summary.Requests = opts.Client.Requests()
	return out, nil
}

// reading is what reading one repository for a drill came to.
type reading[T any] struct {
	found T
	repo  *repoScan
	err   error
}

// readEach reads every repository with read, several at a time, and gives
// the answers in the order of the repositories.
func readEach[T any](ctx context.Context, repos []github.Repo, owners map[string]bool, opts Options, read func(*repoScan) (T, error)) ([]reading[T], error) {
	s := &scanner{opts: opts}
	all := make([]reading[T], len(repos))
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
				found, err := read(r)
				all[i] = reading[T]{found: found, repo: r, err: err}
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
	for _, d := range all {
		// Nothing after the limit was read either; a drill with most of the
		// organisation missing would look like a small one.
		var limited *github.RateLimited
		if errors.As(d.err, &limited) {
			return nil, d.err
		}
	}
	return all, nil
}

// covered writes into the summary which repositories were read and which
// were not, and returns the ones that were.
func covered[T any](all []reading[T], sum *Summary) []reading[T] {
	var read []reading[T]
	for _, d := range all {
		full := d.repo.repo.FullName
		switch {
		case errors.Is(d.err, errEmpty):
			sum.Empty = append(sum.Empty, full)
			continue
		case d.err != nil:
			sum.Failed = append(sum.Failed, Failure{full, d.err.Error()})
			continue
		}
		sum.Projects++
		sum.Builds += len(d.repo.builds)
		if d.repo.recordsProblem != "" {
			sum.NoRecords = append(sum.NoRecords, Failure{full, d.repo.recordsProblem})
		}
		read = append(read, d)
	}
	return read
}

// today reads the files of the repository as its main branch has them now.
func (r *repoScan) today(ctx context.Context) (*project.Project, error) {
	r.start()
	dir, err := r.fetch(ctx)
	if err != nil {
		return nil, err
	}
	r.dir = dir
	r.commits = project.NewCommits(dir, r.name)
	p, err := r.commits.At("refs/remotes/origin/" + r.repo.DefaultBranch)
	if errors.Is(err, project.ErrNoCommit) {
		return nil, errEmpty
	}
	return p, err
}

// drill reads one repository for a drill.
func (r *repoScan) drill(ctx context.Context, pretend check.Pretend, days int) (check.Exposure, error) {
	p, err := r.today(ctx)
	if err != nil {
		return check.Exposure{}, err
	}

	ex := r.opts.Check.Drill(pretend, p, nil)
	if ex.State == check.Exposed && days > 0 {
		recent, err := r.recent(ctx, days)
		if err != nil {
			return check.Exposure{}, err
		}
		ex = r.opts.Check.Drill(pretend, p, recent)
	}
	ex.Path = r.repo.HTMLURL
	if ex.State != check.Exposed {
		return ex, nil
	}

	ex.Stored, ex.StoredRead, ex.StoredUnread, err = r.storedFor(ctx, ex.Jobs)
	return ex, err
}

// storedFor asks GitHub where each secret in reach of the jobs is stored,
// and which secrets a job that is handed all of them gets. Without a token
// GitHub tells nobody, and unread says so.
func (r *repoScan) storedFor(ctx context.Context, jobs []check.DrillJob) (stored []check.Stored, read bool, unread string, err error) {
	switch {
	case r.opts.PublicOnly:
		return nil, false, "the drill was kept to what anyone can read", nil
	case r.opts.Client.Token == "":
		return nil, false, "no token was given", nil
	}
	holder := check.Result{}
	for _, job := range jobs {
		holder.Jobs = append(holder.Jobs, job.Job)
	}
	if err := r.dates(ctx, &holder); err != nil {
		return nil, false, "", err
	}
	return holder.Stored, holder.StoredUnread == "", holder.StoredUnread, nil
}

// recent reads the newest builds of the last days, with the jobs of each
// and the project's files as the build's commit left them. No log is read.
func (r *repoScan) recent(ctx context.Context, days int) (*check.Recent, error) {
	rec := &check.Recent{Days: days}
	refused := func(err error) (*check.Recent, error) {
		problem, err := r.unreadable(err)
		if err != nil {
			return nil, err
		}
		rec.Problem = problem.Problem
		return rec, nil
	}

	now := r.opts.Now
	runs, total, err := r.opts.Client.RunsNewest(ctx, r.repo.FullName, now.Add(-time.Duration(days)*24*time.Hour), now, DrillBuilds)
	if err != nil {
		return refused(err)
	}
	rec.Total = total
	ids := make([]int64, len(runs))
	for i, run := range runs {
		ids[i] = run.ID
	}
	if err := r.readJobs(ctx, ids); err != nil {
		return refused(err)
	}
	for _, run := range runs {
		jobs, err := r.jobsOf(ctx, run.ID)
		if err != nil {
			return refused(err)
		}
		r.builds[run.ID] = true
		out := check.Run{Number: run.Number, URL: run.HTMLURL, Workflow: run.Path, Commit: run.Commit, Started: run.Created,
			Files: r.at(ctx, run.Commit)}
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
			out.Jobs = append(out.Jobs, rj)
		}
		rec.Runs = append(rec.Runs, out)
	}
	return rec, nil
}
