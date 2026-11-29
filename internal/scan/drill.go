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

	s := &scanner{opts: opts}
	type done struct {
		exposure check.Exposure
		repo     *repoScan
		err      error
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
				exposure, err := r.drill(ctx, pretend, days)
				all[i] = done{exposure: exposure, repo: r, err: err}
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
		case errors.Is(d.err, errEmpty):
			out.Summary.Empty = append(out.Summary.Empty, full)
			continue
		case errors.As(d.err, &limited):
			// Nothing after this point was read either; a drill with most
			// of the organisation missing would look like a small one.
			return nil, d.err
		case d.err != nil:
			out.Summary.Failed = append(out.Summary.Failed, Failure{full, d.err.Error()})
			continue
		}
		out.Summary.Projects++
		out.Projects = append(out.Projects, d.exposure)
		r := d.repo
		out.Summary.Builds += len(r.builds)
		if r.recordsProblem != "" {
			out.Summary.NoRecords = append(out.Summary.NoRecords, Failure{full, r.recordsProblem})
		}
		if d.exposure.StoredUnread != "" {
			out.Summary.SecretsUnread = append(out.Summary.SecretsUnread, Failure{full, d.exposure.StoredUnread})
		}
	}
	out.Summary.Requests = opts.Client.Requests()
	return out, nil
}

// drill reads one repository for a drill.
func (r *repoScan) drill(ctx context.Context, pretend check.Pretend, days int) (check.Exposure, error) {
	r.start()
	dir, err := r.fetch(ctx)
	if err != nil {
		return check.Exposure{}, err
	}
	r.dir = dir
	r.commits = project.NewCommits(dir, r.name)
	p, err := r.commits.At("refs/remotes/origin/" + r.repo.DefaultBranch)
	if errors.Is(err, project.ErrNoCommit) {
		return check.Exposure{}, errEmpty
	}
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

	// Where each secret in reach is stored, and which secrets a job that
	// is handed all of them gets. Without a token GitHub tells nobody.
	switch {
	case r.opts.PublicOnly:
		ex.StoredUnread = "the drill was kept to what anyone can read"
	case r.opts.Client.Token == "":
		ex.StoredUnread = "no token was given"
	default:
		holder := check.Result{}
		for _, job := range ex.Jobs {
			holder.Jobs = append(holder.Jobs, job.Job)
		}
		if err := r.dates(ctx, &holder); err != nil {
			return check.Exposure{}, err
		}
		ex.Stored, ex.StoredUnread = holder.Stored, holder.StoredUnread
		ex.StoredRead = ex.StoredUnread == ""
	}
	return ex, nil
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
