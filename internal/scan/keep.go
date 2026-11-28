package scan

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
	"github.com/balaji87-z/mad-act/internal/history"
)

const (
	// reach is how far back the first scan of a repository looks for
	// builds to write down. GitHub can hold builds for longer than the 90
	// days it promises.
	reach = 2 * 365 * 24 * time.Hour

	// settling is how long a build that has not finished is left for a
	// later scan to write down.
	settling = 6 * time.Hour
)

// withRecord adds to GitHub's list of builds the ones the tool's own record
// holds for the same time and GitHub no longer lists.
func (r *repoScan) withRecord(runs []github.Run, from, to time.Time) []github.Run {
	if r.hist == nil {
		return runs
	}
	listed := map[int64]bool{}
	for _, run := range runs {
		listed[run.ID] = true
	}
	added := false
	for _, b := range r.hist.Between(from, to) {
		if listed[b.ID] || !b.Finished {
			continue
		}
		kept := b
		r.fromRecord[b.ID] = &kept
		runs = append(runs, github.Run{ID: b.ID, Path: b.Workflow, Number: b.Number, Commit: b.Commit, Event: b.Event,
			Status: "completed", Created: b.Created, HTMLURL: b.URL})
		added = true
	}
	if added {
		runs = append([]github.Run{}, runs...)
		sort.SliceStable(runs, func(i, j int) bool { return runs[i].Created.Before(runs[j].Created) })
	}
	return runs
}

// keptJobs turns the jobs of a build on record into what the check reads.
func (r *repoScan) keptJobs(b *history.Build) []check.RunJob {
	var jobs []check.RunJob
	for _, job := range b.Jobs {
		rj := check.RunJob{Name: job.Name, Conclusion: job.Conclusion}
		if job.Started != nil {
			rj.Started = *job.Started
		}
		if job.Ended != nil {
			rj.Ended = *job.Ended
		}
		for _, step := range job.Steps {
			rj.Steps = append(rj.Steps, check.RunStep{Name: step.Name, Conclusion: step.Conclusion})
		}
		switch job.Log {
		case "read":
			log := &check.Log{Actions: job.Actions, Lists: job.Lists, Traces: map[string]bool{}}
			if job.Installed != "" {
				// A list that has gone missing is a list that was not
				// printed, as far as the check can tell.
				if installed, err := r.opts.History.List(job.Installed); err == nil {
					log.Installed = installed
				} else {
					log.Lists = nil
				}
			}
			rj.Log = log
		case "gone":
			rj.Log = &check.Log{Gone: true}
		}
		jobs = append(jobs, rj)
	}
	return jobs
}

// keep writes down the builds of the repository that the tool's own record
// does not hold yet, oldest first, so that a scan which runs out of
// requests has still made progress.
func (r *repoScan) keep(ctx context.Context) error {
	now := r.opts.Now
	from := now.Add(-reach)
	if newest := r.hist.Newest(); newest.After(from) {
		// Builds made before the newest one on record may still have been
		// running then.
		from = newest.Add(-settling)
	}
	if r.historyLeft.Add(-1) < 0 {
		r.behind = true
		return nil
	}
	runs, err := r.runsBetween(ctx, from, now)
	if refused(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, run := range runs {
		if r.hist.Has(run.ID) {
			continue
		}
		finished := run.Status == "completed"
		if !finished && now.Sub(run.Created) < settling {
			continue
		}
		jobs, cached := r.jobs[run.ID]
		if !cached {
			if r.historyLeft.Add(-1) < 0 {
				r.behind = true
				return nil
			}
			if jobs, err = r.jobsOf(ctx, run.ID); refused(err) {
				return nil
			} else if err != nil {
				return err
			}
		}
		b := history.Build{ID: run.ID, Number: run.Number, Workflow: run.Path, Commit: run.Commit, Event: run.Event,
			Created: run.Created, URL: run.HTMLURL, Finished: finished}
		files := r.at(ctx, run.Commit)
		for _, job := range jobs {
			kept := history.Job{Name: job.Name, Conclusion: job.Conclusion, Started: job.Started, Ended: job.Completed}
			for _, step := range job.Steps {
				kept.Steps = append(kept.Steps, history.Step{Name: step.Name, Conclusion: step.Conclusion})
			}
			if files != nil {
				if wf := files.Workflow(run.Path); wf != nil {
					for w := range wf.Jobs {
						if wf.Jobs[w].Shows(job.Name) {
							kept.Known = true
							kept.Secrets = append(kept.Secrets, wf.Jobs[w].Secrets...)
							kept.AllSecrets = kept.AllSecrets || wf.Jobs[w].AllSecrets
						}
					}
				}
			}
			if r.opts.Logs && finished && job.Conclusion != "skipped" {
				r.mu.Lock()
				log, read := r.logs[job.ID]
				r.mu.Unlock()
				if !read {
					if r.historyLeft.Add(-1) < 0 {
						r.behind = true
						return nil
					}
					if log, err = r.log(ctx, job.ID, false); refused(err) {
						log, err = nil, nil
					} else if err != nil {
						return err
					}
				}
				switch {
				case log == nil:
				case log.Gone:
					kept.Log = "gone"
				default:
					kept.Log = "read"
					kept.Actions = log.Actions
					kept.Lists = log.Lists
					if kept.Installed, err = r.opts.History.SaveList(log.Installed); err != nil {
						return err
					}
				}
			}
			b.Jobs = append(b.Jobs, kept)
		}
		if err := r.opts.History.Add(r.host(), r.repo.FullName, r.hist, b); err != nil {
			return err
		}
		r.recorded++
	}
	return nil
}

// refused reports whether GitHub declined to hand something over, which
// leaves the record as it is. Any other failure stops the scan.
func refused(err error) bool {
	if err == nil {
		return false
	}
	var limited *github.RateLimited
	return !errors.As(err, &limited) && (github.Denied(err) || github.NotFound(err))
}
