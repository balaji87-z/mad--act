package scan

import (
	"context"
	"strings"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/trap"
)

// Sites is what the projects of the targets show about trap keys.
type Sites struct {
	// Sites holds one site per project that was read.
	Sites   []trap.Site
	Summary Summary
}

// TrapSites reads, for every project of the targets, where a trap key is
// or could be: the workflow files of the main branch as they are now, with
// the jobs that are handed the secret, and whether GitHub holds a secret of
// that name. name gives the name of the secret for a project, by its full
// name.
//
// It sends GitHub nothing but requests to read, and never asks for the
// value of a secret, which GitHub gives to nobody.
func TrapSites(ctx context.Context, targets []string, name func(project string) string, opts Options) (*Sites, error) {
	if opts.Workers < 1 {
		opts.Workers = 4
	}
	if opts.Progress == nil {
		opts.Progress = func(string, ...any) {}
	}
	out := &Sites{Summary: Summary{Targets: targets, LogsOff: true}}
	repos, owners, err := repositories(ctx, targets, opts, &out.Summary)
	if err != nil {
		return nil, err
	}

	all, err := readEach(ctx, repos, owners, opts, func(r *repoScan) (trap.Site, error) {
		return r.trapSite(ctx, name(r.repo.FullName))
	})
	if err != nil {
		return nil, err
	}
	for _, d := range covered(all, &out.Summary) {
		out.Sites = append(out.Sites, d.found)
		if d.found.StoredUnread != "" && d.found.Builds() {
			out.Summary.SecretsUnread = append(out.Summary.SecretsUnread, Failure{d.repo.repo.FullName, d.found.StoredUnread})
		}
	}
	out.Summary.Requests = opts.Client.Requests()
	return out, nil
}

// trapSite reads one repository for a trap key of the given name.
func (r *repoScan) trapSite(ctx context.Context, name string) (trap.Site, error) {
	p, err := r.today(ctx)
	if err != nil {
		return trap.Site{}, err
	}
	site := trap.Site{Project: r.repo.FullName, Workflows: trap.Survey(p, name)}
	if !site.Builds() {
		// No build to hold a key, so nothing to ask GitHub about.
		return site, nil
	}

	// The secret of that name, wherever a job of the project would get it
	// from: a deployment environment, the repository or the organisation.
	var jobs []check.DrillJob
	seen := map[string]bool{}
	for _, wf := range p.Workflows {
		for _, job := range wf.Jobs {
			if !seen[job.Environment] {
				seen[job.Environment] = true
				jobs = append(jobs, check.DrillJob{Job: check.Job{Secrets: []string{strings.ToUpper(name)}, Environment: job.Environment}})
			}
		}
	}
	stored, read, unread, err := r.storedFor(ctx, jobs)
	if err != nil {
		return trap.Site{}, err
	}
	site.StoredRead, site.StoredUnread = read, unread
	for _, st := range stored {
		site.Stored = append(site.Stored, trap.Stored{Where: st.Where, Changed: st.Changed})
	}
	return site, nil
}
