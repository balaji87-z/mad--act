package scan

import (
	"context"

	"github.com/balaji87-z/mad-act/internal/check"
)

// Ranked is what a ranking of the packages of the targets read.
type Ranked struct {
	// Projects holds, for every project that was read, a fire drill of
	// each package its files name.
	Projects []check.Usage
	Summary  Summary
}

// Rank runs the fire drill for every package the projects of the targets
// name, one package at a time, so that the packages can be put in order of
// what each would expose. It reads the files of each project's main branch
// as they are now and, for the projects with a build job that installs
// packages, the names of the stored secrets. It reads no builds: the files
// say which jobs would install a package, and "mad-act drill" of one
// package says how often they do.
//
// Like a drill, it sends GitHub nothing but requests to read.
func Rank(ctx context.Context, targets []string, opts Options) (*Ranked, error) {
	if opts.Workers < 1 {
		opts.Workers = 4
	}
	if opts.Progress == nil {
		opts.Progress = func(string, ...any) {}
	}
	out := &Ranked{Summary: Summary{Targets: targets, LogsOff: true}}
	repos, owners, err := repositories(ctx, targets, opts, &out.Summary)
	if err != nil {
		return nil, err
	}

	all, err := readEach(ctx, repos, owners, opts, func(r *repoScan) (check.Usage, error) {
		return r.rank(ctx)
	})
	if err != nil {
		return nil, err
	}
	for _, d := range covered(all, &out.Summary) {
		out.Projects = append(out.Projects, d.found)
		for _, reach := range d.found.Reaches {
			if reach.StoredUnread != "" {
				out.Summary.SecretsUnread = append(out.Summary.SecretsUnread, Failure{d.repo.repo.FullName, reach.StoredUnread})
				break
			}
		}
	}
	out.Summary.Requests = opts.Client.Requests()
	return out, nil
}

// rank reads one repository for a ranking.
func (r *repoScan) rank(ctx context.Context) (check.Usage, error) {
	p, err := r.today(ctx)
	if err != nil {
		return check.Usage{}, err
	}
	usage := r.opts.Check.DrillAll(p)
	// GitHub is asked once for the project's secrets, whatever the number
	// of packages; each set of jobs then takes the ones in its reach.
	for _, reach := range usage.Reaches {
		reach.Stored, reach.StoredRead, reach.StoredUnread, err = r.storedFor(ctx, reach.Jobs)
		if err != nil {
			return check.Usage{}, err
		}
	}
	return usage, nil
}
