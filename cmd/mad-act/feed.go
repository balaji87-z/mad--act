package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/feed"
	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/osv"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/registry"
	"github.com/balaji87-z/mad-act/internal/report"
)

// feedTimeout bounds one run, so a scheduled job cannot hang on a server
// that has stopped answering.
const feedTimeout = 15 * time.Minute

// osvRetryWait is the pause before OSV is asked again after a failure. Zero
// leaves the client's own pause; the tests shorten it.
var osvRetryWait time.Duration

// packageName is the shape of a name the npm registry accepts. Lockfiles
// also list local folders and git links under other names, which no public
// list knows.
var packageName = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)

func runFeed(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("feed", stderr)
	var incidentPaths, exclude paths
	fs.Var(&incidentPaths, "incident", "")
	fs.Var(&exclude, "exclude", "")
	state := fs.String("state", "", "")
	offline := fs.Bool("offline", false, "")
	newOnly := fs.Bool("new", false, "")
	noHistory := fs.Bool("no-history", false, "")
	all := fs.Bool("all", false, "")
	guides := fs.Bool("guides", false, "")
	asJSON := fs.Bool("json", false, "")
	osvURL := fs.String("osv-url", "", "")
	registryURL := fs.String("registry-url", "", "")
	folders, err := parse(fs, args)
	if err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	for _, pattern := range exclude {
		if _, err := path.Match(pattern, ""); err != nil {
			return fail(fmt.Errorf("--exclude %q is not a valid pattern", pattern))
		}
	}
	if *state == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return fail(fmt.Errorf("no cache folder to keep the feed in (%v); name one with --state", err))
		}
		*state = filepath.Join(cache, "mad-act", "feed")
	}

	known, err := loadIncidents(incidentPaths)
	if err != nil {
		return fail(err)
	}
	projects, err := loadProjects(folders, stderr)
	if err != nil {
		return fail(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), feedTimeout)
	defer cancel()
	names, excluded := packageNames(projects, !*noHistory, exclude, stderr)
	client := osv.New(*osvURL)
	client.RetryWait = osvRetryWait
	f, err := feed.Read(ctx, names, feed.Options{
		Dir:      *state,
		Offline:  *offline,
		OSV:      client,
		Registry: registry.New(*registryURL),
		Known:    known,
	})
	if err != nil {
		return fail(err)
	}

	incidents := append(known[:len(known):len(known)], f.Incidents...)
	run, results := checkAll(incidents, projects, !*noHistory, check.Options{}, stderr)
	fresh := f.Compare(results)
	// On the first run everything is new, so marking it says nothing.
	mark := f.Summary.PreviousRun != nil || *newOnly
	for _, inc := range incidents {
		var marked map[string]bool
		if mark {
			marked = fresh[inc.ID]
		}
		run.Incidents = append(run.Incidents, report.NewIncident(inc, results[inc.ID], marked))
	}
	f.Summary.Excluded = excluded
	run.Feed = &f.Summary

	if err := output(stdout, run, report.Options{All: *all, NewOnly: *newOnly, Guides: *guides}, *asJSON); err != nil {
		return fail(err)
	}
	if err := f.Save(results); err != nil {
		return fail(fmt.Errorf("the check ran, but what it reported could not be saved for next time: %w", err))
	}

	switch {
	case *newOnly && f.Summary.NewFindings > 0:
		return 1
	case *newOnly:
		return 0
	case worst(results) >= check.Possible:
		return 1
	}
	return 0
}

// packageNames lists every npm package name the projects use: in their
// lockfiles now and, for git checkouts, in any earlier commit; in the
// version rules of package.json; and in build commands that fetch a package
// fresh. Names that match an exclude pattern are left out and counted.
func packageNames(projects []*project.Project, history bool, exclude []string, stderr io.Writer) (names []string, excluded int) {
	seen := map[string]bool{}
	held := map[string]bool{}
	add := func(name string) {
		if seen[name] || held[name] || !packageName.MatchString(name) {
			return
		}
		for _, pattern := range exclude {
			if ok, _ := path.Match(pattern, name); ok {
				held[name] = true
				return
			}
		}
		seen[name] = true
	}

	for _, p := range projects {
		for _, lf := range p.Lockfiles {
			for _, e := range lf.Entries {
				add(e.Name)
			}
		}
		for _, mf := range p.Manifests {
			for _, rule := range mf.Manifest.Rules {
				add(rule.Package)
			}
		}
		for _, wf := range p.Workflows {
			for _, job := range wf.Jobs {
				for _, in := range job.Installs {
					for _, pkg := range in.Packages {
						add(pkg.Name)
					}
				}
			}
		}
		if p.IsGit && history {
			// Nothing is kept from the old lockfiles here but the names.
			_, err := p.LockfileHistory(
				func([]byte) bool { return true },
				func(e lockfile.Entry) bool { add(e.Name); return false })
			if err != nil {
				fmt.Fprintf(stderr, "mad-act: %s: %v\n", p.Name, err)
			}
		}
	}

	names = make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, len(held)
}
