package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/balaji87-z/mad-act/internal/feed"
	"github.com/balaji87-z/mad-act/internal/fresh"
	"github.com/balaji87-z/mad-act/internal/registry"
)

const versionsUsage = `mad-act versions labels every version the projects use.

Usage:
  mad-act versions [options] [folder ...]

Each package version in a lockfile, and each build step in a workflow, is
  POISONED   when a known incident names it,
  TOO FRESH  when it was released less than the waiting period ago,
  FINE       otherwise.
For git checkouts the report also says how soon after release each project
has been updating to new versions.

The known incidents are the ones built into the tool, or given with
--incident, and the ones "mad-act feed" has saved in the state folder. This
command does not read the feed itself. It asks the npm registry when
versions were released, sending package names and nothing else, and keeps
the answers in the state folder, so later runs only ask about versions they
have not seen.

Options:
  --days n          the waiting period in days (default 7)
  --incident path   an incident file, or a folder of them (may be repeated);
                    without it, the incidents built into the tool are used
  --state folder    the folder shared with "mad-act feed" (default:
                    mad-act/feed in the user's cache folder)
  --registry-url url
                    ask a mirror instead of registry.npmjs.org
  --no-history      do not read git history: versions are judged by their
                    release time alone, and the pace is left out
  --as-of date      judge the versions as of this day (2026-01-14) or moment
                    (2026-01-14T10:00:00Z) instead of now
  --all             also list the projects where every version is fine
  --json            print the results as JSON

Exit status: 0 when every version is fine, 1 when one is POISONED or
TOO FRESH, 2 when the check could not run or the registry could not be read.
`

const (
	// paceSince is how far back the pace of each project is measured.
	paceSince = 365 * 24 * time.Hour
	// versionsTimeout bounds one run, so a scheduled job cannot hang on a
	// registry that has stopped answering.
	versionsTimeout = 15 * time.Minute
)

func runVersions(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("versions", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, versionsUsage) }
	var incidentPaths paths
	fs.Var(&incidentPaths, "incident", "")
	waitDays := fs.Float64("days", 7, "")
	state := fs.String("state", "", "")
	registryURL := fs.String("registry-url", "", "")
	noHistory := fs.Bool("no-history", false, "")
	asOfText := fs.String("as-of", "", "")
	all := fs.Bool("all", false, "")
	asJSON := fs.Bool("json", false, "")
	folders, err := parse(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	if *waitDays <= 0 {
		return fail(errors.New("--days must be more than 0"))
	}
	asOf := time.Now()
	if *asOfText != "" {
		if asOf, err = parseMoment(*asOfText); err != nil {
			return fail(fmt.Errorf("--as-of %q is not a day such as 2026-01-14 or a moment such as 2026-01-14T10:00:00Z", *asOfText))
		}
	}
	if *state == "" {
		// Without a folder to keep them in, release times are asked for
		// again on every run; the check itself is the same.
		if cache, err := os.UserCacheDir(); err == nil {
			*state = filepath.Join(cache, "mad-act", "feed")
		}
	}

	incidents, err := loadIncidents(incidentPaths)
	if err != nil {
		return fail(err)
	}
	projects, err := loadProjects(folders, stderr)
	if err != nil {
		return fail(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), versionsTimeout)
	defer cancel()

	opts := fresh.Options{AsOf: asOf, Wait: time.Duration(*waitDays * 24 * float64(time.Hour)), Since: paceSince}
	times := &fresh.Times{Source: registry.New(*registryURL)}
	if *state != "" {
		times.Dir = filepath.Join(*state, "release-times")
		names, _ := packageNames(projects, false, nil, stderr)
		saved, err := feed.Read(ctx, names, feed.Options{Dir: *state, Offline: true, Known: incidents})
		if err != nil {
			return fail(fmt.Errorf("reading the incidents saved by mad-act feed: %w", err))
		}
		opts.FeedIncidents = len(saved.Incidents)
		opts.FeedRead = saved.Summary.PreviousRun
		incidents = append(incidents[:len(incidents):len(incidents)], saved.Incidents...)
	}

	inputs := make([]fresh.Input, len(projects))
	for i, p := range projects {
		inputs[i].Project = p
		if p.IsGit && !*noHistory {
			if inputs[i].History, err = p.VersionHistory(); err != nil {
				fmt.Fprintf(stderr, "mad-act: %s: %v\n", p.Name, err)
			}
		}
	}

	started := func(packages int) {
		fmt.Fprintf(stderr, "mad-act: asking the npm registry when versions of %d packages were released\n", packages)
	}
	report := fresh.Check(ctx, inputs, incidents, times, opts, started)

	if *asJSON {
		if err := fresh.JSON(stdout, report); err != nil {
			return fail(err)
		}
	} else {
		fresh.Text(stdout, report, fresh.TextOptions{All: *all})
	}
	switch {
	case report.Worst() > fresh.Fine:
		return 1
	case report.Failure != "":
		return fail(fmt.Errorf("the release times of %d packages could not be read: %s", report.FailedPackages, report.Failure))
	}
	return 0
}

// parseMoment reads a day, which stands for its last second, or a full
// timestamp.
func parseMoment(s string) (time.Time, error) {
	if day, err := time.Parse("2006-01-02", s); err == nil {
		return day.Add(24*time.Hour - time.Second), nil
	}
	return time.Parse(time.RFC3339, s)
}
