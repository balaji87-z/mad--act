package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/report"
	"github.com/balaji87-z/mad-act/internal/scan"
)

// rankOptions is what "mad-act drill --rank" was given.
type rankOptions struct {
	targets []string
	folders []string
	forks   bool
	cache   string
	apiURL  string
	top     int
	all     bool
	asJSON  bool
	// given names the options that were on the command line.
	given map[string]bool
}

// runRank is "mad-act drill --rank": the fire drill for every package the
// projects name, and the packages in order of what each would expose.
func runRank(o rankOptions, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	const example = `as in "mad-act drill --rank acme" (see "mad-act drill --help")`
	switch {
	case len(o.folders) > 0 && len(o.targets) > 0:
		return fail(fmt.Errorf("drill reads either folders (--folder) or GitHub (%s), not both in one run", strings.Join(o.targets, ", ")))
	case len(o.folders) == 0 && len(o.targets) == 0:
		return fail(fmt.Errorf("drill --rank needs an organisation, a user or a project to read, %s, or --folder for projects on this computer", example))
	case o.given["days"] || o.given["as-of"]:
		return fail(errors.New("--days and --as-of are about builds, and a ranking reads none: it goes by the files as they are now; drill one package to read its builds"))
	case o.top < 0:
		return fail(errors.New("--top is a number of places, 0 or more"))
	}
	for _, t := range o.targets {
		if !target.MatchString(t) {
			return fail(fmt.Errorf("%q is not an organisation or user (acme) or a project (acme/checkout-api); with --rank no package is named, %s", t, example))
		}
	}
	now := time.Now()

	var ranking report.Ranking
	status := 0
	if len(o.folders) > 0 {
		projects, err := loadProjects(o.folders, stderr)
		if err != nil {
			return fail(err)
		}
		usages := make([]check.Usage, len(projects))
		for i, p := range projects {
			usages[i] = check.Options{Now: now}.DrillAll(p)
		}
		ranking = report.NewRanking(now, usages)
		ranking.Folders = o.folders
	} else {
		options, err := drillOptions(o.cache, o.apiURL, o.forks, now, stderr)
		if err != nil {
			return fail(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		defer cancel()
		out, err := scan.Rank(ctx, o.targets, options)
		if err != nil {
			return fail(err)
		}
		if out.Summary.Projects == 0 && len(out.Summary.Failed) == 0 {
			return fail(errors.New("no project to read: the owner has none, or the token may not see them"))
		}
		ranking = report.NewRanking(now, out.Projects)
		ranking.Scan = &out.Summary
		if n := len(out.Summary.Failed); n > 0 {
			fmt.Fprintf(stderr, "mad-act: %d of the projects could not be read; the ranking does not cover them\n", n)
			status = 2
		}
	}

	if o.asJSON {
		if err := report.RankingJSON(stdout, ranking); err != nil {
			return fail(err)
		}
		return status
	}
	report.RankingText(stdout, ranking, o.top, o.all)
	return status
}
