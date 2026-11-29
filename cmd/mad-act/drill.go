package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
	"github.com/balaji87-z/mad-act/internal/report"
	"github.com/balaji87-z/mad-act/internal/scan"
)

const drillUsage = `mad-act drill is a fire drill: it pretends an npm package is poisoned today
and shows which projects, builds and secrets would be exposed.

Usage:
  mad-act drill [options] package owner ...
  mad-act drill [options] package owner/project ...
  mad-act drill [options] --folder path package
  mad-act drill --rank [options] owner ...
  mad-act drill --rank [options] --folder path

The package is given by name, as in "mad-act drill left-pad acme". Every
version of it is then pretended to be poisoned: the one a project has now
and the next one it takes. "left-pad@1.3.0" pretends that only that version
is, and "left-pad@1.3.0,1.3.1" those two.

Nothing in a drill is about a real attack, and no project is said to be
hit. For each project the drill reads the files as the main branch has them
now and reports:

  - how the package gets into its builds: a lockfile names it, a
    package.json without a lockfile asks for it, or a build command fetches
    it, and so whether a release that came out today would be installed at
    the next build or only once someone updates the lockfile
  - the build jobs that would run it, with the secrets each one holds, what
    its built-in token may do and whether install scripts are off
  - for those projects, the builds of the last days: in how many of them
    each of those jobs really ran an install of it, and when it last did
  - where each of those secrets is stored (repository, organisation or
    deployment environment), and which secrets a job gets that is handed
    all of them

and, for all projects together, the secrets in reach, most powerful first.

With --rank no package is named. The drill is then run for every npm package
the files of the projects name, one package at a time, and the packages are
put in order of what each would expose: the ones whose build jobs hold the
most powerful secrets first, as in "mad-act drill --rank acme". The order is

  - more secrets of the most powerful kind (cloud accounts, publishing,
    code, signing, deployment), then more of each kind below it
  - then more projects with a build job that would install the package
  - then more build jobs

Packages that the same build jobs would install expose the same and share a
place. Each place names its packages, projects and secrets, says whether a
release that came out today would be installed at the next build, and gives
the command that drills one of its packages in full. A ranking reads the
files and where the secrets are stored. It reads no builds, so --days and
--as-of do not go with it.

A drill only reads. Every request to GitHub is a read: it opens no issue,
changes no file and no setting, and never sees the value of a secret. On
this computer it writes the projects' commits into the cache folder, as
"mad-act scan" does, and nothing else.

The token is taken from the environment as for "mad-act scan" (see "mad-act
scan --help"), with the same read-only access; build logs are not read.
Without a token only public projects are read, without the stored secrets,
and GitHub allows 60 requests an hour.

Options:
  --folder path     drill the projects in a folder on this computer and not
                    on GitHub (may be repeated): the files only, without
                    builds and stored secrets, and nothing is sent anywhere
  --days n          read the builds of the last n days (default 14; 0 reads
                    none); at most the newest 50 builds of a project
  --forks           also read copies of other people's projects
  --cache folder    where the projects' commits are kept between runs
                    (default: mad-act/repos in the user's cache folder, the
                    one "mad-act scan" uses)
  --api-url url     the API of a GitHub Enterprise Server, such as
                    https://github.example.com/api/v3
  --as-of moment    drill as if it were this day (2026-01-14) or moment
                    (2026-01-14T10:00:00Z): the builds of the days before it
                    are read; the files are still the ones of today
  --all             also name the clear projects; with --rank, name every
                    package, project and secret of a place, where long lists
                    are otherwise cut short
  --rank            rank the packages of the projects by what each would
                    expose, in place of drilling one package
  --top n           with --rank, print the first n places (default 10; 0
                    prints every place)
  --json            print the result as JSON

Exit status: 0 when the drill ran, whatever it found, 2 when it could not
run or a project could not be read.
`

// drillDays is how many days of builds a drill reads unless told otherwise.
const drillDays = 14

// rankTop is how many places of a ranking are printed unless told otherwise.
const rankTop = 10

func runDrill(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("drill", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, drillUsage) }
	var folders paths
	fs.Var(&folders, "folder", "")
	days := fs.Int("days", drillDays, "")
	forks := fs.Bool("forks", false, "")
	cache := fs.String("cache", "", "")
	apiURL := fs.String("api-url", "", "")
	asOfText := fs.String("as-of", "", "")
	all := fs.Bool("all", false, "")
	asJSON := fs.Bool("json", false, "")
	rank := fs.Bool("rank", false, "")
	top := fs.Int("top", rankTop, "")
	positional, err := parse(fs, args)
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

	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if *rank {
		return runRank(rankOptions{targets: positional, folders: folders, forks: *forks, cache: *cache, apiURL: *apiURL,
			top: *top, all: *all, asJSON: *asJSON, given: given}, stdout, stderr)
	}
	if given["top"] {
		return fail(errors.New(`--top goes with --rank, which ranks the packages of the projects, as in "mad-act drill --rank acme"`))
	}

	const example = `as in "mad-act drill left-pad acme" (see "mad-act drill --help")`
	if len(positional) == 0 {
		return fail(fmt.Errorf("drill needs the package to pretend is poisoned, and whose projects to read, %s", example))
	}
	pretend, err := parsePretend(positional[0])
	if err != nil {
		return fail(err)
	}
	targets := positional[1:]
	switch {
	case len(folders) > 0 && len(targets) > 0:
		return fail(fmt.Errorf("drill reads either folders (--folder) or GitHub (%s), not both in one run", strings.Join(targets, ", ")))
	case len(folders) == 0 && len(targets) == 0:
		return fail(fmt.Errorf("drill needs an organisation, a user or a project to read after the package, %s, or --folder for projects on this computer", example))
	case *days < 0:
		return fail(errors.New("--days is a number of days, 0 or more"))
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

	var drill report.Drill
	status := 0
	if len(folders) > 0 {
		projects, err := loadProjects(folders, stderr)
		if err != nil {
			return fail(err)
		}
		exposures := make([]check.Exposure, len(projects))
		for i, p := range projects {
			exposures[i] = check.Options{Now: now}.Drill(pretend, p, nil)
		}
		drill = report.NewDrill(pretend, now, 0, exposures)
	} else {
		options, err := drillOptions(*cache, *apiURL, *forks, now, stderr)
		if err != nil {
			return fail(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		defer cancel()
		out, err := scan.Drill(ctx, targets, pretend, *days, options)
		if err != nil {
			return fail(err)
		}
		if out.Summary.Projects == 0 && len(out.Summary.Failed) == 0 {
			return fail(errors.New("no project to read: the owner has none, or the token may not see them"))
		}
		drill = report.NewDrill(pretend, now, *days, out.Projects)
		drill.Scan = &out.Summary
		if n := len(out.Summary.Failed); n > 0 {
			fmt.Fprintf(stderr, "mad-act: %d of the projects could not be read; the drill does not cover them\n", n)
			status = 2
		}
	}

	if *asJSON {
		if err := report.DrillJSON(stdout, drill); err != nil {
			return fail(err)
		}
		return status
	}
	report.DrillText(stdout, drill, *all)
	return status
}

// drillOptions makes ready what a drill needs to read GitHub: the cache
// folder, and a client with the token of the environment, if there is one.
func drillOptions(cache, apiURL string, forks bool, now time.Time, stderr io.Writer) (scan.Options, error) {
	if cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return scan.Options{}, fmt.Errorf("no cache folder to keep the projects' commits in (%v); name one with --cache", err)
		}
		cache = filepath.Join(dir, "mad-act", "repos")
	}
	token := githubToken()
	if token == "" {
		fmt.Fprintln(stderr, "mad-act: no token in MAD_ACT_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN: reading public projects only, without the stored secrets")
	}
	client := github.New(apiURL, token)
	client.RetryWait = scanRetryWait
	options := scan.Options{Client: client, Cache: cache, Forks: forks, Now: now, Progress: progressTo(stderr)}
	options.Check.Now = now
	return options, nil
}

// parsePretend reads "package" or "package@1.2.3,1.2.4".
func parsePretend(what string) (check.Pretend, error) {
	name, after, _ := strings.Cut(what, "@")
	if strings.HasPrefix(what, "@") {
		// A scoped package: @scope/name, with the versions after a second @.
		name, after, _ = strings.Cut(what[1:], "@")
		name = "@" + name
	}
	if !packageName.MatchString(name) {
		return check.Pretend{}, fmt.Errorf("%q is not the name of an npm package; a drill is run as \"mad-act drill left-pad acme\", the package first", name)
	}
	pretend := check.Pretend{Package: name}
	for _, part := range strings.Split(after, ",") {
		part = strings.TrimPrefix(strings.TrimSpace(part), "v")
		if part == "" {
			continue
		}
		if _, err := semver.StrictNewVersion(part); err != nil {
			return check.Pretend{}, fmt.Errorf("%s: %q is not an exact version, such as 1.2.3", what, part)
		}
		pretend.Versions = append(pretend.Versions, part)
	}
	if strings.Contains(what[1:], "@") && len(pretend.Versions) == 0 {
		return check.Pretend{}, fmt.Errorf("%s: no version follows the @; leave it out to pretend every version is poisoned", what)
	}
	return pretend, nil
}
