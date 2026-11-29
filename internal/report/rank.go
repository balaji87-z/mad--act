package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/scan"
	"github.com/balaji87-z/mad-act/internal/secrets"
)

// Ranking is the packages a set of projects use, in the order of what a
// fire drill of each would expose. Nothing in it says that a package is
// poisoned.
type Ranking struct {
	AsOf time.Time `json:"as_of"`
	// Scan is set when the projects were read from GitHub, and Folders
	// when they were read from disk.
	Scan    *scan.Summary `json:"scan,omitempty"`
	Folders []string      `json:"folders,omitempty"`
	Read    int           `json:"projects_read"`
	// Named counts the packages the files name, Installed the ones among
	// them that a build job would install, and WithSecrets the ones among
	// those whose jobs hold a secret.
	Named       int `json:"packages_named"`
	Installed   int `json:"packages_a_build_job_would_install"`
	WithSecrets int `json:"packages_with_a_secret_in_reach"`
	// Places are the packages a build job would install, the ones that
	// would expose the most first.
	Places []Place `json:"ranking"`
	// NotInstalled are the packages the files name where the tool found no
	// build job that installs them.
	NotInstalled []string `json:"named_where_no_build_job_installs_them,omitempty"`
	// Unrecorded are the projects whose files do not name every package
	// their builds install. Such a package is counted too low.
	Unrecorded []Unrecorded `json:"projects_that_do_not_record_every_package,omitempty"`
}

// Place is one place in the ranking: the packages that the same build
// jobs would install, which a drill cannot tell apart.
type Place struct {
	Place    int             `json:"place"`
	Packages []RankedPackage `json:"packages"`
	// Projects are the projects with a build job that would install them,
	// the ones whose jobs hold the most powerful secrets first.
	Projects []RankedProject `json:"projects"`
	Jobs     int             `json:"build_jobs"`
	// Secrets are the secrets in reach of those jobs, most powerful first:
	// the ones a drill of one of the packages lists.
	Secrets []DrillSecret `json:"secrets_in_reach"`
}

type RankedPackage struct {
	Name string `json:"name"`
	// Direct is set when a package.json or a build command of one of the
	// projects asks for the package by name.
	Direct bool `json:"asked_for_by_name,omitempty"`
}

type RankedProject struct {
	Project string `json:"project"`
	Jobs    int    `json:"build_jobs"`
	// AtNextBuild is set when a build of the project would install a
	// version released today without anyone changing a file first.
	AtNextBuild bool `json:"takes_a_new_release_at_the_next_build,omitempty"`
}

// Unrecorded is a project whose files do not name every package.
type Unrecorded struct {
	Project string   `json:"project"`
	Reasons []string `json:"not_recorded,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// NewRanking puts the packages of the projects in order. Each usage is the
// fire drill of every package of one project.
func NewRanking(asOf time.Time, usages []check.Usage) Ranking {
	rk := Ranking{AsOf: asOf.UTC(), Read: len(usages), Places: []Place{}}

	type use struct {
		project int
		*check.Use
	}
	uses := map[string][]use{}
	var names []string
	// A set of jobs is known by the project and the names of its jobs.
	// Whether a job runs install scripts can differ from package to
	// package, and the ranking does not go by it.
	reaches := map[*check.Reach]string{}
	for i, usage := range usages {
		for j := range usage.Uses {
			u := &usage.Uses[j]
			if _, seen := uses[u.Package]; !seen {
				names = append(names, u.Package)
			}
			uses[u.Package] = append(uses[u.Package], use{i, u})
		}
		for _, reach := range usage.Reaches {
			var jobs strings.Builder
			for _, job := range reach.Jobs {
				fmt.Fprintf(&jobs, "%q %q ", job.Workflow, job.Job.Job)
			}
			reaches[reach] = jobs.String()
		}
		if len(usage.Open)+len(usage.Notes) > 0 {
			rk.Unrecorded = append(rk.Unrecorded, Unrecorded{Project: usage.Project, Reasons: usage.Open, Notes: usage.Notes})
		}
	}
	sort.Strings(names)

	// Two packages share a place when the same jobs of the same projects
	// would install them, and a new release of either arrives as fast.
	places := map[string]*Place{}
	var order []*Place
	for _, name := range names {
		var key strings.Builder
		var exposed []check.Exposure
		direct := false
		for _, u := range uses[name] {
			if u.State != check.Exposed || u.Reach == nil {
				continue
			}
			fmt.Fprintf(&key, "%d: %s: %t\n", u.project, reaches[u.Reach], u.AtNextBuild)
			ex := check.Exposure{Project: usages[u.project].Project, State: check.Exposed, Jobs: u.Reach.Jobs,
				Stored: u.Reach.Stored, StoredRead: u.Reach.StoredRead, StoredUnread: u.Reach.StoredUnread}
			if u.AtNextBuild {
				ex.Ways = []check.Way{{NewRelease: check.AtNextBuild}}
			}
			exposed = append(exposed, ex)
			direct = direct || u.Direct
		}
		if len(exposed) == 0 {
			rk.NotInstalled = append(rk.NotInstalled, name)
			continue
		}
		place := places[key.String()]
		if place == nil {
			place = newPlace(exposed)
			places[key.String()] = place
			order = append(order, place)
		}
		place.Packages = append(place.Packages, RankedPackage{Name: name, Direct: direct})
	}

	sort.SliceStable(order, func(i, j int) bool { return worse(order[i], order[j]) })
	for i, place := range order {
		place.Place = i + 1
		// The packages somebody chose come before the ones those bring in:
		// they are the names a reader knows.
		sort.SliceStable(place.Packages, func(a, b int) bool { return place.Packages[a].Direct && !place.Packages[b].Direct })
		rk.Places = append(rk.Places, *place)
		rk.Installed += len(place.Packages)
		if len(place.Secrets) > 0 {
			rk.WithSecrets += len(place.Packages)
		}
	}
	rk.Named = rk.Installed + len(rk.NotInstalled)
	return rk
}

// newPlace works out what the packages of one place would expose, from
// the projects with a build job that would install them.
func newPlace(exposed []check.Exposure) *Place {
	byPower(exposed)
	place := &Place{Secrets: drillSecrets(exposed)}
	if place.Secrets == nil {
		place.Secrets = []DrillSecret{}
	}
	// A drill lists the secrets of jobs with install scripts off apart. In
	// the ranking they count like any other, so they are listed like any
	// other, and nothing is said about the scripts: that can differ
	// between the packages of one place.
	for i := range place.Secrets {
		place.Secrets[i].ScriptsOff = false
	}
	sort.SliceStable(place.Secrets, func(i, j int) bool {
		a, b := place.Secrets[i], place.Secrets[j]
		if a.Rank != b.Rank {
			return a.Rank < b.Rank
		}
		return a.Name < b.Name
	})
	for _, ex := range exposed {
		place.Projects = append(place.Projects, RankedProject{Project: ex.Project, Jobs: len(ex.Jobs), AtNextBuild: takesNewAtOnce(ex)})
		place.Jobs += len(ex.Jobs)
	}
	return place
}

// kinds counts the secrets of a place by how powerful they look: the ones
// handed to a job in full first, then the five groups a name is put in.
func (pl *Place) kinds() (n [secrets.RankNotification + 1]int) {
	for _, s := range pl.Secrets {
		n[s.Rank]++
	}
	return n
}

func (pl *Place) atNextBuild() (names []string) {
	for _, p := range pl.Projects {
		if p.AtNextBuild {
			names = append(names, p.Project)
		}
	}
	return names
}

// worse reports whether the packages of place a would expose more than the
// ones of place b: more secrets of the most powerful kind, or as many of
// that kind and more of the next one down, and so on; then more projects,
// more build jobs, and more projects that take a new release at once.
func worse(a, b *Place) bool {
	ak, bk := a.kinds(), b.kinds()
	for rank := range ak {
		if ak[rank] != bk[rank] {
			return ak[rank] > bk[rank]
		}
	}
	if len(a.Projects) != len(b.Projects) {
		return len(a.Projects) > len(b.Projects)
	}
	if a.Jobs != b.Jobs {
		return a.Jobs > b.Jobs
	}
	if an, bn := len(a.atNextBuild()), len(b.atNextBuild()); an != bn {
		return an > bn
	}
	return false
}

func RankingJSON(w io.Writer, rk Ranking) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rk)
}

// shownOfAPlace is how many names of one kind a place lists before it
// says how many more there are.
const shownOfAPlace = 6

// RankingText prints the ranking for people: the first top places, or
// every place when top is below 1. all names every package, project and
// secret of a place, where long lists are otherwise cut short.
func RankingText(w io.Writer, rk Ranking, top int, all bool) {
	p := &printer{w: w}
	p.line("Fire drill: which packages would expose the most if one were poisoned today?")
	p.wrapped("  ", "  ", "This is an exercise. It is not about a real attack, and nothing below says that a package is poisoned or that a project was hit.")
	p.wrapped("  ", "  ", "Pretended, for one package at a time: every version of it is poisoned, the one a project has now and the next one it takes, and the malware steals the secrets of the machine that installs it.")
	p.line("")
	p.rankingRead(rk)
	p.line("")

	switch {
	case rk.Named == 0:
		p.wrapped("  ", "    ", "The files of those projects name no npm package.")
	case rk.Installed == 0:
		p.wrapped("  ", "    ", fmt.Sprintf("The files name %s, and the tool found no build job that would install %s.",
			count(rk.Named, "npm package"), map[bool]string{true: "it", false: "any of them"}[rk.Named == 1]))
	default:
		text := fmt.Sprintf("The files name %s. A build job would install %s", count(rk.Named, "npm package"), ofThem(rk.Installed, rk.Named))
		switch {
		case rk.WithSecrets == 0:
			text += "; those jobs name no secrets."
		case rk.WithSecrets == rk.Installed && rk.Installed == 1:
			text += ", in a job that holds a secret."
		case rk.WithSecrets == rk.Installed:
			text += ", each in a job that holds a secret."
		default:
			text += fmt.Sprintf(", and %d of those in a job that holds a secret.", rk.WithSecrets)
		}
		p.wrapped("  ", "    ", text)
		if len(rk.Places) < rk.Installed {
			p.wrapped("  ", "    ", fmt.Sprintf("Packages that the same build jobs would install expose the same, and share a place, so the %d packages take %s. Where a place holds several, the ones a package.json or a build command asks for by name come first.",
				rk.Installed, count(len(rk.Places), "place")))
		}
		p.wrapped("  ", "    ", "The order: more secrets of the most powerful kind first, then more of each kind below it, then more projects, then more build jobs. The kind of a secret is a guess from its name.")
	}

	shown := rk.Places
	if top > 0 && len(shown) > top {
		shown = shown[:top]
	}
	p.line("")
	if len(shown) > 0 {
		p.line("%s", strings.Repeat("-", 72))
	}
	for _, place := range shown {
		p.place(rk, place, all)
		p.line("")
	}
	if rest := len(rk.Places) - len(shown); rest > 0 {
		last := rk.Places[len(rk.Places)-1]
		text := fmt.Sprintf("%s not shown", countVerb(rest, "more place is", "more places are"))
		if len(last.Secrets) == 0 {
			holding := 0
			for _, place := range rk.Places[len(shown):] {
				if len(place.Secrets) > 0 {
					holding++
				}
			}
			text += fmt.Sprintf(", %d of them with a secret in reach", holding)
		}
		p.wrapped("", "  ", text+"; --top 0 shows every place, and --json holds them all.")
		p.line("")
	}

	if n := len(rk.NotInstalled); n > 0 {
		names := shorten(rk.NotInstalled, 8)
		if all {
			names = strings.Join(rk.NotInstalled, ", ")
		}
		p.wrapped("", "  ", fmt.Sprintf("Not in the ranking: %s that the files name where the tool found no build job that installs %s: %s.",
			count(n, "package"), itThem(n), names))
	}
	if n := len(rk.Unrecorded); n > 0 {
		p.wrapped("", "  ", fmt.Sprintf("May be counted too low: the files of %s do not name every package a build installs, so a package may be installed there without the ranking knowing.",
			count(n, "project")))
		for _, u := range rk.Unrecorded {
			p.line("  %s", u.Project)
			for _, reason := range u.Reasons {
				p.wrapped("    ", "      ", reason)
			}
			for _, note := range u.Notes {
				p.wrapped("    ", "      ", note)
			}
		}
	}

	p.line("")
	p.line("What this ranking did not cover")
	for _, limit := range rankingLimits(rk) {
		p.bullet(limit)
	}
}

// ofThem is "all 7 of them", "both of them", "it" or "5 of them".
func ofThem(n, of int) string {
	switch {
	case n == of && n == 1:
		return "it"
	case n == of && n == 2:
		return "both of them"
	case n == of:
		return fmt.Sprintf("all %d of them", n)
	}
	return fmt.Sprintf("%d of them", n)
}

// andList puts "and" before the last name of a list that was not cut
// short.
func andList(list string) string {
	i := strings.LastIndex(list, ", ")
	if i < 0 || strings.Contains(list, " more") {
		return list
	}
	return list[:i] + " and " + list[i+2:]
}

// rankingRead prints what the ranking read.
func (p *printer) rankingRead(rk Ranking) {
	s := rk.Scan
	if s == nil {
		p.wrapped("", "  ", fmt.Sprintf("Read %s from files on disk, as they are now. Stored secrets were not read: they are on GitHub, where \"mad-act drill --rank OWNER\" reads them.",
			count(rk.Read, "project")))
		return
	}
	whose := " of " + strings.Join(s.Targets, ", ")
	if strings.Contains(strings.Join(s.Targets, ""), "/") {
		whose = " (" + shorten(s.Targets, 4) + ")"
	}
	text := fmt.Sprintf("Read %s%s on GitHub, each as its main branch is now", count(rk.Read, "project"), whose)
	if rk.Read == 1 {
		text = fmt.Sprintf("Read 1 project%s on GitHub, as its main branch is now", whose)
	}
	p.wrapped("", "  ", fmt.Sprintf("%s, in %s to GitHub. Builds were not read.", text, count(s.Requests, "request")))
	var left []string
	if n := len(s.Forks); n > 0 {
		left = append(left, fmt.Sprintf("%s of other people's projects (--forks includes them)", countVerb(n, "copy", "copies")))
	}
	if n := len(s.Empty); n > 0 {
		left = append(left, fmt.Sprintf("%s with no commits", count(n, "project")))
	}
	if len(left) > 0 {
		p.wrapped("  ", "    ", "Left out: "+strings.Join(left, ", ")+".")
	}
	for _, f := range s.Failed {
		p.wrapped("  ", "    ", fmt.Sprintf("COULD NOT BE READ, so not covered by this ranking: %s (%s)", f.Project, f.Reason))
	}
}

// place prints one place of the ranking.
func (p *printer) place(rk Ranking, place Place, all bool) {
	cut := func(items []string) string {
		if all {
			return strings.Join(items, ", ")
		}
		return shorten(items, shownOfAPlace)
	}
	number := fmt.Sprintf("%3d.  ", place.Place)
	indent := strings.Repeat(" ", len(number))

	names := make([]string, len(place.Packages))
	for i, pkg := range place.Packages {
		names[i] = pkg.Name
	}
	p.wrapped(number, indent+"  ", cut(names))

	what := fmt.Sprintf("%s, %s, ", count(len(place.Projects), "project"), count(place.Jobs, "build job"))
	switch n := len(place.Secrets); {
	case n == 0:
		what += "no secret named in those jobs"
	default:
		what += count(n, "secret") + " in reach"
	}
	if n := len(place.Packages); n > 1 {
		what = fmt.Sprintf("%d packages, each: %s", n, what)
	}
	p.wrapped(indent, indent+"  ", what)

	projects := make([]string, len(place.Projects))
	for i, project := range place.Projects {
		projects[i] = project.Project
		if project.Jobs > 1 {
			projects[i] += fmt.Sprintf(" (%d jobs)", project.Jobs)
		}
	}
	p.wrapped(indent+"Projects: ", indent+"  ", cut(projects))

	if len(place.Secrets) > 0 {
		held := make([]string, len(place.Secrets))
		for i, s := range place.Secrets {
			held[i] = fmt.Sprintf("%s (%s)", s.Name, s.Label)
		}
		p.wrapped(indent+"Secrets: ", indent+"  ", cut(held))
	}

	soon := place.atNextBuild()
	switch n := len(place.Projects); {
	case len(soon) == 0:
		p.wrapped(indent, indent+"  ", fmt.Sprintf("A release that came out today would wait for a lockfile to be updated in %s.", eachOf(n)))
	case len(soon) == n:
		p.wrapped(indent, indent+"  ", fmt.Sprintf("A release that came out today would be installed at the next build of %s.", eachOf(n)))
	default:
		rest := fmt.Sprintf("the other %d", n-len(soon))
		if n-len(soon) == 1 {
			rest = "the other one"
		}
		p.wrapped(indent, indent+"  ", fmt.Sprintf("A release that came out today would be installed at the next build of %s, and would wait for a lockfile to be updated in %s.",
			andList(cut(soon)), rest))
	}

	p.wrapped(indent+"In full: ", indent+"  ", rk.drillOf(place.Packages[0].Name))
}

// drillOf is the command that drills one package over the same projects.
func (rk Ranking) drillOf(pkg string) string {
	if rk.Scan != nil {
		return fmt.Sprintf("mad-act drill %s %s", pkg, strings.Join(rk.Scan.Targets, " "))
	}
	command := "mad-act drill"
	for _, folder := range rk.Folders {
		if strings.ContainsAny(folder, " \t'\"") {
			folder = `"` + folder + `"`
		}
		command += " --folder " + folder
	}
	return command + " " + pkg
}

// rankingLimits lists what a ranking does not cover.
func rankingLimits(rk Ranking) []string {
	var limits []string
	add := func(text string) { limits = append(limits, text) }
	names := func(list []scan.Failure) string {
		out := make([]string, len(list))
		for i, f := range list {
			out[i] = f.Project
		}
		return shorten(out, 4)
	}
	if s := rk.Scan; s != nil {
		for _, f := range s.Failed {
			add(fmt.Sprintf("%s, which could not be read: %s.", f.Project, f.Reason))
		}
		if len(s.SecretsUnread) > 0 {
			add(fmt.Sprintf("Where the secrets of %s are stored, and which secrets a job that is handed all of them gets: %s. Such a job counts as holding one secret, ahead of every named one.",
				names(s.SecretsUnread), s.SecretsUnread[0].Reason))
		}
		add("Builds. The jobs are read from the workflow files, which say what a build would do and not how often one runs. A drill of one package reads the builds of the last days.")
		add("Branches and pull requests. The files are read as the main branch has them now.")
	} else {
		add("Builds and stored secrets. The jobs and the names of their secrets are read from the workflow files, which say what a build would do and not how often one runs.")
	}
	add("How likely a package is to be poisoned. The order is by what would be in reach if it were, and a package that few people look after is not ranked above a well-kept one.")
	add("The built-in token of a job, which in some jobs may change code or ask for cloud keys. It is not counted in the order; a drill of one package shows it for every job.")
	add("Install scripts. A job that installs with install scripts off counts like any other, because malware can also sit in the package's own code. A drill of one package lists the secrets that only such jobs hold.")
	if len(rk.Unrecorded) > 0 {
		add("Packages that no file names. Where a package.json has no lockfile, only the packages it asks for itself are known, and not the ones those bring in.")
	}
	add("Packages that are not from npm, and a project's own packages, which come from its folders and not from the registry.")
	add("Workflows and build steps kept in another file or repository (reusable workflows, composite steps), and installs inside a Dockerfile.")
	add("Developer laptops, and build systems other than GitHub Actions. A poisoned package runs there too.")
	return limits
}
