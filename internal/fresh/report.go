package fresh

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

type TextOptions struct {
	// All also lists the projects where every version is fine, which are
	// otherwise only counted.
	All bool
}

func JSON(w io.Writer, report Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

const (
	width = 96
	rule  = "------------------------------------------------------------------------"
	// labelWidth is as wide as the longest label.
	labelWidth = len("TOO FRESH")
	// listed is how many names a list gives before it says "and N more".
	listed = 6
	// staleFeed is how long after the feed was last read the report starts
	// to say so.
	staleFeed = 48 * time.Hour
)

func Text(w io.Writer, report Report, opts TextOptions) {
	p := &printer{w: w}
	wait := days(report.WaitDays)

	var poisoned, tooFresh, unrecorded, fine int
	for _, r := range report.Results {
		switch {
		case r.Label == Poisoned:
			poisoned++
		case r.Label == TooFresh:
			tooFresh++
		case len(r.Unrecorded) > 0:
			unrecorded++
		default:
			fine++
		}
	}
	known := count(report.Incidents, "known incident")
	if report.FeedIncidents > 0 {
		known += fmt.Sprintf(" (%d picked up by mad-act feed)", report.FeedIncidents)
	}
	p.wrapped("", "", fmt.Sprintf("Checked the versions that %s on %s against %s.",
		countVerb(len(report.Results), "project uses", "projects use"), report.AsOf.Format("2006-01-02"), known))
	var parts []string
	for _, part := range []struct {
		n    int
		text string
	}{{poisoned, "with a poisoned version"}, {tooFresh, "with a version that is too fresh"},
		{unrecorded, "with versions that are not recorded"}, {fine, "fine"}} {
		if part.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", part.n, part.text))
		}
	}
	p.wrapped("", "", "Projects: "+strings.Join(parts, ", ")+".")
	p.line("")
	p.wrapped("", "", fmt.Sprintf("POISONED means a known incident names the version. TOO FRESH means it was released less than %s before that date, so nobody has had time to notice a problem with it.", wait))

	shown := 0
	var quiet []Result
	for _, r := range report.Results {
		if r.Label == Fine && !opts.All {
			// A project that does not record its versions is not counted
			// as fine; it is named at the end of the report.
			if len(r.Unrecorded) == 0 {
				quiet = append(quiet, r)
			}
			continue
		}
		if shown == 0 {
			p.line("")
			p.line(rule)
			p.blank = true
		}
		shown++
		p.project(r)
	}
	if len(quiet) > 0 {
		packages, steps := 0, 0
		for _, r := range quiet {
			pk, st := r.Fine()
			packages += pk
			steps += st
		}
		p.line("")
		other := ""
		if shown > 0 {
			other = "other "
		}
		p.wrapped(fmt.Sprintf("%-*s  ", labelWidth, Fine), strings.Repeat(" ", labelWidth+2),
			fmt.Sprintf("%s: %s. Use --all to list them.", count(len(quiet), other+"project"), amounts(packages, steps, false)))
	}

	p.pace(report, wait)
	p.notCovered(report)
}

func (p *printer) project(r Result) {
	p.line("")
	p.line("%s", r.Project)

	rows := rowsOf(r)
	column := 0
	for _, row := range rows {
		if n := len(row.name); n > column && n <= nameWidth {
			column = n
		}
	}
	for _, row := range rows {
		first := fmt.Sprintf("  %-*s  %-*s  ", labelWidth, row.label, column, row.name)
		p.wrapped(first, strings.Repeat(" ", labelWidth+4+column+2), row.text)
	}
	packages, steps := r.Fine()
	if packages+steps > 0 || len(r.Items) == 0 {
		p.wrapped(fmt.Sprintf("  %-*s  ", labelWidth, Fine), strings.Repeat(" ", labelWidth+4), amounts(packages, steps, len(r.Items) > 0))
	}
	if n := len(r.NotOnRegistry) + r.Unread; n > 0 {
		p.wrapped("  ", "    ", fmt.Sprintf("Not judged: %s with no release time (see the end of the report).", count(n, "package version")))
	}
	if len(r.Unrecorded) > 0 {
		p.wrapped("  ", "    ", "Not recorded: the versions installed for "+strings.Join(r.Unrecorded, ", ")+" (no lockfile the tool can read).")
	}
}

// nameWidth is the widest the column of names gets. A longer name pushes
// its own line out instead of every line.
const nameWidth = 40

type row struct {
	label Label
	name  string
	text  string
}

// rowsOf turns the items of a project into the lines to print. Packages of
// one scope that share a version and an answer become one line: a tool
// that ships a package per kind of computer would otherwise fill the
// report with twenty identical lines.
func rowsOf(r Result) []row {
	type group struct {
		label                Label
		scope, version, text string
	}
	var order []group
	members := map[group][]Item{}
	for _, item := range r.Items {
		g := group{label: item.Label, version: item.Version, text: item.Text}
		// The file is only worth saying where there is more than one.
		if item.Kind == KindBuildStep || r.Lockfiles > 1 {
			g.text += " (" + item.File + ")"
		}
		if scope, _, ok := strings.Cut(item.Name, "/"); ok && item.Kind == KindPackage && strings.HasPrefix(scope, "@") {
			g.scope = scope
		} else {
			// Anything else stands alone.
			g.scope = item.Kind + " " + item.Name
		}
		if _, seen := members[g]; !seen {
			order = append(order, g)
		}
		members[g] = append(members[g], item)
	}

	var rows []row
	for _, g := range order {
		items := members[g]
		name := itemName(items[0])
		if len(items) > 1 {
			name = fmt.Sprintf("%s/* %s (%d packages)", g.scope, g.version, len(items))
		}
		rows = append(rows, row{g.label, name, g.text})
	}
	return rows
}

// itemName is the package or build step with its version. A commit ID is
// cut short, as git does.
func itemName(item Item) string {
	if item.Kind == KindBuildStep {
		ref := item.Version
		if len(ref) == 40 {
			ref = ref[:12]
		}
		return item.Name + "@" + ref
	}
	return item.Name + " " + item.Version
}

// amounts writes "412 packages, 9 build steps", with "other" when some of
// the project's versions were listed above it.
func amounts(packages, steps int, other bool) string {
	word := ""
	if other {
		word = "other "
	}
	switch {
	case packages > 0 && steps > 0:
		return count(packages, word+"package") + ", " + count(steps, "build step")
	case steps > 0:
		return count(steps, word+"build step")
	case packages > 0:
		return count(packages, word+"package")
	}
	return "no packages or build steps are recorded"
}

// pace prints how soon after release each project updates to new versions,
// the quickest project first: those are the ones to slow down.
func (p *printer) pace(report Report, wait string) {
	var measured, still []Result
	for _, r := range report.Results {
		switch {
		case r.Pace == nil:
		case r.Pace.Updates == 0:
			still = append(still, r)
		default:
			measured = append(measured, r)
		}
	}
	if len(measured)+len(still) == 0 {
		return
	}
	sort.SliceStable(measured, func(i, j int) bool {
		a, b := measured[i].Pace, measured[j].Pace
		if a.MedianHours != b.MedianHours {
			return a.MedianHours < b.MedianHours
		}
		return measured[i].Project < measured[j].Project
	})

	p.line("")
	p.line(rule)
	p.wrapped("", "", fmt.Sprintf("How soon after release each project updates to new versions (git history, the last %s)", days(report.SinceDays)))
	p.line("")
	longest := 0
	for _, list := range [][]Result{measured, still} {
		for _, r := range list {
			if n := len(r.Project); n > longest {
				longest = n
			}
		}
	}
	indent := strings.Repeat(" ", longest+4)
	for _, r := range measured {
		pace := r.Pace
		early := "none"
		if pace.Early > 0 {
			early = fmt.Sprint(pace.Early)
		}
		text := fmt.Sprintf("%s: half to a version %s old or less, %s to a version less than %s old",
			count(pace.Updates, "update"), Span(pace.Median()), early, wait)
		if pace.Updates == 1 {
			text = fmt.Sprintf("1 update, to a version that was %s old", Span(pace.Median()))
		}
		p.wrapped(fmt.Sprintf("  %-*s  ", longest, r.Project), indent, text)
		if q := pace.Quickest; q != nil && pace.Updates > 1 {
			p.wrapped(indent, indent+"  ", fmt.Sprintf("quickest: %s %s, %s after its release", q.Name, q.Version, Span(q.After())))
		}
	}
	for _, r := range still {
		p.wrapped(fmt.Sprintf("  %-*s  ", longest, r.Project), indent, "no updates in that time")
	}
	p.line("")
	p.wrapped("  ", "  ", "An update is a lockfile moving a package it already had to another version. Packages that are new to a lockfile are not counted.")
}

func (p *printer) notCovered(report Report) {
	p.line("")
	p.line("What this check did not cover")
	p.bullet("Attacks nobody has reported yet. FINE means that no known incident names the version and that it is past the waiting period, not that it is proven safe.")
	switch {
	case report.FeedRead == nil:
		p.bullet("Attacks reported since this copy of the tool was built. \"mad-act feed\" picks those up from the public OSV list and saves them for this check; it has not been run here.")
	case report.AsOf.Sub(*report.FeedRead) > staleFeed:
		p.bullet(fmt.Sprintf("Attacks reported since %s, when \"mad-act feed\" last picked up new incidents. Run it again first.", report.FeedRead.Format("2006-01-02")))
	}

	var unrecorded, noHistory, shallow, notOnRegistry []string
	unread, steps, byLabel := 0, 0, 0
	for _, r := range report.Results {
		if len(r.Unrecorded) > 0 {
			unrecorded = append(unrecorded, r.Project)
		}
		switch r.History {
		case HistoryNone:
			if r.Packages > 0 {
				noHistory = append(noHistory, r.Project)
			}
		case HistoryShallow:
			shallow = append(shallow, r.Project)
		}
		for _, pkg := range r.NotOnRegistry {
			if !contains(notOnRegistry, pkg) {
				notOnRegistry = append(notOnRegistry, pkg)
			}
		}
		unread += r.Unread
		steps += r.BuildSteps
		byLabel += r.StepsByLabel
	}
	sort.Strings(unrecorded)
	sort.Strings(noHistory)
	sort.Strings(shallow)
	sort.Strings(notOnRegistry)

	if len(unrecorded) > 0 {
		p.bullet(fmt.Sprintf("The versions installed by %s with no lockfile the tool can read. Nothing records them: %s.",
			count(len(unrecorded), "project"), some(unrecorded)))
	}
	if report.Failure != "" {
		p.bullet(fmt.Sprintf("%s whose release time could not be read from the registry (%s). The versions of those packages were not judged; run the check again.",
			count(report.FailedPackages, "package"), report.Failure))
	}
	if len(notOnRegistry) > 0 {
		p.bullet(fmt.Sprintf("%s that the registry has no release time for (private packages, or packages installed from somewhere else): %s.",
			count(len(notOnRegistry), "package version"), some(notOnRegistry)))
	}
	if byLabel > 0 {
		p.bullet(fmt.Sprintf("How new the code behind each build step is. %d of the %s named by a label, which can be moved to other code at any time; a commit ID cannot.",
			byLabel, countVerb(steps, "build step is", "build steps are")))
	}
	if len(noHistory) > 0 {
		p.bullet(fmt.Sprintf("When each version was taken, for %s whose git history was not read (not a git checkout, or history was switched off): %s.",
			count(len(noHistory), "project"), some(noHistory)))
	}
	if len(shallow) > 0 {
		p.bullet(fmt.Sprintf("When each version was taken, for %s that only hold their newest commits: %s. On GitHub Actions, check out with \"fetch-depth: 0\" to get the full history.",
			count(len(shallow), "checkout"), some(shallow)))
	}
	p.bullet("Packages fetched outside the lockfile (npx, npm install -g, Dockerfiles), developer laptops, and build systems other than GitHub Actions.")
}

// some joins names, cutting a long list short.
func some(names []string) string {
	if len(names) <= listed {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(names[:listed], ", "), len(names)-listed)
}

func contains(list []string, item string) bool {
	for _, have := range list {
		if have == item {
			return true
		}
	}
	return false
}

// days writes a number of days, which is whole unless someone asked for a
// fraction.
func days(n float64) string {
	if n == 1 {
		return "1 day"
	}
	return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.2f", n), "0"), ".") + " days"
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func countVerb(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

type printer struct {
	w io.Writer
	// blank is set after an empty line, so two are never printed in a row.
	blank bool
}

func (p *printer) line(format string, args ...any) {
	text := format
	if len(args) > 0 {
		text = fmt.Sprintf(format, args...)
	}
	if text == "" && p.blank {
		return
	}
	p.blank = text == ""
	fmt.Fprintln(p.w, text)
}

// wrapped prints text broken at spaces, with first before the first line and
// rest before the others.
func (p *printer) wrapped(first, rest, text string) {
	prefix := first
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(prefix)+len(line)+1+len(word) > width {
			p.line("%s", prefix+line)
			prefix, line = rest, ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	p.line("%s", prefix+line)
}

func (p *printer) bullet(text string) { p.wrapped("  - ", "    ", text) }
