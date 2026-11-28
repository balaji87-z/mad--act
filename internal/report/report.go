// Package report prints the results of a check, as text for people or as
// JSON for other programs.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/incident"
)

type Run struct {
	Projects int `json:"projects_checked"`
	// HistoryRead is how many of the projects had their git history read.
	HistoryRead int        `json:"projects_with_history_read"`
	Incidents   []Incident `json:"incidents"`
}

type Incident struct {
	Incident *incident.Incident `json:"incident"`
	Results  []check.Result     `json:"results"`
}

type Options struct {
	// All also lists clear projects and incidents where every project is
	// clear, which are otherwise only counted.
	All bool
}

func JSON(w io.Writer, run Run) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(run)
}

const (
	width  = 96
	column = "          " // as wide as the longest verdict plus a space
)

func Text(w io.Writer, run Run, opts Options) {
	p := &printer{w: w}

	source := "files on disk"
	switch {
	case run.HistoryRead == run.Projects && run.Projects > 0:
		source = "files on disk and git history"
	case run.HistoryRead > 0:
		source = fmt.Sprintf("files on disk, and git history for %d of them", run.HistoryRead)
	}
	p.line("Checked %s against %s (%s).", count(run.Projects, "project"), count(len(run.Incidents), "known incident"), source)

	if len(run.Incidents) > 1 {
		p.line("")
		longest := 0
		for _, in := range run.Incidents {
			if n := len(in.Incident.ID); n > longest {
				longest = n
			}
		}
		for _, in := range run.Incidents {
			p.line("  %-*s  %s", longest, in.Incident.ID, tally(in.Results))
		}
	}

	for _, in := range run.Incidents {
		// With several incidents, one that hit nothing is only a line in the
		// summary above.
		if len(run.Incidents) > 1 && !opts.All && check.Worst(in.Results) < check.Possible {
			continue
		}
		p.line("")
		p.line("%s", strings.Repeat("-", 72))
		p.incident(in, opts)
	}
	p.unknown(run)

	p.line("")
	p.line("What this check did not cover")
	p.bullet("Build records. LISTED and POSSIBLE mean the project's files allowed the poisoned version, not that a build installed it. Confirming that needs the build records on GitHub.")
	p.bullet("Developer laptops, and build systems other than GitHub Actions.")
	if missing := run.Projects - run.HistoryRead; missing > 0 {
		p.bullet(fmt.Sprintf("Past versions of lockfiles for %s (not a git checkout, or history was switched off).", count(missing, "project")))
	}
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

func (p *printer) incident(in Incident, opts Options) {
	inc := in.Incident
	p.wrapped("Incident "+inc.ID+": ", "  ", inc.Title)
	if poisoned := describePoisoned(inc); poisoned != "" {
		p.wrapped("  Poisoned: ", "    ", poisoned)
	}
	p.wrapped("  ", "  ", describeWindow(inc))
	p.wrapped("  ", "  ", describeMalware(inc))
	if inc.Incomplete != "" {
		p.wrapped("  This list is incomplete. ", "  ", inc.Incomplete)
	}
	p.line("")

	var clear []check.Result
	unknown := 0
	for _, r := range in.Results {
		switch r.Verdict {
		case check.Clear:
			clear = append(clear, r)
		case check.Unknown:
			unknown++
		default:
			p.project(inc, r)
			p.line("")
		}
	}

	if unknown > 0 {
		p.line("%-*s%s (listed at the end)", len(column), check.Unknown, count(unknown, "project"))
	}
	if len(clear) == 0 {
		return
	}
	p.line("%-*s%s", len(column), check.Clear, count(len(clear), "project"))
	noted := 0
	for _, r := range clear {
		if len(r.Notes) > 0 {
			noted++
		}
	}
	if opts.All {
		for _, r := range clear {
			p.line("%s%s", column, r.Project)
			for _, note := range r.Notes {
				p.wrapped(column+"  Note: ", column+"  ", note)
			}
		}
	} else if noted > 0 {
		p.wrapped(column, column, fmt.Sprintf("%s a note about something the tool did not follow. Run with --all to see them.",
			countVerb(noted, "of them has", "of them have")))
	}
}

func (p *printer) project(inc *incident.Incident, r check.Result) {
	p.line("%-*s%s", len(column), r.Verdict, r.Project)
	for _, f := range r.Findings {
		p.wrapped(column, column+"  ", f.Text)
	}
	if len(r.Jobs) > 0 {
		p.line("%sBuild jobs that would have fetched it:", column)
		for _, job := range r.Jobs {
			p.wrapped(column+"  ", column+"    ", fmt.Sprintf("%s, job %s (%s)",
				strings.TrimPrefix(job.Workflow, ".github/workflows/"), job.Job, job.Why))
			indent := column + "    "
			if job.ScriptsOff != nil {
				p.wrapped(indent+"install scripts: ", indent+"  ", describeScripts(inc, *job.ScriptsOff))
			}
			p.wrapped(indent+"secrets in reach: ", indent+"  ", describeSecrets(job))
			p.wrapped(indent+"built-in token: ", indent+"  ", job.Token)
		}
	}
	for _, note := range r.Notes {
		p.wrapped(column+"Note: ", column+"  ", note)
	}
}

func describeScripts(inc *incident.Incident, off bool) string {
	switch {
	case !off:
		return "not switched off"
	case inc.RunsOnInstallOnly():
		return "switched off, so this job downloaded the poisoned version without running its install script"
	default:
		return "switched off, which does not help if the malware is in the package's own code"
	}
}

func describeSecrets(job check.Job) string {
	switch {
	case job.AllSecrets:
		return "every secret the repository can use (the job is handed all of them)"
	case len(job.Secrets) == 0:
		return "none named in the workflow"
	}
	return strings.Join(job.Secrets, ", ")
}

func describePoisoned(inc *incident.Incident) string {
	var items []string
	for _, name := range inc.PackageNames() {
		items = append(items, name+" "+strings.Join(inc.BadVersions(name), ", "))
	}
	for _, a := range inc.Actions {
		items = append(items, "build step "+a.Name)
	}
	const show = 4
	if len(items) > show+1 {
		return strings.Join(items[:show], "; ") + fmt.Sprintf("; and %d more", len(items)-show)
	}
	return strings.Join(items, "; ")
}

func describeWindow(inc *incident.Incident) string {
	var start, end *time.Time
	endKnown := true
	each := func(w incident.Window) {
		if w.Start != nil && (start == nil || w.Start.Before(*start)) {
			start = w.Start
		}
		if w.End == nil {
			endKnown = false
		} else if end == nil || w.End.After(*end) {
			end = w.End
		}
	}
	for _, pkg := range inc.Packages {
		each(pkg.Window)
	}
	for _, a := range inc.Actions {
		each(a.Window)
	}
	const layout = "2006-01-02 15:04 UTC"
	switch {
	case start == nil:
		return "When it was available is not recorded."
	case endKnown && end != nil:
		return fmt.Sprintf("Available from %s to %s.", start.UTC().Format(layout), end.UTC().Format(layout))
	default:
		return fmt.Sprintf("Available from %s. When it was removed is not recorded.", start.UTC().Format(layout))
	}
}

func describeMalware(inc *incident.Incident) string {
	if inc.Target == incident.TargetBrowser {
		return "This malware acts in the browser of people using a site built with the package. Build secrets are not at risk, so none are listed. Rebuild and redeploy any site that was built with a poisoned version."
	}
	text := "This malware steals secrets from the machine that runs it."
	if inc.RunsOnInstallOnly() {
		text += " It starts from an install script, so a build with install scripts switched off did not run it."
	}
	return text
}

// unknown lists, once, the projects the tool could not give an answer for.
// The reason is nearly always about the project (it has no lockfile) and not
// about one incident, so repeating it under every incident would bury the
// findings that matter.
func (p *printer) unknown(run Run) {
	reasons := map[string][]string{}
	incidents := map[string][]string{}
	var names []string
	for _, in := range run.Incidents {
		for _, r := range in.Results {
			if r.Verdict != check.Unknown {
				continue
			}
			if _, seen := reasons[r.Project]; !seen {
				names = append(names, r.Project)
			}
			incidents[r.Project] = append(incidents[r.Project], in.Incident.ID)
			for _, f := range r.Findings {
				if !contains(reasons[r.Project], f.Text) {
					reasons[r.Project] = append(reasons[r.Project], f.Text)
				}
			}
		}
	}
	if len(names) == 0 {
		return
	}
	sort.Strings(names)
	p.line("")
	p.line("%s", strings.Repeat("-", 72))
	p.wrapped("", "", fmt.Sprintf("%s: the files of %s do not record enough to say either way.",
		check.Unknown, count(len(names), "project")))
	p.line("")
	for _, name := range names {
		p.line("%s%s", column, name)
		for _, reason := range reasons[name] {
			p.wrapped(column+"  ", column+"    ", reason)
		}
		if len(run.Incidents) > 1 && len(incidents[name]) < len(run.Incidents) {
			p.wrapped(column+"  Applies to: ", column+"    ", strings.Join(incidents[name], ", "))
		}
	}
}

func contains(list []string, item string) bool {
	for _, have := range list {
		if have == item {
			return true
		}
	}
	return false
}

// tally summarises the verdicts of one incident, worst first.
func tally(results []check.Result) string {
	counts := map[check.Verdict]int{}
	for _, r := range results {
		counts[r.Verdict]++
	}
	if counts[check.Clear] == len(results) {
		return "all clear"
	}
	var parts []string
	for v := check.Confirmed; v >= check.Clear; v-- {
		if counts[v] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[v], strings.ToLower(v.String())))
		}
	}
	return strings.Join(parts, ", ")
}

// Sort orders results worst verdict first, then by project name.
func Sort(results []check.Result) {
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Verdict != results[j].Verdict {
			return results[i].Verdict > results[j].Verdict
		}
		return results[i].Project < results[j].Project
	})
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
