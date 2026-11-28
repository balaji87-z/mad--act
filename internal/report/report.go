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
	"github.com/balaji87-z/mad-act/internal/feed"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/secrets"
)

type Run struct {
	Projects int `json:"projects_checked"`
	// HistoryRead is how many of the projects had their git history read.
	HistoryRead int `json:"projects_with_history_read"`
	// Feed is set when incidents were also picked up from a public feed.
	Feed      *feed.Summary `json:"feed,omitempty"`
	Incidents []Incident    `json:"incidents"`
}

type Incident struct {
	Incident *incident.Incident `json:"incident"`
	Results  []check.Result     `json:"results"`
	// Secrets are the secrets in reach of the affected jobs, the ones to
	// replace first at the top.
	Secrets []Secret `json:"secrets_to_replace,omitempty"`
	// NewFindings are the folders of the projects whose verdict is new or
	// worse than in the previous run of the feed.
	NewFindings []string `json:"new_findings,omitempty"`
}

// Secret is one secret name in reach of a job that would have run the
// poisoned code.
type Secret struct {
	Name string `json:"name"`
	secrets.Kind
	// Projects are the projects whose jobs hold it. A name used by several
	// projects may be one shared secret or several separate ones.
	Projects []string `json:"projects"`
	// Shielded is set when every job holding the secret installs with
	// install scripts off and the malware only starts from one.
	Shielded bool `json:"install_scripts_off,omitempty"`
}

// everySecret stands in for the names of a job that is handed all of the
// repository's secrets.
const everySecret = "every secret the repository can use"

type Options struct {
	// All also lists clear projects and incidents where every project is
	// clear, which are otherwise only counted.
	All bool
	// NewOnly leaves out everything the previous run of the feed already
	// reported.
	NewOnly bool
}

// NewIncident sorts the results of one incident and works out which secrets
// to replace.
func NewIncident(inc *incident.Incident, results []check.Result, fresh map[string]bool) Incident {
	Sort(results)
	in := Incident{Incident: inc, Results: results, Secrets: rank(inc, results)}
	for _, r := range results {
		if fresh[r.Path] {
			in.NewFindings = append(in.NewFindings, r.Path)
		}
	}
	return in
}

// rank lists the secrets in reach of the affected jobs, most powerful first.
func rank(inc *incident.Incident, results []check.Result) []Secret {
	byName := map[string]*Secret{}
	var list []*Secret
	for _, r := range results {
		if r.Verdict < check.Possible {
			continue
		}
		project := r.Project
		if r.Verdict == check.Possible {
			project += " (possible)"
		}
		for _, job := range r.Jobs {
			shielded := job.ScriptsOff != nil && *job.ScriptsOff && inc.RunsOnInstallOnly()
			names := job.Secrets
			if job.AllSecrets {
				names = []string{everySecret}
			}
			for _, name := range names {
				s := byName[name]
				if s == nil {
					s = &Secret{Name: name, Kind: secrets.Classify(name), Shielded: true}
					if name == everySecret {
						s.Kind = secrets.Kind{Rank: 0, Label: "handed to the job in full"}
					}
					byName[name] = s
					list = append(list, s)
				}
				if !contains(s.Projects, project) {
					s.Projects = append(s.Projects, project)
				}
				if !shielded {
					s.Shielded = false
				}
			}
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Shielded != b.Shielded {
			return !a.Shielded
		}
		if a.Rank != b.Rank {
			return a.Rank < b.Rank
		}
		return a.Name < b.Name
	})
	out := make([]Secret, len(list))
	for i, s := range list {
		out[i] = *s
	}
	return out
}

func JSON(w io.Writer, run Run, opts Options) error {
	if opts.NewOnly {
		run = onlyNew(run)
	}
	if run.Incidents == nil {
		run.Incidents = []Incident{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(run)
}

const (
	width  = 96
	column = "          " // as wide as the longest verdict plus a space
)

// collapseAbove is the number of incidents past which the summary lists
// only the ones that found something. A feed can bring dozens.
const collapseAbove = 8

func Text(w io.Writer, run Run, opts Options) {
	p := &printer{w: w}
	known := len(run.Incidents)
	if opts.NewOnly {
		// Nothing new prints nothing, so a scheduled run only makes a sound
		// when there is something to read.
		if run = onlyNew(run); len(run.Incidents) == 0 {
			return
		}
	}
	if run.Feed != nil {
		p.feed(run)
	}

	source := "files on disk"
	switch {
	case run.HistoryRead == run.Projects && run.Projects > 0:
		source = "files on disk and git history"
	case run.HistoryRead > 0:
		source = fmt.Sprintf("files on disk, and git history for %d of them", run.HistoryRead)
	}
	p.line("Checked %s against %s (%s).", count(run.Projects, "project"), count(known, "known incident"), source)
	if opts.NewOnly {
		p.line("Only what the last run did not report is shown.")
	}

	if len(run.Incidents) > 1 {
		p.line("")
		longest := 0
		for _, in := range run.Incidents {
			if n := len(in.Incident.ID); n > longest {
				longest = n
			}
		}
		quiet := 0
		for _, in := range run.Incidents {
			if len(run.Incidents) > collapseAbove && !opts.All && check.Worst(in.Results) < check.Possible {
				quiet++
				continue
			}
			line := fmt.Sprintf("  %-*s  %s", longest, in.Incident.ID, tally(in.Results))
			if len(in.NewFindings) > 0 {
				line += fmt.Sprintf("  (%d new)", len(in.NewFindings))
			}
			p.line("%s", line)
		}
		if quiet > 0 {
			p.line("  %s: no project listed or possible (run with --all to list them)", countOther(quiet, quiet < len(run.Incidents), "incident"))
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
	if run.Feed != nil {
		p.bullet("Malware that no public record names yet. The feed is only as fast and as complete as the reports behind it, and it reads malicious-package records only: an old attack that was filed as an ordinary advisory is not picked up.")
		if anyUnknown(run) {
			p.bullet("Packages that other packages bring into a project without a lockfile. Their names are written down nowhere, so the feed was not asked about them.")
		}
		if run.Feed.Excluded > 0 {
			p.bullet(fmt.Sprintf("%s held back by --exclude. The feed was not asked about them; the incident files were still checked.",
				countVerb(run.Feed.Excluded, "package name", "package names")))
		}
	}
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
			p.project(inc, r, contains(in.NewFindings, r.Path))
			p.line("")
		}
	}
	p.secrets(in.Secrets)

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

func (p *printer) project(inc *incident.Incident, r check.Result, fresh bool) {
	name := r.Project
	if fresh {
		name += "  (new since the last run)"
	}
	p.line("%-*s%s", len(column), r.Verdict, name)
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
	if len(r.Advice) > 0 {
		p.line("%sTo keep the next one out:", column)
		for _, advice := range r.Advice {
			p.wrapped(column+"  - ", column+"    ", advice)
		}
	}
	for _, note := range r.Notes {
		p.wrapped(column+"Note: ", column+"  ", note)
	}
}

// secrets prints the secrets to replace for one incident.
func (p *printer) secrets(list []Secret) {
	var exposed, shielded []Secret
	nameWidth, kindWidth := 0, 0
	for _, s := range list {
		if s.Shielded {
			shielded = append(shielded, s)
			continue
		}
		exposed = append(exposed, s)
		nameWidth = max(nameWidth, len(s.Name))
		kindWidth = max(kindWidth, len(s.Label))
	}
	if len(exposed) > 0 {
		todo := fmt.Sprintf("To do: if a build ran the poisoned code, replace %s, most powerful first.", count(len(exposed), "secret"))
		if len(exposed) == 1 {
			todo = "To do: if a build ran the poisoned code, replace this secret."
		}
		p.wrapped("", "", todo)
		for i, s := range exposed {
			first := fmt.Sprintf("  %2d. %-*s  %-*s  ", i+1, nameWidth, s.Name, kindWidth, s.Label)
			p.wrapped(first, strings.Repeat(" ", len(first)), strings.Join(s.Projects, ", "))
		}
		if len(exposed) > 1 {
			p.wrapped("  ", "  ", "The order is a guess from each name; the tool cannot see what a secret gives access to.")
		}
	}
	if len(shielded) > 0 {
		items := make([]string, len(shielded))
		for i, s := range shielded {
			items[i] = fmt.Sprintf("%s (%s)", s.Name, strings.Join(s.Projects, ", "))
		}
		p.wrapped("Not on the list, because the jobs that hold them install with install scripts off: ", "  ",
			strings.Join(items, ", ")+".")
	}
	if len(list) > 0 {
		p.line("")
	}
}

// feed prints what the public feed added to this run.
func (p *printer) feed(run Run) {
	f := run.Feed
	const layout = "2006-01-02 15:04 UTC"
	if f.Offline {
		p.wrapped("", "  ", fmt.Sprintf("Offline: used the incident files saved from %s by earlier runs. %s the packages in these projects.",
			f.Source, countVerb(f.Records, "saved record names one of", "saved records name one of")))
	} else {
		p.wrapped("", "  ", fmt.Sprintf("Asked %s about %s: %s one of them.", f.Source, count(f.Asked, "package name"),
			countVerb(f.Records, "malicious-package record names", "malicious-package records name")))
	}
	if f.Excluded > 0 && !f.Offline {
		p.wrapped("  ", "    ", fmt.Sprintf("%s held back by --exclude and not checked against the feed.",
			countVerb(f.Excluded, "name was", "names were")))
	}
	if n := len(f.Covered); n > 0 {
		items := make([]string, n)
		for i, c := range f.Covered {
			items[i] = fmt.Sprintf("%s (%s)", c.Record, c.By)
		}
		p.wrapped("  ", "    ", fmt.Sprintf("%s already covered by an incident file: %s.", countVerb(n, "is", "are"), shorten(items, 4)))
	}
	if n := len(f.Skipped); n > 0 {
		items := make([]string, n)
		for i, s := range f.Skipped {
			items[i] = fmt.Sprintf("%s (%s)", s.Record, s.Reason)
		}
		p.wrapped("  ", "    ", fmt.Sprintf("%s not checked: %s.", countVerb(n, "was", "were"), shorten(items, 4)))
	}
	if n := f.Records - len(f.Covered) - len(f.Skipped); n > 0 {
		p.wrapped("  ", "    ", fmt.Sprintf("%s checked as %s.", countVerb(n, "is", "are"), map[bool]string{true: "an incident", false: "incidents"}[n == 1]))
	}

	switch {
	case f.PreviousRun == nil:
		p.wrapped("", "  ", "This is the first run with this state folder, so nothing is marked as new.")
	case len(f.NewIncidents) == 0 && f.NewFindings == 0:
		p.wrapped("", "  ", fmt.Sprintf("Nothing new since the last run (%s).", f.PreviousRun.UTC().Format(layout)))
	default:
		var parts []string
		if n := len(f.NewIncidents); n > 0 {
			parts = append(parts, fmt.Sprintf("%s (%s)", count(n, "incident"), shorten(f.NewIncidents, 4)))
		}
		if f.NewFindings > 0 {
			parts = append(parts, countVerb(f.NewFindings, "project newly listed or possible", "projects newly listed or possible"))
		}
		p.wrapped("", "  ", fmt.Sprintf("New since the last run (%s): %s.", f.PreviousRun.UTC().Format(layout), strings.Join(parts, "; ")))
	}
	p.line("")
}

// onlyNew keeps the incidents with new findings, and of their results only
// the new ones.
func onlyNew(run Run) Run {
	var kept []Incident
	for _, in := range run.Incidents {
		if len(in.NewFindings) == 0 {
			continue
		}
		var results []check.Result
		for _, r := range in.Results {
			if contains(in.NewFindings, r.Path) {
				results = append(results, r)
			}
		}
		kept = append(kept, NewIncident(in.Incident, results, set(in.NewFindings)))
	}
	run.Incidents = kept
	return run
}

func set(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		out[item] = true
	}
	return out
}

// shorten joins the first few items and counts the rest.
func shorten(items []string, show int) string {
	if len(items) > show+1 {
		return strings.Join(items[:show], ", ") + fmt.Sprintf(" and %d more", len(items)-show)
	}
	return strings.Join(items, ", ")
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
		items = append(items, inc.Describe(name))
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
	if inc.Target == incident.TargetUnknown {
		return "The public record does not say what this malware does. Until someone has read it, treat every secret in reach of a build that installed it as stolen."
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
		if n := len(incidents[name]); len(run.Incidents) > 1 && n < len(run.Incidents) {
			applies := strings.Join(incidents[name], ", ")
			if n > collapseAbove {
				applies = fmt.Sprintf("%d of the %d incidents", n, len(run.Incidents))
			}
			p.wrapped(column+"  Applies to: ", column+"    ", applies)
		}
	}
}

func anyUnknown(run Run) bool {
	for _, in := range run.Incidents {
		for _, r := range in.Results {
			if r.Verdict == check.Unknown {
				return true
			}
		}
	}
	return false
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

// countOther is count with "other" in front when the things counted are the
// rest of a longer list.
func countOther(n int, other bool, noun string) string {
	if !other {
		return count(n, noun)
	}
	if n == 1 {
		return "1 other " + noun
	}
	return fmt.Sprintf("%d other %ss", n, noun)
}

func countVerb(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
