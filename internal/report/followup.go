package report

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/lockfile"
)

// The follow-up of an incident is two things. Each affected project gets a
// task: what was found and a checklist, written so that it can be opened
// as an issue in the project and brought up to date by a later run. And
// the incident as a whole gets a report for the people who were not part
// of the response: managers and auditors.

const minute = "2006-01-02 at 15:04 UTC"

// Task is the follow-up for one project and one incident.
type Task struct {
	Incident string `json:"incident"`
	Project  string `json:"project"`
	// Repo is the project on GitHub as owner/name, or "" when the
	// project was not read from GitHub.
	Repo    string        `json:"repo,omitempty"`
	Verdict check.Verdict `json:"verdict"`
	Title   string        `json:"title"`
	// Body is the task in Markdown. Its first line is a marker by which a
	// later run finds the task again.
	Body string `json:"body"`
	// Done and Open count the items of the checklist that the tool can
	// tick by itself.
	Done int `json:"done"`
	Open int `json:"open"`
}

// Marker is the line that marks an issue as the task of one incident.
func Marker(incident string) string {
	return "<!-- mad-act task for incident " + incident + " -->"
}

// item is one line of a checklist.
type item struct {
	done bool
	text string
}

func (i item) String() string {
	if i.done {
		return "- [x] " + i.text
	}
	return "- [ ] " + i.text
}

// Tasks writes one task for every project the incident reached or may have
// reached.
func Tasks(in Incident, now time.Time) []Task {
	var tasks []Task
	for _, r := range in.Results {
		if r.Verdict < check.Possible {
			continue
		}
		tasks = append(tasks, task(in, r, now))
	}
	return tasks
}

func headline(v check.Verdict) string {
	switch v {
	case check.Confirmed:
		return "a build ran the poisoned code"
	case check.Listed:
		return "the files name the poisoned code"
	}
	return "a build may have fetched the poisoned code"
}

func task(in Incident, r check.Result, now time.Time) Task {
	inc := in.Incident
	t := Task{Incident: inc.ID, Project: r.Project, Repo: repoOf(r.Path), Verdict: r.Verdict,
		Title: fmt.Sprintf("[mad-act] %s: %s", inc.ID, headline(r.Verdict))}

	var b strings.Builder
	say := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	say("%s", Marker(inc.ID))
	say("**%s: %s.** Incident `%s`: %s", r.Verdict, headline(r.Verdict), inc.ID, inc.Title)
	say("")
	if poisoned := describePoisoned(inc); poisoned != "" {
		say("Poisoned: %s. %s", poisoned, describeWindow(inc))
	} else {
		say("%s", describeWindow(inc))
	}
	say("%s", describeMalware(inc))
	say("")
	say("## What was found")
	say("")
	say("As of %s:", now.UTC().Format(minute))
	say("")
	for _, f := range r.Findings {
		if f.Verdict < check.Possible {
			continue
		}
		line := "- " + f.Text
		for n, link := range f.Links {
			line += fmt.Sprintf(" ([%s](%s))", map[bool]string{true: "build", false: "last build"}[n == 0], link)
		}
		say("%s", line)
	}
	if len(r.Jobs) > 0 {
		say("")
		if r.JobsRan {
			say("Build jobs that ran it, going by the build records:")
		} else {
			say("Build jobs that would have fetched it:")
		}
		say("")
		for _, job := range r.Jobs {
			line := fmt.Sprintf("- `%s`, job `%s` (%s): secrets in reach: %s; built-in token: %s",
				strings.TrimPrefix(job.Workflow, ".github/workflows/"), job.Job, job.Why, describeSecrets(job), job.Token)
			if job.ScriptsOff != nil {
				line += "; install scripts: " + describeScripts(inc, job)
			}
			say("%s", line)
		}
	}

	items := checklist(in, r)
	say("")
	say("## To do")
	say("")
	for _, it := range items {
		say("%s", it)
		if it.done {
			t.Done++
		} else {
			t.Open++
		}
	}
	say("- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.")
	taskGuides(say, in, r.Project, t.Repo)
	if len(r.Advice) > 0 {
		say("")
		say("## To keep the next one out")
		say("")
		for _, advice := range r.Advice {
			say("- %s", advice)
		}
	}
	if len(r.Notes) > 0 {
		say("")
		say("## Notes")
		say("")
		for _, note := range r.Notes {
			say("- %s", capital(note))
		}
	}
	say("")
	say("---")
	say("Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: %s. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.",
		strings.Join(inc.References, ", "))
	t.Body = b.String()
	return t
}

// checklist lists what the tool can see being done: each secret in reach
// replaced, and the project's files no longer naming the poisoned code.
func checklist(in Incident, r check.Result) []item {
	var items []item
	names := []string{r.Project, r.Project + " (possible)"}
	for _, s := range in.Secrets {
		for n, project := range s.Projects {
			if project != names[0] && project != names[1] {
				continue
			}
			what := fmt.Sprintf("Replace `%s` (%s)", s.Name, s.Label)
			if s.Name == everySecret {
				what = "Replace " + everySecret
			}
			switch {
			case s.Shielded:
				items = append(items, item{true, fmt.Sprintf("`%s` needs no replacing: the jobs that hold it install with install scripts off, and this malware starts from an install script", s.Name)})
			case n >= len(s.Stores):
				items = append(items, item{false, what})
			default:
				st := s.Stores[n]
				items = append(items, item{st.State == stateReplaced, what + ": " + describeStore(st)})
			}
		}
	}

	// The files: what names the poisoned code now, and what did once.
	now, once := []string{}, []string{}
	for _, f := range r.Findings {
		if f.Verdict != check.Listed || f.File == "" {
			continue
		}
		what := fmt.Sprintf("`%s` names %s %s", f.File, f.Package, f.Version)
		if _, isLockfile := lockfile.KindOf(f.File); !isLockfile {
			what = fmt.Sprintf("`%s` pins %s to the bad commit %s", f.File, f.Package, shortID(f.Version))
		}
		if f.Commit != "" {
			once = append(once, fmt.Sprintf("`%s` named %s %s, first in commit %s", f.File, f.Package, f.Version, shortID(f.Commit)))
		} else {
			now = append(now, what)
		}
	}
	switch {
	case len(now) > 0:
		items = append(items, item{false, "Move off the poisoned code: " + strings.Join(now, "; ")})
	case len(once) > 0:
		items = append(items, item{true, "Move off the poisoned code: no file names it now (" + strings.Join(once, "; ") + ")"})
	}
	return items
}

func shortID(id string) string {
	if len(id) > 7 {
		return id[:7]
	}
	return id
}

// repoOf takes owner/name out of the address of a project on GitHub.
func repoOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2] + "/" + parts[len(parts)-1]
}

// Final writes the report on one incident for people who were not part of
// the response, in Markdown. tool is the version of the tool.
func Final(run Run, in Incident, now time.Time, tool string) string {
	inc := in.Incident
	var b strings.Builder
	say := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	var affected, unknown, clear []check.Result
	for _, r := range in.Results {
		switch {
		case r.Verdict >= check.Possible:
			affected = append(affected, r)
		case r.Verdict == check.Unknown:
			unknown = append(unknown, r)
		default:
			clear = append(clear, r)
		}
	}
	var open []string
	for _, r := range affected {
		for _, it := range checklist(in, r) {
			if !it.done {
				open = append(open, fmt.Sprintf("%s: %s", r.Project, it.text))
			}
		}
	}

	say("# Incident report: %s", inc.Title)
	say("")
	say("Incident `%s`. Written by mad-act %s on %s.", inc.ID, tool, now.UTC().Format(minute))
	say("")
	say("## Summary")
	say("")
	if inc.Summary != "" {
		say("%s", strings.TrimSpace(inc.Summary))
		say("")
	}
	if poisoned := describePoisoned(inc); poisoned != "" {
		say("- **Poisoned:** %s. %s", poisoned, describeWindow(inc))
	} else {
		say("- **When:** %s", describeWindow(inc))
	}
	say("- **What it does:** %s", describeMalware(inc))
	whose := ""
	if run.Scan != nil && len(run.Scan.Targets) > 0 {
		whose = " of " + strings.Join(run.Scan.Targets, ", ")
		if strings.Contains(strings.Join(run.Scan.Targets, ""), "/") {
			whose = " (" + shorten(run.Scan.Targets, 4) + ")"
		}
	}
	say("- **Checked:** %s%s: %s.", count(len(in.Results), "project"), whose, tally(in.Results))
	switch {
	case len(affected) == 0:
		say("- **Result:** no project was reached.")
	case len(open) == 0:
		say("- **Result:** %s reached. Everything the tool can check has been done.", countVerb(len(affected), "project was", "projects were"))
	default:
		say("- **Result:** %s reached. **%s open**, listed below.", countVerb(len(affected), "project was", "projects were"), countVerb(len(open), "item is", "items are"))
	}
	if in.TimeToSafe != nil {
		say("- **%s", strings.Replace(in.TimeToSafe.Describe(), ": ", ":** ", 1))
	}

	say("")
	say("## Timeline")
	say("")
	say("Times are in UTC.")
	say("")
	say("| When | What |")
	say("|---|---|")
	for _, e := range incidentTimeline(in, now) {
		say("| %s | %s |", e.at.UTC().Format("2006-01-02 15:04"), e.text)
	}

	if len(affected) > 0 {
		say("")
		say("## Projects that were reached")
		for _, r := range affected {
			say("")
			name := r.Project
			if repoOf(r.Path) != "" {
				name = fmt.Sprintf("[%s](%s)", r.Project, r.Path)
			}
			say("### %s: %s", name, r.Verdict)
			say("")
			for _, f := range r.Findings {
				if f.Verdict < check.Possible {
					continue
				}
				line := "- " + f.Text
				for n, link := range f.Links {
					line += fmt.Sprintf(" ([%s](%s))", map[bool]string{true: "build", false: "last build"}[n == 0], link)
				}
				say("%s", line)
			}
			if items := checklist(in, r); len(items) > 0 {
				say("")
				say("| Done | To do |")
				say("|---|---|")
				for _, it := range items {
					say("| %s | %s |", map[bool]string{true: "yes", false: "**no**"}[it.done], it.text)
				}
			}
			for _, note := range r.Notes {
				say("")
				say("Note: %s.", strings.TrimSuffix(note, "."))
			}
		}
	}

	say("")
	say("## Open items")
	say("")
	if len(open) == 0 {
		say("None that the tool can check.")
	}
	for _, it := range open {
		say("- %s", it)
	}
	if len(affected) > 0 {
		say("- For every replaced secret: whether its old value was cancelled where it was issued, and whether it was used since the attack began. The tool cannot see either.")
	}
	if len(guidesFor([][]Secret{in.Secrets}, "")) > 0 {
		say("")
		say("How to replace each kind of secret is written in the task of each project (`mad-act tasks`), and `mad-act guide NAME` prints it for one secret.")
	}

	if len(unknown) > 0 {
		say("")
		say("## Projects that could not be settled")
		say("")
		say("The files of these projects do not record enough to say either way.")
		say("")
		for _, r := range unknown {
			var reasons []string
			for _, f := range r.Findings {
				if f.Verdict == check.Unknown {
					reasons = append(reasons, f.Text)
				}
			}
			say("- %s: %s", r.Project, strings.Join(reasons, "; "))
		}
	}

	say("")
	say("## Projects that are clear")
	say("")
	if len(clear) == 0 {
		say("None.")
	} else {
		names := make([]string, len(clear))
		for i, r := range clear {
			names[i] = r.Project
		}
		say("%s: %s.", count(len(clear), "project"), strings.Join(names, ", "))
		for _, r := range clear {
			if !r.RuledOut {
				continue
			}
			for _, note := range r.Notes {
				say("")
				say("%s: %s", r.Project, note)
			}
		}
	}

	say("")
	say("## What this report does not cover")
	say("")
	if run.Scan != nil {
		for _, limit := range scanLimits(run) {
			say("- %s", limit)
		}
	}
	say("- Developer laptops, and build systems other than GitHub Actions.")

	say("")
	say("## How this report was made")
	say("")
	if s := run.Scan; s != nil {
		read := fmt.Sprintf("%s read", count(s.Builds, "build"))
		if !s.LogsOff {
			read += fmt.Sprintf(", %s searched", count(s.Logs, "build log"))
		}
		say("- mad-act %s read the files of %s on GitHub, on every branch and pull request and in every earlier commit, and their build records: %s, in %s to GitHub. Every one of them was a read.",
			tool, count(run.Projects, "project"), read, count(s.Requests, "request"))
	}
	say("- What the poisoned code is, and when it could be downloaded, comes from the incident file `%s`, whose sources are: %s", inc.ID, strings.Join(inc.References, ", "))
	say("- Whether a secret was replaced is read from the date GitHub records for its last change. The tool never sees the value of a secret.")
	return b.String()
}

type event struct {
	at   time.Time
	text string
}

// incidentTimeline puts what is known about the incident in the order it happened.
func incidentTimeline(in Incident, now time.Time) []event {
	inc := in.Incident
	var events []event
	add := func(at *time.Time, format string, args ...any) {
		if at != nil && !at.IsZero() {
			events = append(events, event{at.UTC(), fmt.Sprintf(format, args...)})
		}
	}
	span := inc.Span()
	add(span.Start, "The attack began: the poisoned code could be downloaded")
	add(span.End, "The attack ended: the poisoned code could no longer be downloaded")
	add(inc.Reported, "The attack was made public")
	for _, r := range in.Results {
		if r.Verdict < check.Possible {
			continue
		}
		var first, last *time.Time
		builds := 0
		for _, f := range r.Findings {
			if f.First == nil || f.Verdict < check.Possible {
				continue
			}
			builds = max(builds, f.Builds)
			if first == nil || f.First.Before(*first) {
				first = f.First
			}
			if last == nil || f.Last.After(*last) {
				last = f.Last
			}
		}
		ran := "ran the poisoned code"
		if r.Verdict < check.Confirmed {
			ran = "may have run the poisoned code"
		}
		switch {
		case first == nil:
		case builds < 2 || first.Equal(*last):
			add(first, "%s: a build %s", r.Project, ran)
		default:
			add(first, "%s: the first build that %s", r.Project, ran)
			add(last, "%s: the last build that %s", r.Project, ran)
		}
	}
	for _, s := range in.Secrets {
		for _, st := range s.Stores {
			if st.State == stateReplaced {
				add(st.Changed, "%s: `%s` replaced", strings.TrimSuffix(st.Project, " (possible)"), s.Name)
			}
		}
	}
	if t := in.TimeToSafe; t != nil && t.SafeAt != nil {
		add(t.SafeAt, "Every secret in reach has been replaced")
	}
	add(&now, "This report")
	sort.SliceStable(events, func(i, j int) bool { return events[i].at.Before(events[j].at) })
	return events
}
