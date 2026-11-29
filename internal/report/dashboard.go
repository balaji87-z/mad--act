package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/secrets"
)

// The dashboard is one page of HTML that shows where a response stands:
// the incidents with something still open, the projects each one reached,
// and how many of the secrets in reach have been replaced. It is a picture
// of one scan. The page holds everything it needs, loads nothing from the
// network and runs no script, so it can be mailed, or put on a web server
// as it is.
//
// Much of what it shows comes out of the projects that were scanned: file
// names, package names, the names of jobs and secrets. All of it goes
// through html/template, which escapes it for the place it lands in.

//go:embed dashboard.html.tmpl
var dashboardPage string

// pageStyle is the style sheet every page the tool writes shares.
//
//go:embed page.css
var pageStyle string

// styled puts the shared style sheet into a page.
func styled(page string) string {
	return strings.Replace(page, "/* shared style */\n", pageStyle, 1)
}

var dashboardTemplate = template.Must(template.New("dashboard").Parse(styled(dashboardPage)))

type dashboard struct {
	// Whose names what was scanned: "acme", or the projects by name.
	Whose   string
	Now     string
	Tool    string
	Scanned string
	Made    string
	Failed  []string
	Tiles   []dashTile
	// Open are the incidents that reached a project and have an item the
	// tool can check still open; Done are the ones that reached a project
	// and have none; Quiet are the ones that reached nothing.
	Open         []dashIncident
	Done         []dashIncident
	Quiet        []dashQuiet
	QuietCount   string
	NoneOpen     string
	Unknown      []dashUnknown
	UnknownCount string
	Limits       []string
}

type dashTile struct {
	Value, Label, Note string
	// Tone is "bad", "warn", "ok" or "".
	Tone string
}

type dashQuiet struct {
	ID, Title string
	// Unknown says how many projects could not be settled for it.
	Unknown string
}

type dashUnknown struct {
	Project string
	Reasons []string
	Applies string
}

type dashIncident struct {
	ID, Title, Poisoned, Window, Malware, Tally, TimeToSafe string
	Sources                                                 []string
	OpenItems                                               int
	OpenText                                                string
	// Counted is the number of secrets GitHub gave a date for, Replaced
	// how many of them were changed since the attack, and Undated says
	// how many have no date.
	Counted, Replaced, Percent int
	Undated                    string
	Projects                   []dashProject
	Secrets                    []dashSecret
	Guides                     []dashGuide
	GuideOrder                 string
	GuideStore                 template.HTML
}

type dashProject struct {
	Name, URL string
	Verdict   string
	// Class is the verdict in small letters, for the colour.
	Class       string
	Headline    string
	Open        int
	OpenText    string
	Findings    []dashFinding
	JobsHeading string
	Jobs        []string
	Items       []dashItem
	Advice      []string
	Notes       []string
}

type dashFinding struct {
	Text  string
	Links []dashLink
}

type dashLink struct{ URL, Label string }

type dashItem struct {
	Done bool
	Text template.HTML
}

type dashSecret struct {
	Name, Kind, Project, State, Class, Detail string
}

type dashGuide struct {
	Title  template.HTML
	Steps  []dashStep
	Source string
}

type dashStep struct {
	Name string
	Text template.HTML
}

var codeSpan = regexp.MustCompile("`([^`]+)`")

// marked turns text that marks code the way Markdown does into HTML. The
// text is escaped first, so nothing in it can become a tag.
func marked(text string) template.HTML {
	return template.HTML(codeSpan.ReplaceAllString(template.HTMLEscapeString(text), "<code>$1</code>"))
}

// Dashboard writes the page for one scan. tool is the version of the tool.
func Dashboard(run Run, now time.Time, tool string) (string, error) {
	d := dashboard{Now: now.UTC().Format(minute), Tool: tool, Whose: "projects on GitHub"}
	if s := run.Scan; s != nil {
		if len(s.Targets) > 0 {
			d.Whose = shorten(s.Targets, 4)
		}
		d.Scanned = fmt.Sprintf("%s scanned on GitHub against %s: files on every branch and pull request, git history, and build records.",
			countVerb(run.Projects, "project was", "projects were"), count(len(run.Incidents), "known incident"))
		read := fmt.Sprintf("%s read", count(s.Builds, "build"))
		if !s.LogsOff {
			read += fmt.Sprintf(", %s searched", count(s.Logs, "build log"))
		}
		d.Made = fmt.Sprintf("%s, in %s to GitHub; every one of them was a read.", capital(read), count(s.Requests, "request"))
		for _, f := range s.Failed {
			d.Failed = append(d.Failed, fmt.Sprintf("%s (%s)", f.Project, f.Reason))
		}
		d.Limits = scanLimits(run)
	}
	d.Limits = append(d.Limits, "Developer laptops, and build systems other than GitHub Actions.")

	reached := map[string]check.Verdict{}
	openItems := 0
	for _, in := range run.Incidents {
		if check.Worst(in.Results) < check.Possible {
			q := dashQuiet{ID: in.Incident.ID, Title: in.Incident.Title}
			unknown := 0
			for _, r := range in.Results {
				if r.Verdict == check.Unknown {
					unknown++
				}
			}
			if unknown > 0 {
				q.Unknown = count(unknown, "project") + " could not be settled"
			}
			d.Quiet = append(d.Quiet, q)
			continue
		}
		view := dashIncidentOf(in)
		for _, r := range in.Results {
			if r.Verdict >= check.Possible && r.Verdict > reached[r.Project] {
				reached[r.Project] = r.Verdict
			}
		}
		openItems += view.OpenItems
		if view.OpenItems > 0 {
			d.Open = append(d.Open, view)
		} else {
			d.Done = append(d.Done, view)
		}
	}
	d.QuietCount = count(len(d.Quiet), "incident")
	d.NoneOpen = "No incident reached a project."
	if len(d.Done) > 0 {
		d.NoneOpen = "Everything the tool can check has been done."
	}
	d.Unknown = dashUnknowns(run)
	d.UnknownCount = count(len(d.Unknown), "project")
	d.Tiles = dashTiles(run, d, reached, openItems)

	var b strings.Builder
	if err := dashboardTemplate.Execute(&b, d); err != nil {
		return "", err
	}
	return b.String(), nil
}

// dashTiles are the four numbers at the top of the page.
func dashTiles(run Run, d dashboard, reached map[string]check.Verdict, openItems int) []dashTile {
	incidents := dashTile{Value: fmt.Sprint(len(d.Open)), Label: "open " + plural(len(d.Open), "incident", "incidents"), Tone: "ok",
		Note: fmt.Sprintf("%s reached a project", countOf(len(d.Open)+len(d.Done), len(run.Incidents), "known incident"))}
	if len(d.Open) > 0 {
		incidents.Tone = "bad"
	}

	by := map[check.Verdict]int{}
	for _, v := range reached {
		by[v]++
	}
	var parts []string
	for _, v := range []check.Verdict{check.Confirmed, check.Listed, check.Possible} {
		if by[v] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", by[v], strings.ToLower(v.String())))
		}
	}
	projects := dashTile{Value: fmt.Sprint(len(reached)), Label: plural(len(reached), "project", "projects") + " reached", Tone: "ok",
		Note: fmt.Sprintf("of %d scanned", run.Projects)}
	if len(parts) > 0 {
		projects.Note = strings.Join(parts, ", ") + ", " + projects.Note
		projects.Tone = "warn"
		if by[check.Confirmed] > 0 {
			projects.Tone = "bad"
		}
	}

	// A secret of one project is counted once, however many incidents
	// put it in reach, and as replaced only when every one of them
	// shows it replaced.
	states := map[string]string{}
	for _, in := range run.Incidents {
		for _, s := range in.Secrets {
			if s.Shielded {
				continue
			}
			for _, st := range s.Stores {
				key := strings.TrimSuffix(st.Project, " (possible)") + "\x00" + s.Name
				switch was := states[key]; {
				case st.State == stateNotReplaced, was == "":
					states[key] = st.State
				case was == stateReplaced && st.State != stateReplaced:
					states[key] = st.State
				}
			}
		}
	}
	replaced, dated, undated := 0, 0, 0
	for _, state := range states {
		switch state {
		case stateReplaced:
			replaced++
			dated++
		case stateNotReplaced:
			dated++
		default:
			undated++
		}
	}
	secretsTile := dashTile{Value: fmt.Sprintf("%d of %d", replaced, dated), Label: plural(dated, "secret", "secrets") + " replaced", Tone: "ok",
		Note: "changed on GitHub since the attack"}
	switch {
	case dated == 0 && undated == 0:
		secretsTile.Value, secretsTile.Note = "0", "no secret is in reach of a build that was reached"
		secretsTile.Label = "secrets to replace"
	case dated == 0:
		secretsTile.Value, secretsTile.Tone = "?", "warn"
	case replaced < dated:
		secretsTile.Tone = "bad"
	}
	if undated > 0 {
		secretsTile.Note = fmt.Sprintf("%s without a date from GitHub", countVerb(undated, "more is", "more are"))
	}

	items := dashTile{Value: fmt.Sprint(openItems), Label: "open " + plural(openItems, "item", "items"), Tone: "ok",
		Note: "secrets to replace and files to repair"}
	if openItems > 0 {
		items.Tone = "bad"
	}
	return []dashTile{incidents, projects, secretsTile, items}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// countOf says "2 of 11 known incidents".
func countOf(n, of int, noun string) string {
	return fmt.Sprintf("%d of %s", n, count(of, noun))
}

func dashIncidentOf(in Incident) dashIncident {
	inc := in.Incident
	view := dashIncident{ID: inc.ID, Title: inc.Title, Poisoned: describePoisoned(inc), Window: describeWindow(inc),
		Malware: describeMalware(inc), Tally: count(len(in.Results), "project") + ": " + tally(in.Results), Sources: inc.References}
	if t := in.TimeToSafe; t != nil {
		view.TimeToSafe = capital(strings.TrimPrefix(t.Describe(), "Time to safe: "))
		view.Counted, view.Replaced = t.Secrets, t.Replaced
		view.Percent = 100 * t.Replaced / t.Secrets
		if t.Undated > 0 {
			view.Undated = fmt.Sprintf("%s no date from GitHub", countVerb(t.Undated, "more has", "more have"))
		}
	}

	for _, r := range in.Results {
		if r.Verdict < check.Possible {
			continue
		}
		p := dashProject{Name: r.Project, Verdict: r.Verdict.String(), Class: strings.ToLower(r.Verdict.String()),
			Headline: headline(r.Verdict), Advice: r.Advice}
		if repoOf(r.Path) != "" {
			p.URL = r.Path
		}
		for _, f := range r.Findings {
			if f.Verdict < check.Possible {
				continue
			}
			finding := dashFinding{Text: f.Text}
			for n, link := range f.Links {
				finding.Links = append(finding.Links, dashLink{link, map[bool]string{true: "build", false: "last build"}[n == 0]})
			}
			p.Findings = append(p.Findings, finding)
		}
		p.JobsHeading = "Build jobs that would have fetched it"
		if r.JobsRan {
			p.JobsHeading = "Build jobs that ran it, going by the build records"
		}
		for _, job := range r.Jobs {
			line := fmt.Sprintf("%s, job %s (%s): secrets in reach: %s; built-in token: %s",
				strings.TrimPrefix(job.Workflow, ".github/workflows/"), job.Job, job.Why, describeSecrets(job), job.Token)
			if job.ScriptsOff != nil {
				line += "; install scripts: " + describeScripts(inc, job)
			}
			p.Jobs = append(p.Jobs, line)
		}
		for _, it := range checklist(in, r) {
			p.Items = append(p.Items, dashItem{it.done, marked(it.text)})
			if !it.done {
				p.Open++
			}
		}
		for _, note := range r.Notes {
			p.Notes = append(p.Notes, capital(note))
		}
		p.OpenText = fmt.Sprintf("%d open", p.Open)
		view.OpenItems += p.Open
		view.Projects = append(view.Projects, p)
	}
	view.OpenText = count(view.OpenItems, "item") + " open"

	for _, s := range in.Secrets {
		for n, project := range s.Projects {
			row := dashSecret{Name: s.Name, Kind: s.Label, Project: project, State: "to replace", Class: "grey"}
			switch {
			case s.Shielded:
				row.State, row.Class = "needs no replacing", "ok"
				row.Detail = "the jobs that hold it install with install scripts off, and this malware starts from an install script"
			case n < len(s.Stores):
				st := s.Stores[n]
				row.Detail = describeStore(st)
				switch st.State {
				case stateReplaced:
					row.State, row.Class = "replaced", "ok"
				case stateNotReplaced:
					row.State, row.Class = "not replaced", "bad"
				case stateNotStored:
					row.State = "not stored now"
				default:
					row.State = "date not read"
				}
				// The badge says the state; the rest of the sentence
				// is the date and the place.
				row.Detail = strings.TrimPrefix(strings.TrimPrefix(row.Detail, "NOT REPLACED, "), "replaced ")
				if st.State == stateNotRead {
					row.Detail = ""
				}
			}
			view.Secrets = append(view.Secrets, row)
		}
	}

	for _, g := range guidesFor([][]Secret{in.Secrets}, "") {
		guide := dashGuide{Title: marked(g.title(quoted(g.Names))), Source: g.Source}
		for _, step := range g.steps() {
			if step[0] != "Source" {
				guide.Steps = append(guide.Steps, dashStep{step[0], marked(step[1])})
			}
		}
		view.Guides = append(view.Guides, guide)
	}
	view.GuideOrder = guideOrder + " " + guideGuess
	view.GuideStore = marked(secrets.Store)
	return view
}

// dashUnknowns lists the projects that could not be settled, each once,
// with the incidents it could not be settled for.
func dashUnknowns(run Run) []dashUnknown {
	at := map[string]int{}
	incidents := map[string][]string{}
	var list []dashUnknown
	for _, in := range run.Incidents {
		for _, r := range in.Results {
			if r.Verdict != check.Unknown {
				continue
			}
			n, seen := at[r.Project]
			if !seen {
				n = len(list)
				at[r.Project] = n
				list = append(list, dashUnknown{Project: r.Project})
			}
			incidents[r.Project] = append(incidents[r.Project], in.Incident.ID)
			for _, f := range r.Findings {
				if !contains(list[n].Reasons, f.Text) {
					list[n].Reasons = append(list[n].Reasons, f.Text)
				}
			}
		}
	}
	for i := range list {
		applies := incidents[list[i].Project]
		switch {
		case len(applies) == len(run.Incidents):
			list[i].Applies = "every incident"
		case len(applies) > collapseAbove:
			list[i].Applies = fmt.Sprintf("%d of the %d incidents", len(applies), len(run.Incidents))
		default:
			list[i].Applies = strings.Join(applies, ", ")
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Project < list[j].Project })
	return list
}
