package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/incident"
)

// The checker is the public face of the tool: a few web pages on which
// anyone names a public project on GitHub and reads whether a known attack
// reached it. This file writes those pages; internal/checker serves them.
//
// The pages are written for a reader who does not own the project. They
// show what the public record shows, and leave out what only an owner is
// asked about: whether a stored secret has been replaced.

//go:embed checker.html.tmpl
var checkerPages string

var checkerTemplate = template.Must(template.New("checker").Parse(styled(checkerPages)))

// CheckerSite is what every page of the checker says about the checker
// itself.
type CheckerSite struct {
	// Tool is the version of the tool.
	Tool string
	// Known says how many attacks are known: "11 known attacks".
	Known     string
	Incidents []CheckerIncident
	// Keep says for how long an answer is kept: "15 minutes".
	Keep string
	// Limits says what a check is held to, in a sentence.
	Limits string
	// PerVisitor says how many checks one visitor may start, and what is
	// remembered to count them. It is empty when there is no such limit.
	PerVisitor string
}

// CheckerIncident is one known attack, as the list on the first page
// shows it.
type CheckerIncident struct {
	ID, Title string
	Notes     []string
}

// NewCheckerSite describes a checker that knows the given incidents.
func NewCheckerSite(tool string, incidents []*incident.Incident, keep time.Duration, limits string) CheckerSite {
	site := CheckerSite{Tool: tool, Known: count(len(incidents), "known attack"), Keep: Span(keep), Limits: limits}
	for _, inc := range incidents {
		site.Incidents = append(site.Incidents, CheckerIncident{ID: inc.ID, Title: inc.Title})
	}
	return site
}

// Span says a length of time in words: "15 minutes", "90 seconds".
func Span(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return count(int(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return count(int(d/time.Minute), "minute")
	}
	return count(int(d.Round(time.Second)/time.Second), "second")
}

func checkerPage(name string, data any) (string, error) {
	var b strings.Builder
	if err := checkerTemplate.ExecuteTemplate(&b, name, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// CheckerHome writes the first page: the form, and what the checker does.
// problem, when set, says what was wrong with what was typed.
func CheckerHome(site CheckerSite, typed, problem string) (string, error) {
	return checkerPage("home", struct {
		Site           CheckerSite
		Typed, Problem string
	}{site, typed, problem})
}

// CheckerWait writes the page shown while a project is being checked.
// path is the address of the page, and every the seconds between loads.
func CheckerWait(site CheckerSite, name, path, state, detail string, every int) (string, error) {
	return checkerPage("wait", struct {
		Site                             CheckerSite
		Title, Name, Path, State, Detail string
		Every                            int
	}{site, "Checking " + name, name, path, state, detail, every})
}

// CheckerProblem writes the page for a project that could not be checked.
func CheckerProblem(site CheckerSite, name, problem, hint string) (string, error) {
	return checkerPage("problem", struct {
		Site                       CheckerSite
		Title, Name, Problem, Hint string
	}{site, name + ": not checked", name, problem, hint})
}

type checkerResult struct {
	Site                 CheckerSite
	Title, Name, URL     string
	Now                  string
	Verdict, Class       string
	Headline, Summary    string
	Hits                 []dashIncident
	HitsTitle            string
	Unknown              []checkerUnknown
	UnknownCount         string
	Clear                []CheckerIncident
	ClearCount           string
	Limits               []string
	Made                 string
	worst                check.Verdict
	hits, unknown, clear int
}

// checkerUnknown groups the attacks a project could not be settled for by
// the reason, which is nearly always the same one for all of them.
type checkerUnknown struct {
	Reasons   []string
	Incidents []CheckerIncident
}

// CheckerResult writes the answer for one project. run is a scan of that
// project alone, name is owner/project as GitHub spells it, and url is the
// project's page.
func CheckerResult(site CheckerSite, run Run, name, url string, now time.Time) (page string, worst check.Verdict, err error) {
	v := checkerResult{Site: site, Name: name, Now: now.UTC().Format(minute)}
	if repoOf(url) != "" {
		v.URL = url
	}
	for _, in := range run.Incidents {
		if len(in.Results) == 0 {
			continue
		}
		r := in.Results[0]
		if r.Verdict > v.worst {
			v.worst = r.Verdict
		}
		brief := CheckerIncident{ID: in.Incident.ID, Title: in.Incident.Title}
		switch {
		case r.Verdict >= check.Possible:
			hit := dashIncidentOf(in)
			for p := range hit.Projects {
				for i, item := range hit.Projects[p].Items {
					// Whether a secret was replaced is not asked on
					// this page, so its item says nothing about it.
					hit.Projects[p].Items[i].Text = template.HTML(strings.TrimSuffix(string(item.Text), ": date not read"))
				}
			}
			v.Hits = append(v.Hits, hit)
		case r.Verdict == check.Unknown:
			var reasons []string
			for _, f := range r.Findings {
				if f.Verdict == check.Unknown && !contains(reasons, f.Text) {
					reasons = append(reasons, f.Text)
				}
			}
			key := strings.Join(reasons, "\x00")
			placed := false
			for i := range v.Unknown {
				if strings.Join(v.Unknown[i].Reasons, "\x00") == key {
					v.Unknown[i].Incidents = append(v.Unknown[i].Incidents, brief)
					placed = true
				}
			}
			if !placed {
				v.Unknown = append(v.Unknown, checkerUnknown{Reasons: reasons, Incidents: []CheckerIncident{brief}})
			}
			v.unknown++
		default:
			for _, note := range r.Notes {
				brief.Notes = append(brief.Notes, capital(note))
			}
			v.Clear = append(v.Clear, brief)
		}
	}
	v.hits, v.clear = len(v.Hits), len(v.Clear)
	v.HitsTitle = plural(v.hits, "The attack", "The attacks")
	v.UnknownCount = count(v.unknown, "known attack")
	v.ClearCount = "Clear of " + count(v.clear, "known attack")
	v.Verdict, v.Class = v.worst.String(), strings.ToLower(v.worst.String())
	v.Title = name + ": " + v.Verdict
	v.Headline, v.Summary = v.words(len(run.Incidents))

	if s := run.Scan; s != nil {
		for _, limit := range scanLimits(run) {
			// The page does not say whether a secret was replaced, so
			// it has no need to say what "replaced" leaves open.
			if !strings.HasPrefix(limit, "Whether the old value of a replaced secret") {
				v.Limits = append(v.Limits, limit)
			}
		}
		read := fmt.Sprintf("%s read", count(s.Builds, "build"))
		if !s.LogsOff {
			read += fmt.Sprintf(", %s searched", count(s.Logs, "build log"))
		}
		v.Made = fmt.Sprintf("For this answer the files on every branch and pull request and the git history were read, with the build records: %s, in %s to GitHub.",
			read, count(s.Requests, "request"))
	}
	v.Limits = append(v.Limits,
		"Which secrets GitHub stores for the project, and whether any was replaced since an attack. Only the owners of a project can read that.",
		"Attacks that nobody has reported, and attacks on anything other than npm packages and GitHub Actions build steps.",
		"Developer laptops, and build systems other than GitHub Actions.")

	page, err = checkerPage("result", v)
	return page, v.worst, err
}

// words says the answer in a headline and a sentence or two.
func (v checkerResult) words(known int) (headline, summary string) {
	of := fmt.Sprintf("of the %s", count(known, "known attack"))
	if known == 1 {
		of = "known attack"
	}
	rest := ""
	switch {
	case v.unknown > 0 && v.clear > 0:
		rest = fmt.Sprintf(" %s could not be settled, and the project is clear of the other %d.", capital(count(v.unknown, "attack")), v.clear)
	case v.unknown > 0:
		rest = fmt.Sprintf(" %s could not be settled.", capital(countVerb(v.unknown, "other attack", "other attacks")))
	case v.clear > 0:
		rest = fmt.Sprintf(" The project is clear of the other %d.", v.clear)
	}
	reached := fmt.Sprintf("That is so for %d %s.", v.hits, of)
	switch v.worst {
	case check.Confirmed:
		return "A build of this project ran poisoned code.",
			reached + " The build records are below. Every secret those builds could reach should be treated as stolen." + rest
	case check.Listed:
		return "The files of this project name poisoned code.",
			reached + " The build records do not show a build that ran it, which is not the same as no build having run it: see what was found." + rest
	case check.Possible:
		return "A build of this project may have fetched poisoned code.",
			reached + " The files allowed the poisoned version and do not record which version was installed." + rest
	case check.Unknown:
		summary = fmt.Sprintf("Nothing was found, but for %d %s the files of the project do not record enough to rule it out.", v.unknown, of)
		if v.clear > 0 {
			summary += fmt.Sprintf(" The project is clear of the other %d.", v.clear)
		}
		return "No known attack was found, and not all could be ruled out.", summary
	}
	return "None of the known attacks reached this project.",
		fmt.Sprintf("The files of the project rule out all %d known attacks. That says nothing about attacks nobody has reported.", known)
}
