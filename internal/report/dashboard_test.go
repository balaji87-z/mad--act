package report

import (
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/scan"
)

func dashboardIncident(id string) *incident.Incident {
	return &incident.Incident{ID: id, Title: id + " poisoned", References: []string{"https://example.com/" + id},
		Reported: moment("2026-01-12T12:40:00Z"),
		Packages: []incident.Package{{Name: "fast-cache", Versions: []string{"6.0.0"},
			Window: incident.Window{Start: moment("2026-01-12T09:35:00Z"), End: moment("2026-01-12T13:00:00Z")}}}}
}

// Names of projects, files, jobs and secrets come out of the projects that
// were scanned, and whoever can write to one of them chooses those names.
// None of it may become markup, or a link that runs something.
func TestDashboardEscapesWhatTheProjectsHold(t *testing.T) {
	script := `<script>alert(1)</script>`
	until := *moment("2026-01-12T10:00:00Z")
	results := []check.Result{{
		Project: "api" + script, Path: "https://github.example/acme/api", Verdict: check.Confirmed,
		Findings: []check.Finding{{Verdict: check.Confirmed, Text: `1 build installed it <img src=x onerror=alert(1)>`,
			File: "package-lock.json", Package: "fast-cache", Version: "6.0.0",
			Links: []string{"javascript:alert(1)", "https://github.example/acme/api/actions/runs/1"}}},
		Jobs: []check.Job{{Workflow: ".github/workflows/ci.yml", Job: `deploy"><b>`, Why: "installed it",
			Secrets: []string{"NPM_TOKEN`<i>x</i>`"}, Token: "read only"}},
		JobsRan: true, AtRiskUntil: &until,
		Stored: []check.Stored{{Name: "NPM_TOKEN`<i>x</i>`", Where: "environment <u>live</u>", Changed: *moment("2025-01-01T00:00:00Z")}},
		Advice: []string{"Pin <b>it</b>."}, Notes: []string{"a note with </details><script>"},
	}}
	in := NewIncident(dashboardIncident("made-up"), results, nil)
	now := *moment("2026-01-20T12:00:00Z")
	in.Measure(now)
	page, err := Dashboard(Run{Projects: 1, Incidents: []Incident{in}, Scan: &scan.Summary{Targets: []string{"acme<x>"}}}, now, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"<script", "<img", "<b>", "<i>", "<u>", "<x>", `href="javascript:`, "onerror=alert(1)>"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page holds %q", bad)
		}
	}
	for _, good := range []string{
		"api&lt;script&gt;alert(1)&lt;/script&gt;",
		"1 build installed it &lt;img src=x onerror=alert(1)&gt;",
		`href="https://github.example/acme/api/actions/runs/1"`,
		"NOT REPLACED, last changed 2025-01-01 (secret of environment &lt;u&gt;live&lt;/u&gt;)",
		"<title>mad-act: acme&lt;x&gt;</title>",
	} {
		if !strings.Contains(page, good) {
			t.Errorf("the page lacks %q", good)
		}
	}
	if t.Failed() {
		t.Logf("page:\n%s", page)
	}
}

// An incident with nothing left to do moves out of the open ones, and an
// incident that reached nothing is only counted.
func TestDashboardSortsIncidentsByWhatIsOpen(t *testing.T) {
	now := *moment("2026-01-20T12:00:00Z")
	until := *moment("2026-01-12T10:00:00Z")
	reached := func(changed string) []check.Result {
		return []check.Result{
			{Project: "api", Path: "https://github.example/acme/api", Verdict: check.Confirmed, JobsRan: true, AtRiskUntil: &until,
				Findings: []check.Finding{{Verdict: check.Confirmed, Text: "1 build installed fast-cache 6.0.0"}},
				Jobs:     []check.Job{{Workflow: ".github/workflows/ci.yml", Job: "deploy", Why: "installed it", Secrets: []string{"NPM_TOKEN"}}},
				Stored:   []check.Stored{{Name: "NPM_TOKEN", Where: "repository", Changed: *moment(changed)}}},
			{Project: "site", Verdict: check.Clear},
		}
	}
	page := func(incidents ...Incident) string {
		for i := range incidents {
			incidents[i].Measure(now)
		}
		out, err := Dashboard(Run{Projects: 2, Incidents: incidents, Scan: &scan.Summary{Targets: []string{"acme"}}}, now, "test")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	section := func(page, from, to string) string {
		start, end := strings.Index(page, from), strings.Index(page, to)
		if start < 0 || end < start {
			t.Fatalf("no part of the page from %q to %q", from, to)
		}
		return page[start:end]
	}
	quiet := NewIncident(dashboardIncident("quiet"), []check.Result{{Project: "api", Verdict: check.Clear}, {Project: "site", Verdict: check.Unknown}}, nil)

	out := page(NewIncident(dashboardIncident("still-open"), reached("2025-01-01T00:00:00Z"), nil),
		NewIncident(dashboardIncident("all-done"), reached("2026-01-13T00:00:00Z"), nil), quiet)
	open := section(out, "<h2>Open incidents</h2>", "<h2>Incidents with nothing left that the tool can check</h2>")
	done := section(out, "<h2>Incidents with nothing left that the tool can check</h2>", "<h2>Projects that could not be settled</h2>")
	none := section(out, "<h2>Incidents that reached no project</h2>", "<h2>What this page does not cover</h2>")
	if !strings.Contains(open, `id="still-open"`) || strings.Contains(open, `id="all-done"`) ||
		!strings.Contains(done, `id="all-done"`) || !strings.Contains(done, `<span class="badge ok">nothing open</span>`) ||
		!strings.Contains(none, "<code>quiet</code>") || !strings.Contains(none, "1 project could not be settled") {
		t.Errorf("the incidents are not where they belong:\n%s", out)
	}
	for _, fragment := range []string{
		`<div class="value">1</div><div class="label">open incident</div><div class="muted small">2 of 3 known incidents reached a project</div>`,
		`<div class="value">1</div><div class="label">project reached</div><div class="muted small">1 confirmed, of 2 scanned</div>`,
		// One secret of one project, in reach of two incidents and not
		// replaced since the first: it is counted once, as not replaced.
		`<div class="tile bad"><div class="value">0 of 1</div><div class="label">secret replaced</div>`,
		`<div class="value">1</div><div class="label">open item</div>`,
	} {
		if !strings.Contains(out, fragment) {
			t.Errorf("the page lacks %q", fragment)
		}
	}

	out = page(quiet)
	if !strings.Contains(out, `<p class="card">None. No incident reached a project.</p>`) ||
		!strings.Contains(out, `<div class="tile ok"><div class="value">0</div><div class="label">open incidents</div>`) ||
		!strings.Contains(out, `<div class="value">0</div><div class="label">secrets to replace</div>`) {
		t.Errorf("a scan that found nothing:\n%s", out)
	}
}

// The checker shows the same names to strangers, so the same holds there.
func TestCheckerEscapesWhatTheProjectHolds(t *testing.T) {
	until := *moment("2026-01-12T10:00:00Z")
	results := []check.Result{{
		Project: "api", Path: "https://github.example/acme/api", Verdict: check.Confirmed,
		Findings: []check.Finding{{Verdict: check.Confirmed, Text: `1 build installed it <img src=x onerror=alert(1)>`, Links: []string{"javascript:alert(1)"}}},
		Jobs: []check.Job{{Workflow: ".github/workflows/ci.yml", Job: `deploy"><b>`, Why: "installed it",
			Secrets: []string{"NPM_TOKEN`<i>x</i>`"}, Token: "read only"}},
		JobsRan: true, AtRiskUntil: &until, StoredUnread: "the scan was kept to what anyone can read",
		Advice: []string{"Pin <b>it</b>."}, Notes: []string{"a note with </details><script>"},
	}}
	inc := dashboardIncident("made-up")
	inc.Title = "made-up <script>alert(2)</script>"
	now := *moment("2026-01-20T12:00:00Z")
	site := NewCheckerSite("test", []*incident.Incident{inc}, 15*time.Minute, "limits <b>")
	run := Run{Projects: 1, Incidents: []Incident{NewIncident(inc, results, nil)}, Scan: &scan.Summary{Targets: []string{"acme/api"}}}
	page, worst, err := CheckerResult(site, run, "acme/api<x>", "javascript:alert(3)", now)
	if err != nil || worst != check.Confirmed {
		t.Fatalf("%v, %v", worst, err)
	}
	home, err := CheckerHome(site, `"><script>alert(4)</script>`, "That <b>is</b> wrong.")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{page, home} {
		for _, bad := range []string{"<script", "<img", "<b>", "<i>", "<x>", `href="javascript:`} {
			if strings.Contains(text, bad) {
				t.Errorf("a page holds %q:\n%s", bad, text)
			}
		}
	}
	for _, good := range []string{"1 build installed it &lt;img src=x onerror=alert(1)&gt;", "made-up &lt;script&gt;alert(2)&lt;/script&gt;", "<h1>acme/api&lt;x&gt;</h1>"} {
		if !strings.Contains(page, good) {
			t.Errorf("the page lacks %q:\n%s", good, page)
		}
	}
	if !strings.Contains(home, `value="&#34;&gt;&lt;script&gt;alert(4)&lt;/script&gt;"`) {
		t.Errorf("the form does not hold what was typed, escaped:\n%s", home)
	}
}
