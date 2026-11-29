package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/scan"
)

func drillJob(name string, scriptsOff bool, secrets ...string) check.DrillJob {
	return check.DrillJob{Job: check.Job{Workflow: ".github/workflows/ci.yml", Job: name, Why: "installs packages",
		ScriptsOff: &scriptsOff, Secrets: secrets, Token: "read only"}}
}

func drillText(d Drill, all bool) string {
	var out bytes.Buffer
	DrillText(&out, d, all)
	return out.String()
}

var drillOf = check.Pretend{Package: "fast-cache"}

// The projects come most powerful secret first, then by how many they
// hold, and the ones no build installs it in after those.
func TestDrillPutsTheProjectsWithThePowerfulSecretsFirst(t *testing.T) {
	way := []check.Way{{Text: "package-lock.json names fast-cache 5.2.0", NewRelease: check.WithLockfile}}
	d := NewDrill(drillOf, *moment("2026-01-16T12:00:00Z"), 0, []check.Exposure{
		{Project: "clear", State: check.NotExposed},
		{Project: "chatty", State: check.Exposed, Ways: way, Jobs: []check.DrillJob{drillJob("build", false, "SLACK_WEBHOOK", "DISCORD_HOOK", "SENTRY_DSN")}},
		{Project: "no-secrets", State: check.Exposed, Ways: way, Jobs: []check.DrillJob{drillJob("build", false)}},
		{Project: "cloud", State: check.Exposed, Ways: way, Jobs: []check.DrillJob{drillJob("deploy", false, "AWS_SECRET_ACCESS_KEY")}},
		{Project: "unknown", State: check.NotRecorded, Open: []string{"package.json has no lockfile"}},
		{Project: "cloud-and-more", State: check.Exposed, Ways: way, Jobs: []check.DrillJob{
			drillJob("test", false, "NPM_TOKEN"), drillJob("deploy", false, "NPM_TOKEN", "DATABASE_URL")}},
		{Project: "library", State: check.UsesIt, Ways: way},
	})
	var order []string
	for _, ex := range d.Projects {
		order = append(order, ex.Project)
	}
	if got := strings.Join(order, " "); got != "cloud-and-more cloud chatty no-secrets library unknown clear" {
		t.Errorf("order = %s", got)
	}

	var names []string
	for _, s := range d.Secrets {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, " "); got != "AWS_SECRET_ACCESS_KEY NPM_TOKEN DATABASE_URL SENTRY_DSN DISCORD_HOOK SLACK_WEBHOOK" {
		t.Errorf("secrets = %s", got)
	}
	// A name two jobs of one project hold is that project's once.
	if s := d.Secrets[1]; len(s.Holders) != 1 || s.Holders[0].Project != "cloud-and-more" {
		t.Errorf("NPM_TOKEN is held by %+v", s.Holders)
	}

	text := drillText(d, false)
	for _, want := range []string{
		"Fire drill: what if fast-cache were poisoned today?",
		"This is an exercise. It is not about a real attack on fast-cache, and nothing below says that",
		"Read 7 projects from files on disk, as they are now.",
		"4 projects have a build job that would install it, with 6 secrets in reach.",
		"A release that came out today would wait for a lockfile to be updated in all 4.",
		"1 project uses it where the tool found no build job that installs it.",
		"1 project does not record enough to say, 1 project is clear.",
		"EXPOSED   cloud-and-more\n",
		"USES IT   library\n",
		"UNKNOWN   1 project: the files do not record enough to say whether a build would install it\n          unknown\n",
		"CLEAR     1 project\n",
		"   1. AWS_SECRET_ACCESS_KEY  cloud account",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	// The clear projects are named only when asked for.
	if strings.Contains(text, "          clear\n") || !strings.Contains(drillText(d, true), "CLEAR     1 project\n          clear\n") {
		t.Error("the clear project is named without --all, or not named with it")
	}
	if t.Failed() {
		t.Log(text)
	}
}

// A secret that only jobs with install scripts off hold is still in reach
// of malware in the package's own code, so it is listed, apart.
func TestDrillSetsApartSecretsOfJobsWithInstallScriptsOff(t *testing.T) {
	d := NewDrill(drillOf, *moment("2026-01-16T12:00:00Z"), 0, []check.Exposure{
		{Project: "careful", State: check.Exposed, Jobs: []check.DrillJob{drillJob("build", true, "VAULT_TOKEN", "NPM_TOKEN")}},
		{Project: "open", State: check.Exposed, Jobs: []check.DrillJob{drillJob("build", false, "NPM_TOKEN")}},
	})
	if len(d.Secrets) != 2 || d.Secrets[0].Name != "NPM_TOKEN" || d.Secrets[0].ScriptsOff || d.Secrets[1].Name != "VAULT_TOKEN" || !d.Secrets[1].ScriptsOff {
		t.Fatalf("secrets = %+v", d.Secrets)
	}
	text := drillText(d, false)
	for _, want := range []string{
		"   1. NPM_TOKEN  publishes packages or images  careful, open\n",
		"In reach only of malware in the package's own code, because the jobs that hold them install with\n  install scripts off: VAULT_TOKEN in careful.",
		"install scripts: switched off. That stops malware that starts from an install",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q\n%s", want, text)
		}
	}
}

// Where GitHub was asked, the list says where each secret is stored, and
// names the secrets of a job that is handed all of them.
func TestDrillSaysWhereASecretIsStored(t *testing.T) {
	all := drillJob("release", false)
	all.AllSecrets = true
	stored := func(name, where string) check.Stored {
		return check.Stored{Name: name, Where: where, Changed: *moment("2025-06-01T00:00:00Z")}
	}
	d := NewDrill(drillOf, *moment("2026-01-16T12:00:00Z"), 14, []check.Exposure{
		{Project: "api", State: check.Exposed, StoredRead: true, Jobs: []check.DrillJob{drillJob("deploy", false, "AWS_KEY", "STRIPE_API_KEY", "GONE_TOKEN", "LIVE_DB_URL")},
			Stored: []check.Stored{stored("AWS_KEY", "repository"), stored("STRIPE_API_KEY", "organisation"),
				stored("LIVE_DB_URL", "environment live")}},
		{Project: "lib", State: check.Exposed, StoredRead: true, Jobs: []check.DrillJob{all},
			Stored: []check.Stored{stored("NPM_TOKEN", "repository"), stored("SIGNING_KEY", "organisation")}},
		{Project: "unread", State: check.Exposed, StoredUnread: "the token may not read the names and dates of this project's secrets",
			Jobs: []check.DrillJob{all, drillJob("build", false, "AWS_KEY")}},
	})
	d.Scan = &scan.Summary{Targets: []string{"acme"}, Builds: 3, Requests: 40,
		SecretsUnread: []scan.Failure{{Project: "acme/unread", Reason: "the token may not read the names and dates of this project's secrets"}}}
	text := drillText(d, false)
	for _, want := range []string{
		"Read 3 projects of acme on GitHub, each as its main branch is now, and 3 builds of the last 14\n  days from the 3 with a build job that would install it, in 40 requests to GitHub.",
		"every secret the repository can use  handed to the job in full",
		"AWS_KEY                              cloud account                 unread, api\n",
		"STRIPE_API_KEY                       payments                      api (organisation\n",
		"LIVE_DB_URL                          database                      api (secret of\n",
		"GONE_TOKEN                           not recognised                api (GitHub has no\n",
		"SIGNING_KEY                          signs releases                lib (organisation\n",
		"them): NPM_TOKEN, SIGNING_KEY\n",
		"Where the secrets of acme/unread are stored, and which secrets a job that is handed all of\n    them gets: the token may not read the names and dates of this project's secrets.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}

// What the builds of the last days show is said under each project and
// each job.
func TestDrillSaysWhatTheBuildsShow(t *testing.T) {
	last := moment("2026-01-15T08:00:10Z")
	busy := drillJob("test", false)
	busy.Builds, busy.Last, busy.LastURL = 50, last, "https://github.example/acme/api/actions/runs/9"
	some := drillJob("deploy", false, "AWS_KEY")
	some.Builds = 3
	never := drillJob("release", false, "NPM_TOKEN")
	d := NewDrill(drillOf, *moment("2026-01-16T12:00:00Z"), 14, []check.Exposure{
		{Project: "api", State: check.Exposed, Jobs: []check.DrillJob{busy, some, never},
			Builds: &check.RecentBuilds{Days: 14, Read: 50, Held: 212, Installed: 50, Last: last, LastURL: busy.LastURL}},
		{Project: "quiet", State: check.Exposed, Jobs: []check.DrillJob{never}, Builds: &check.RecentBuilds{Days: 14}},
		{Project: "shut", State: check.Exposed, Jobs: []check.DrillJob{never},
			Builds: &check.RecentBuilds{Days: 14, Problem: "the token may not read this project's builds, or it has GitHub Actions switched off"}},
	})
	d.Scan = &scan.Summary{Targets: []string{"acme/api", "acme/quiet", "acme/shut"}, Builds: 50, Requests: 60,
		NoRecords: []scan.Failure{{Project: "acme/shut", Reason: "the token may not read this project's builds, or it has GitHub Actions switched off"}}}
	text := drillText(d, false)
	for _, want := range []string{
		"Read 3 projects (acme/api, acme/quiet, acme/shut) on GitHub",
		"Builds of the last 14 days: the newest 50 of 212 read, 50 ran an install of it, the\n            last on 2026-01-15 at 08:00 UTC\n            https://github.example/acme/api/actions/runs/9\n",
		"ci.yml, job test (installs packages; in every one of those builds)",
		"ci.yml, job deploy (installs packages; in 3 of those builds)",
		"ci.yml, job release (installs packages; in no build of the last 14 days)",
		"Builds of the last 14 days: none\n",
		"Builds of the last 14 days: not read (the token may not read this project's builds, or\n",
		"The builds of acme/shut: the token may not read this project's builds",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	// Where the builds were not read, the jobs say nothing about builds.
	if strings.Count(text, "ci.yml, job release (installs packages)\n") != 1 {
		t.Error("the job of the project whose builds were not read says something about builds")
	}
	if t.Failed() {
		t.Log(text)
	}
}

// A drill of named versions says so, and says nothing about a release
// that came out today.
func TestDrillOfNamedVersionsAndOfNothingFound(t *testing.T) {
	d := NewDrill(check.Pretend{Package: "fast-cache", Versions: []string{"6.0.0", "6.0.1"}}, *moment("2026-01-16T12:00:00Z"), 0, []check.Exposure{
		{Project: "api", State: check.Exposed, Ways: []check.Way{{Text: "package-lock.json names fast-cache 6.0.0", NewRelease: check.WithLockfile}},
			Jobs: []check.DrillJob{drillJob("build", false)}},
	})
	text := drillText(d, false)
	if !strings.Contains(text, "Pretended: fast-cache 6.0.0, 6.0.1 are poisoned, and the malware steals") ||
		!strings.Contains(text, "1 project has a build job that would install it. Those jobs name no secrets.") ||
		strings.Contains(text, "came out today") {
		t.Errorf("report:\n%s", text)
	}

	none := drillText(NewDrill(drillOf, *moment("2026-01-16T12:00:00Z"), 0, []check.Exposure{{Project: "a", State: check.NotExposed}}), false)
	if !strings.Contains(none, "No project has a build job that would install it.") || strings.Contains(none, "Secrets that would be in reach") ||
		strings.Contains(none, "-----") {
		t.Errorf("report:\n%s", none)
	}
}

func TestDrillJSON(t *testing.T) {
	job := drillJob("deploy", false, "AWS_KEY")
	job.Builds = 2
	d := NewDrill(drillOf, *moment("2026-01-16T12:00:00Z"), 14, []check.Exposure{
		{Project: "api", Path: "https://github.example/acme/api", State: check.Exposed, StoredRead: true,
			Ways:   []check.Way{{Text: "package-lock.json names fast-cache 5.2.0", File: "package-lock.json", Version: "5.2.0", NewRelease: check.WithLockfile}},
			Jobs:   []check.DrillJob{job},
			Builds: &check.RecentBuilds{Days: 14, Read: 2, Installed: 2},
			Stored: []check.Stored{{Name: "AWS_KEY", Where: "organisation"}}},
	})
	var out bytes.Buffer
	if err := DrillJSON(&out, d); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Pretended struct {
			Package string `json:"package"`
		} `json:"pretended"`
		AsOf     string `json:"as_of"`
		Days     int    `json:"days_of_builds_read"`
		Read     int    `json:"projects_read"`
		Projects []struct {
			Project string `json:"project"`
			State   string `json:"state"`
			Ways    []struct {
				Takes string `json:"takes_a_new_release"`
			} `json:"ways"`
			Jobs []struct {
				Job     string   `json:"job"`
				Secrets []string `json:"secrets"`
				Builds  int      `json:"builds"`
			} `json:"jobs"`
			Builds struct {
				Installed int `json:"ran_an_install_of_it"`
			} `json:"recent_builds"`
		} `json:"projects"`
		Secrets []struct {
			Name     string `json:"name"`
			Kind     string `json:"kind"`
			Rank     int    `json:"rank"`
			Projects []struct {
				Project string `json:"project"`
				Where   string `json:"where"`
			} `json:"projects"`
		} `json:"secrets_in_reach"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if got.Pretended.Package != "fast-cache" || got.AsOf != "2026-01-16T12:00:00Z" || got.Days != 14 || got.Read != 1 {
		t.Errorf("head = %+v", got)
	}
	p := got.Projects[0]
	if p.State != "EXPOSED" || p.Ways[0].Takes != "when the lockfile is updated" || p.Jobs[0].Job != "deploy" || p.Jobs[0].Builds != 2 ||
		p.Jobs[0].Secrets[0] != "AWS_KEY" || p.Builds.Installed != 2 {
		t.Errorf("project = %+v", p)
	}
	if s := got.Secrets[0]; s.Name != "AWS_KEY" || s.Kind != "cloud account" || s.Rank != 1 || s.Projects[0].Project != "api" || s.Projects[0].Where != "organisation" {
		t.Errorf("secret = %+v", s)
	}

	// No project at all is an empty list, not null.
	out.Reset()
	DrillJSON(&out, NewDrill(drillOf, *moment("2026-01-16T12:00:00Z"), 0, nil))
	if !strings.Contains(out.String(), `"projects": []`) {
		t.Errorf("no projects: %s", out.String())
	}
}
