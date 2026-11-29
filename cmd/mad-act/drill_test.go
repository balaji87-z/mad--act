package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const expectedDrill = "../../testdata/expected-drill-report.txt"

// The drills over the planted organisation on the stand-in for GitHub are
// run as of 16 January 2026 and read the builds of the 14 days before it:
// the builds of 12 and 15 January, and not the ones of 1 December.
const drillAsOf = "2026-01-16T12:00:00Z"

func (g *fakeGitHub) drill(t *testing.T, wantStatus int, args ...string) (stdout, stderr string) {
	t.Helper()
	args = append([]string{"drill", "--api-url", g.server.URL, "--as-of", drillAsOf,
		"--cache", filepath.Join(t.TempDir(), "cache")}, args...)
	return mustRun(t, wantStatus, args...)
}

// asked lists the requests whose path holds the text.
func (g *fakeGitHub) asked(text string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var found []string
	for _, path := range g.requests {
		if strings.Contains(path, text) {
			found = append(found, path)
		}
	}
	return found
}

// A drill of fast-cache over the planted organisation must produce exactly
// the report in testdata/expected-drill-report.txt. Run "go test
// ./cmd/mad-act -update" after an intended change, and read the difference.
func TestDrillReportForPlantedOrganisation(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.drill(t, 0, "fast-cache", "acme")
	if *update {
		if err := os.WriteFile(expectedDrill, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expectedDrill)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("report differs from %s\n--- got ---\n%s", expectedDrill, out)
	}
}

type drillJSON struct {
	Pretended struct {
		Package  string   `json:"package"`
		Versions []string `json:"versions"`
	} `json:"pretended"`
	Days int `json:"days_of_builds_read"`
	Read int `json:"projects_read"`
	Scan *struct {
		Builds   int      `json:"builds_read"`
		Requests int      `json:"requests_to_github"`
		Forks    []string `json:"forks_left_out"`
		Empty    []string `json:"empty_projects"`
	} `json:"scan"`
	Projects []drillProject `json:"projects"`
	Secrets  []struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Projects []struct {
			Project   string `json:"project"`
			Where     string `json:"where"`
			NotStored bool   `json:"not_stored_now"`
		} `json:"projects"`
		ScriptsOff bool `json:"only_in_jobs_with_install_scripts_off"`
	} `json:"secrets_in_reach"`
}

type drillProject struct {
	Project string `json:"project"`
	Path    string `json:"path"`
	State   string `json:"state"`
	Ways    []struct {
		Text  string `json:"text"`
		Takes string `json:"takes_a_new_release"`
	} `json:"ways"`
	Jobs []struct {
		Job     string   `json:"job"`
		Secrets []string `json:"secrets"`
		Builds  int      `json:"builds"`
		Last    string   `json:"last_build"`
		Link    string   `json:"last_build_link"`
	} `json:"jobs"`
	Builds *struct {
		Read      int    `json:"read"`
		Installed int    `json:"ran_an_install_of_it"`
		Problem   string `json:"not_read"`
	} `json:"recent_builds"`
	StoredUnread string `json:"stored_secrets_unread"`
}

func (d drillJSON) project(t *testing.T, name string) drillProject {
	t.Helper()
	for _, p := range d.Projects {
		if p.Project == name {
			return p
		}
	}
	t.Fatalf("no project %s in the drill", name)
	return drillProject{}
}

func (d drillJSON) states() map[string]string {
	states := map[string]string{}
	for _, p := range d.Projects {
		states[p.Project] = p.State
	}
	return states
}

func (g *fakeGitHub) drilled(t *testing.T, wantStatus int, args ...string) drillJSON {
	t.Helper()
	out, _ := g.drill(t, wantStatus, append([]string{"--json"}, args...)...)
	var got drillJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	return got
}

func TestDrillJSON(t *testing.T) {
	g := newFakeGitHub(t)
	got := g.drilled(t, 0, "fast-cache", "acme")

	want := map[string]string{
		"checkout-api": "EXPOSED", "admin-portal": "EXPOSED", "data-pipeline": "EXPOSED", "locked-down": "EXPOSED",
		"mobile-backend": "EXPOSED", "tools-image": "EXPOSED", "near-miss": "EXPOSED",
		"monorepo": "USES IT", "legacy-widget": "USES IT", "docs-site": "UNKNOWN",
		"python-service": "CLEAR", "release-tools": "CLEAR", "infra-scripts": "CLEAR", "careful-app": "CLEAR",
	}
	states := got.states()
	for name, state := range want {
		if states[name] != state {
			t.Errorf("%s is %s, want %s", name, states[name], state)
		}
	}
	if got.Read != len(want) || got.Days != 14 || got.Pretended.Package != "fast-cache" || len(got.Pretended.Versions) != 0 {
		t.Errorf("read %d projects, %d days, pretended %+v", got.Read, got.Days, got.Pretended)
	}
	if got.Scan == nil || got.Scan.Builds != 7 || len(got.Scan.Forks) != 1 || len(got.Scan.Empty) != 1 {
		t.Errorf("scan = %+v", got.Scan)
	}

	// The main branch of checkout-api went back to fast-cache 5.2.0. Both
	// of its builds installed fast-cache, each the version its own commit
	// named, and the job that installs nothing is not counted.
	api := got.project(t, "checkout-api")
	if api.Path != "https://github.example/acme/checkout-api" || !strings.Contains(api.Ways[0].Text, "names fast-cache 5.2.0") ||
		api.Ways[0].Takes != "when the lockfile is updated" {
		t.Errorf("checkout-api = %+v", api)
	}
	if api.Builds == nil || api.Builds.Read != 2 || api.Builds.Installed != 2 || len(api.Jobs) != 2 {
		t.Fatalf("checkout-api builds %+v, jobs %+v", api.Builds, api.Jobs)
	}
	if deploy := api.Jobs[1]; deploy.Job != "deploy" || deploy.Builds != 2 || deploy.Last != "2026-01-12T15:01:10Z" ||
		deploy.Link != "https://github.example/acme/checkout-api/actions/runs/1003" {
		t.Errorf("deploy = %+v", deploy)
	}

	// An install step that failed still counts as a build that ran it.
	if admin := got.project(t, "admin-portal"); admin.Builds.Installed != 1 || admin.Jobs[0].Builds != 1 {
		t.Errorf("admin-portal = %+v", admin)
	}
	// No build in those days: the job is listed from the workflow file.
	if locked := got.project(t, "locked-down"); locked.Builds.Read != 0 || len(locked.Jobs) != 1 || locked.Jobs[0].Builds != 0 {
		t.Errorf("locked-down = %+v", locked)
	}
	if mobile := got.project(t, "mobile-backend"); mobile.Ways[0].Takes != "at the next build" || mobile.Jobs[0].Builds != 1 {
		t.Errorf("mobile-backend = %+v", mobile)
	}
	// A project no job installs it in has no builds read.
	if mono := got.project(t, "monorepo"); mono.Builds != nil || len(mono.Jobs) != 0 {
		t.Errorf("monorepo = %+v", mono)
	}

	secrets := map[string]string{}
	for _, s := range got.Secrets {
		for _, p := range s.Projects {
			where := p.Where
			if p.NotStored {
				where = "not stored"
			}
			if s.ScriptsOff {
				where += ", scripts off"
			}
			secrets[s.Name+" of "+p.Project] = where
		}
	}
	for name, where := range map[string]string{
		"AWS_DEPLOY_KEY of checkout-api":      "repository",
		"STRIPE_API_KEY of checkout-api":      "organisation",
		"DATABASE_URL of admin-portal":        "repository",
		"PUSH_KEY of mobile-backend":          "not stored",
		"WAREHOUSE_PASSWORD of data-pipeline": "repository, scripts off",
		"VAULT_TOKEN of locked-down":          "not stored, scripts off",
		"REGISTRY_PASSWORD of tools-image":    "organisation",
		"API_KEY of near-miss":                "repository",
	} {
		if got, ok := secrets[name]; !ok || got != where {
			t.Errorf("%s: %q, want %q", name, got, where)
		}
	}
	// The secret of the job that installs nothing is not in reach.
	if _, listed := secrets["SLACK_WEBHOOK of checkout-api"]; listed {
		t.Error("SLACK_WEBHOOK of checkout-api is listed, and its job installs nothing")
	}
	if got.Secrets[0].Name != "AWS_DEPLOY_KEY" || got.Secrets[0].Kind != "cloud account" {
		t.Errorf("first secret = %+v", got.Secrets[0])
	}
}

// A drill reads and changes nothing: every request to GitHub is a read, no
// log and no issue is asked for, and the repositories it fetched from are
// as they were.
func TestDrillOnlyReads(t *testing.T) {
	g := newFakeGitHub(t)
	state := func() string {
		var all strings.Builder
		for _, r := range g.repos {
			dir := filepath.Join(g.source, r.name)
			if _, err := os.Stat(dir); err != nil {
				continue
			}
			for _, args := range [][]string{{"for-each-ref"}, {"status", "--porcelain"}, {"count-objects", "-v"}} {
				out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
				if err != nil {
					t.Fatalf("git %v in %s: %v\n%s", args, r.name, err, out)
				}
				all.WriteString(r.name + " " + args[0] + "\n" + string(out))
			}
		}
		return all.String()
	}
	before := state()

	for _, args := range [][]string{{"fast-cache", "acme"}, {"fast-cache@6.0.0", "acme"}, {"--json", "--days", "0", "fast-cache", "acme"}} {
		g.drill(t, 0, args...)
	}

	// The stand-in fails the test on any request that is not a GET.
	g.mu.Lock()
	written, requests := g.written, len(g.requests)
	g.mu.Unlock()
	if written != 0 || requests == 0 {
		t.Errorf("%d of %d requests were not reads", written, requests)
	}
	for _, part := range []string{"/logs", "/issues", "/storage/"} {
		if found := g.asked(part); len(found) > 0 {
			t.Errorf("the drill asked for %v", found)
		}
	}
	if after := state(); after != before {
		t.Errorf("the repositories changed:\n--- before ---\n%s--- after ---\n%s", before, after)
	}
}

// Builds and stored secrets are asked for only where a build job would
// install the package, and builds not at all with --days 0.
func TestDrillAsksOnlyAboutTheProjectsThatWouldInstallIt(t *testing.T) {
	g := newFakeGitHub(t)
	g.drill(t, 0, "fast-cache", "acme")
	for _, name := range []string{"python-service", "release-tools", "infra-scripts", "careful-app", "docs-site", "monorepo", "legacy-widget"} {
		if found := g.asked("/repos/acme/" + name + "/"); len(found) > 0 {
			t.Errorf("%s would not install it, and was asked about: %v", name, found)
		}
	}
	if n := len(g.asked("/repos/acme/checkout-api/actions/runs")); n != 3 {
		t.Errorf("checkout-api: %d requests for builds, want 1 for the list and 1 for each of 2 builds", n)
	}
	if n := len(g.asked("/repos/acme/checkout-api/actions/secrets")) + len(g.asked("/repos/acme/checkout-api/actions/organization-secrets")); n != 2 {
		t.Errorf("checkout-api: %d requests for stored secrets, want 2", n)
	}
	// The builds of 1 December are older than the 14 days.
	for _, query := range g.listings {
		if !strings.Contains(query, "created=2026-01-02T12%3A00%3A00Z..2026-01-16T12%3A00%3A00Z") || !strings.Contains(query, "per_page=50") {
			t.Errorf("builds asked for with %s", query)
		}
	}

	g = newFakeGitHub(t)
	out, _ := g.drill(t, 0, "--days", "0", "fast-cache", "acme")
	if found := g.asked("/actions/runs"); len(found) > 0 {
		t.Errorf("--days 0 asked for builds: %v", found)
	}
	if len(g.asked("/actions/secrets")) == 0 {
		t.Error("--days 0 did not ask where the secrets are stored")
	}
	for _, want := range []string{"each as its main branch is now; builds were not read, in ", "EXPOSED   checkout-api", "ci.yml, job deploy (installs packages)\n",
		"- Builds. The jobs are read from the workflow files"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Builds of the last") {
		t.Errorf("--days 0 reports builds:\n%s", out)
	}

	// A shorter time leaves the builds of 12 January out.
	g = newFakeGitHub(t)
	got := g.drilled(t, 0, "--days", "2", "fast-cache", "acme")
	if api := got.project(t, "checkout-api"); api.Builds.Read != 0 || api.Jobs[1].Builds != 0 {
		t.Errorf("checkout-api with 2 days: %+v", api)
	}
	if tools := got.project(t, "tools-image"); tools.Builds.Installed != 1 {
		t.Errorf("tools-image with 2 days: %+v", tools)
	}
}

// With a version, a project whose main branch names another version is
// clear, whatever it had before.
func TestDrillOfOneVersionOnGitHub(t *testing.T) {
	g := newFakeGitHub(t)
	got := g.drilled(t, 0, "fast-cache@6.0.0", "acme")
	states := got.states()
	for name, state := range map[string]string{
		"checkout-api": "CLEAR", "near-miss": "CLEAR", "monorepo": "CLEAR", "admin-portal": "EXPOSED", "data-pipeline": "EXPOSED",
		"locked-down": "EXPOSED", "mobile-backend": "EXPOSED", "tools-image": "EXPOSED", "legacy-widget": "UNKNOWN", "docs-site": "UNKNOWN",
	} {
		if states[name] != state {
			t.Errorf("%s is %s, want %s", name, states[name], state)
		}
	}
	if got.Pretended.Versions[0] != "6.0.0" {
		t.Errorf("pretended %+v", got.Pretended)
	}
	out, _ := g.drill(t, 0, "fast-cache@v6.0.0,6.0.1", "acme")
	if !strings.Contains(out, "Pretended: fast-cache 6.0.0, 6.0.1 are poisoned") || strings.Contains(out, "came out today") {
		t.Errorf("report:\n%s", out)
	}
}

func TestDrillOfOneProject(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.drill(t, 0, "fast-cache", "acme/checkout-api")
	for _, want := range []string{"Read 1 project (acme/checkout-api) on GitHub, as its main branch is now, and 2 builds of its\n  last 14 days, in 6 requests to GitHub.",
		"1 project has a build job that would install it, with 3 secrets in reach.", "would wait for a lockfile to be updated in that project.",
		"STRIPE_API_KEY  payments                      checkout-api (organisation secret)"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	if found := g.asked("/orgs/"); len(found) > 0 {
		t.Errorf("one project was asked for, and the organisation was listed: %v", found)
	}

	// A package nothing uses.
	out, _ = g.drill(t, 0, "left-pad", "acme/checkout-api")
	if !strings.Contains(out, "No project has a build job that would install it.") || !strings.Contains(out, "CLEAR     1 project") {
		t.Errorf("report:\n%s", out)
	}
}

func TestDrillSaysWhatItCouldNotRead(t *testing.T) {
	t.Run("builds", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.refuse = "/actions/runs"
		out, _ := g.drill(t, 0, "fast-cache", "acme")
		for _, want := range []string{"EXPOSED   checkout-api", "Builds of the last 14 days: not read (the token may not read this project's builds",
			"ci.yml, job deploy (installs packages)\n", "- The builds of ", "Their jobs are read from the workflow files alone."} {
			if !strings.Contains(out, want) {
				t.Errorf("the report lacks %q:\n%s", want, out)
			}
		}
	})

	t.Run("secrets", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.refuse = "/actions/secrets"
		out, _ := g.drill(t, 0, "fast-cache", "acme")
		if !strings.Contains(out, "STRIPE_API_KEY     payments                      checkout-api\n") || strings.Contains(out, "organisation secret") ||
			strings.Contains(out, "GitHub has no secret of this name") || !strings.Contains(out, "- Where the secrets of ") {
			t.Errorf("report:\n%s", out)
		}
	})

	t.Run("no token", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.anonymous = true
		t.Setenv("MAD_ACT_GITHUB_TOKEN", "")
		out, stderr := g.drill(t, 0, "fast-cache", "acme")
		if !strings.Contains(stderr, "no token in MAD_ACT_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN: reading public projects only, without the stored secrets") {
			t.Errorf("stderr = %q", stderr)
		}
		if found := g.asked("secrets"); len(found) > 0 {
			t.Errorf("without a token the stored secrets were asked for: %v", found)
		}
		if !strings.Contains(out, "EXPOSED   checkout-api") || !strings.Contains(out, "2 read, 2 ran an install of it") ||
			!strings.Contains(out, "gets: no token was given.") {
			t.Errorf("report:\n%s", out)
		}
	})

	t.Run("one project", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.repo("near-miss").broken = true
		out, stderr := g.drill(t, 2, "fast-cache", "acme")
		if !strings.Contains(out, "COULD NOT BE READ, so not covered by this drill: acme/near-miss") ||
			!strings.Contains(out, "Read 13 projects") || !strings.Contains(out, "EXPOSED   checkout-api") {
			t.Errorf("the rest should still be reported:\n%s", out)
		}
		if !strings.Contains(stderr, "1 of the projects could not be read; the drill does not cover them") {
			t.Errorf("stderr = %q", stderr)
		}
	})

	t.Run("request limit", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.limited = true
		out, stderr := g.drill(t, 2, "fast-cache", "acme")
		if out != "" || !strings.Contains(stderr, "request limit is used up") {
			t.Errorf("stdout %q, stderr %q", out, stderr)
		}
	})

	t.Run("no such owner", func(t *testing.T) {
		g := newFakeGitHub(t)
		_, stderr := g.drill(t, 2, "fast-cache", "nobody")
		if !strings.Contains(stderr, `"nobody"`) {
			t.Errorf("stderr = %q", stderr)
		}
	})
}

// With --folder the projects are read from disk, and nothing is asked of
// anybody.
func TestDrillOfFoldersOnDisk(t *testing.T) {
	g := newFakeGitHub(t)
	out, stderr := mustRun(t, 0, "drill", "--api-url", g.server.URL, "--folder", org, "fast-cache")
	if stderr != "" {
		t.Errorf("stderr = %q", stderr)
	}
	for _, want := range []string{
		"Fire drill: what if fast-cache were poisoned today?",
		"Read 14 projects from files on disk, as they are now. Builds and stored secrets were not read:",
		"7 projects have a build job that would install it, with 10 secrets in reach.",
		"at the next build of 2 of them, and would\n    wait for a lockfile to be updated in the other 5.",
		"EXPOSED   checkout-api\n          package-lock.json names fast-cache 6.0.0 (at node_modules/fast-cache); an install from\n",
		"            ci.yml, job deploy (installs packages)\n",
		"USES IT   monorepo",
		"CLEAR     4 projects\n",
		"- Builds and stored secrets. The jobs and the names of their secrets are read from the",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if strings.Contains(out, "Builds of the last") || strings.Contains(out, "GitHub has no secret") {
		t.Error("a drill from disk reports builds or stored secrets")
	}
	if t.Failed() {
		t.Log(out)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.requests) != 0 {
		t.Errorf("a drill from disk sent requests: %v", g.requests)
	}

	jsonOut, _ := mustRun(t, 0, "drill", "--json", "--folder", filepath.Join(org, "checkout-api"), "--folder", filepath.Join(org, "near-miss"), "fast-cache@4.5.4")
	var got drillJSON
	if err := json.Unmarshal([]byte(jsonOut), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, jsonOut)
	}
	if states := got.states(); got.Scan != nil || got.Days != 0 || states["checkout-api"] != "CLEAR" || states["near-miss"] != "EXPOSED" {
		t.Errorf("drill = %+v", got)
	}
}

func TestDrillRefusesWhatItCannotRun(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{nil, "drill needs the package to pretend is poisoned"},
		{[]string{"fast-cache"}, "drill needs an organisation, a user or a project to read after the package"},
		{[]string{"fast-cache@"}, "no version follows the @"},
		{[]string{"fast-cache@6", "acme"}, `"6" is not an exact version, such as 1.2.3`},
		{[]string{"fast-cache@^6.0.0", "acme"}, `"^6.0.0" is not an exact version`},
		{[]string{"acme/checkout-api", "acme"}, `"acme/checkout-api" is not the name of an npm package`},
		{[]string{"fast cache", "acme"}, `"fast cache" is not the name of an npm package`},
		{[]string{"fast-cache", "acme/a/b"}, `"acme/a/b" is not an organisation or user`},
		{[]string{"fast-cache", "--folder", org, "acme"}, "either folders (--folder) or GitHub (acme), not both"},
		{[]string{"fast-cache", "acme", "--days", "-1"}, "--days is a number of days, 0 or more"},
		{[]string{"fast-cache", "acme", "--as-of", "soon"}, `--as-of "soon" is not a day`},
		{[]string{"fast-cache", "--folder", filepath.Join(org, "no-such-folder")}, "no-such-folder"},
	}
	for _, c := range cases {
		out, stderr := mustRun(t, 2, append([]string{"drill"}, c.args...)...)
		if out != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("drill %v: stdout %q, stderr %q, want %q", c.args, out, stderr, c.want)
		}
	}
}

func TestDrillParsesThePackage(t *testing.T) {
	for what, want := range map[string]string{
		"left-pad":               "every version of left-pad",
		"left-pad@1.3.0":         "left-pad 1.3.0",
		"@acme/kit":              "every version of @acme/kit",
		"@acme/kit@2.0.0,v2.0.1": "@acme/kit 2.0.0, 2.0.1",
		"left-pad@1.3.0-beta.1":  "left-pad 1.3.0-beta.1",
	} {
		pretend, err := parsePretend(what)
		if err != nil || pretend.Describe() != want {
			t.Errorf("%s: %q, %v, want %q", what, pretend.Describe(), err, want)
		}
	}
	for _, what := range []string{"", "@", "@acme", "left-pad@", "@acme/kit@", "left-pad@latest", "../etc"} {
		if pretend, err := parsePretend(what); err == nil {
			t.Errorf("%q was read as %+v", what, pretend)
		}
	}
}

func TestDrillHelp(t *testing.T) {
	_, stderr := mustRun(t, 0, "drill", "--help")
	if !strings.Contains(stderr, "mad-act drill is a fire drill") || !strings.Contains(stderr, "A drill only reads.") {
		t.Errorf("help = %q", stderr)
	}
	out, _ := mustRun(t, 0, "help")
	if !strings.Contains(out, "mad-act drill [options] package owner ...") {
		t.Error("the list of commands does not name drill")
	}
}
