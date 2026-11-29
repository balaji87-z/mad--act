package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const expectedRanking = "../../testdata/expected-rank-report.txt"

func (g *fakeGitHub) rank(t *testing.T, wantStatus int, args ...string) (stdout, stderr string) {
	t.Helper()
	args = append([]string{"drill", "--rank", "--api-url", g.server.URL, "--cache", filepath.Join(t.TempDir(), "cache")}, args...)
	return mustRun(t, wantStatus, args...)
}

// The ranking of the packages of the planted organisation on the stand-in
// for GitHub must be exactly the report in testdata/expected-rank-report.txt.
// Run "go test ./cmd/mad-act -update" after an intended change, and read
// the difference.
func TestRankingForPlantedOrganisation(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.rank(t, 0, "acme")
	if *update {
		if err := os.WriteFile(expectedRanking, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expectedRanking)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("report differs from %s\n--- got ---\n%s", expectedRanking, out)
	}
}

type rankJSON struct {
	Read int `json:"projects_read"`
	Scan *struct {
		Builds   int `json:"builds_read"`
		Requests int `json:"requests_to_github"`
	} `json:"scan"`
	Folders      []string    `json:"folders"`
	Named        int         `json:"packages_named"`
	Installed    int         `json:"packages_a_build_job_would_install"`
	WithSecrets  int         `json:"packages_with_a_secret_in_reach"`
	Places       []rankPlace `json:"ranking"`
	NotInstalled []string    `json:"named_where_no_build_job_installs_them"`
	Unrecorded   []struct {
		Project string   `json:"project"`
		Reasons []string `json:"not_recorded"`
	} `json:"projects_that_do_not_record_every_package"`
}

type rankPlace struct {
	Place    int `json:"place"`
	Packages []struct {
		Name   string `json:"name"`
		Direct bool   `json:"asked_for_by_name"`
	} `json:"packages"`
	Projects []struct {
		Project     string `json:"project"`
		Jobs        int    `json:"build_jobs"`
		AtNextBuild bool   `json:"takes_a_new_release_at_the_next_build"`
	} `json:"projects"`
	Jobs    int `json:"build_jobs"`
	Secrets []struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Projects []struct {
			Project string `json:"project"`
			Where   string `json:"where"`
		} `json:"projects"`
	} `json:"secrets_in_reach"`
}

// names lists the packages of the places in order, the packages of one
// place joined by "+".
func (r rankJSON) names() string {
	var places []string
	for _, place := range r.Places {
		var names []string
		for _, pkg := range place.Packages {
			names = append(names, pkg.Name)
		}
		places = append(places, strings.Join(names, "+"))
	}
	return strings.Join(places, " ")
}

func (r rankJSON) place(t *testing.T, pkg string) rankPlace {
	t.Helper()
	for _, place := range r.Places {
		for _, p := range place.Packages {
			if p.Name == pkg {
				return place
			}
		}
	}
	t.Fatalf("%s is not in the ranking", pkg)
	return rankPlace{}
}

func (g *fakeGitHub) ranked(t *testing.T, wantStatus int, args ...string) rankJSON {
	t.Helper()
	out, _ := g.rank(t, wantStatus, append([]string{"--json"}, args...)...)
	var got rankJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	return got
}

func TestRankingJSON(t *testing.T) {
	g := newFakeGitHub(t)
	got := g.ranked(t, 0, "acme")

	// fast-cache is in seven projects with a build job that installs it,
	// and those jobs hold the cloud key. web-kit reaches the cloud key too,
	// in fewer projects. some-linter is only fetched by one build command.
	if names := got.names(); names != "fast-cache web-kit tiny-queue some-linter" {
		t.Errorf("order = %s", names)
	}
	if got.Read != 14 || got.Named != 5 || got.Installed != 4 || got.WithSecrets != 4 {
		t.Errorf("read %d projects, %d packages named, %d installed, %d with secrets", got.Read, got.Named, got.Installed, got.WithSecrets)
	}
	if len(got.NotInstalled) != 1 || got.NotInstalled[0] != "markdown-thing" {
		t.Errorf("not installed by a build job: %v", got.NotInstalled)
	}
	if got.Scan == nil || got.Scan.Builds != 0 {
		t.Errorf("scan = %+v", got.Scan)
	}

	first := got.place(t, "fast-cache")
	if first.Place != 1 || len(first.Projects) != 7 || first.Jobs != 8 || len(first.Secrets) != 10 {
		t.Errorf("fast-cache: place %d, %d projects, %d jobs, %d secrets", first.Place, len(first.Projects), first.Jobs, len(first.Secrets))
	}
	if first.Projects[0].Project != "checkout-api" || first.Projects[0].Jobs != 2 || first.Projects[0].AtNextBuild {
		t.Errorf("first project of fast-cache = %+v", first.Projects[0])
	}
	soon := map[string]bool{}
	for _, p := range first.Projects {
		soon[p.Project] = p.AtNextBuild
	}
	if !soon["mobile-backend"] || !soon["tools-image"] || soon["admin-portal"] {
		t.Errorf("at the next build: %v", soon)
	}
	if s := first.Secrets[0]; s.Name != "AWS_DEPLOY_KEY" || s.Kind != "cloud account" || s.Projects[0].Where != "repository" {
		t.Errorf("first secret of fast-cache = %+v", s)
	}

	// web-kit is asked for by name; fast-cache comes with it in most
	// projects, and one package.json asks for it too.
	if kit := got.place(t, "web-kit"); !kit.Packages[0].Direct || len(kit.Projects) != 3 {
		t.Errorf("web-kit = %+v", kit)
	}
}

// A place of the ranking says what a drill of its package says: the same
// projects, build jobs and secrets.
func TestRankingAgreesWithTheDrillOfEachPackage(t *testing.T) {
	g := newFakeGitHub(t)
	got := g.ranked(t, 0, "acme")
	if len(got.Places) == 0 {
		t.Fatal("no places")
	}
	for _, place := range got.Places {
		for _, pkg := range place.Packages {
			drill := g.drilled(t, 0, "--days", "0", pkg.Name, "acme")
			var projects []string
			jobs := 0
			for _, p := range drill.Projects {
				if p.State == "EXPOSED" {
					projects = append(projects, p.Project)
					jobs += len(p.Jobs)
				}
			}
			var ranked []string
			for _, p := range place.Projects {
				ranked = append(ranked, p.Project)
			}
			if strings.Join(projects, " ") != strings.Join(ranked, " ") || jobs != place.Jobs {
				t.Errorf("%s: the drill has %v with %d jobs, the ranking %v with %d", pkg.Name, projects, jobs, ranked, place.Jobs)
			}
			var held, rankedHeld []string
			for _, s := range drill.Secrets {
				held = append(held, s.Name)
			}
			for _, s := range place.Secrets {
				rankedHeld = append(rankedHeld, s.Name)
			}
			// A drill lists the secrets of jobs with install scripts off
			// last; the ranking lists them among the others.
			sort.Strings(held)
			sort.Strings(rankedHeld)
			if strings.Join(held, " ") != strings.Join(rankedHeld, " ") {
				t.Errorf("%s: the drill has the secrets %v, the ranking %v", pkg.Name, held, rankedHeld)
			}
		}
	}
}

// A ranking reads and changes nothing: every request to GitHub is a read,
// and no build, log or issue is asked for.
func TestRankingOnlyReads(t *testing.T) {
	g := newFakeGitHub(t)
	g.rank(t, 0, "acme")
	g.rank(t, 0, "--json", "--top", "0", "--all", "acme")

	g.mu.Lock()
	written, requests := g.written, len(g.requests)
	g.mu.Unlock()
	if written != 0 || requests == 0 {
		t.Errorf("%d of %d requests were not reads", written, requests)
	}
	for _, part := range []string{"/actions/runs", "/logs", "/issues", "/storage/"} {
		if found := g.asked(part); len(found) > 0 {
			t.Errorf("the ranking asked for %v", found)
		}
	}
	// The stored secrets are asked for once for a project, whatever the
	// number of its packages, and not at all where no job installs any.
	if n := len(g.asked("/repos/acme/checkout-api/actions/secrets")) + len(g.asked("/repos/acme/checkout-api/actions/organization-secrets")); n != 4 {
		t.Errorf("checkout-api: %d requests for stored secrets in two rankings, want 4", n)
	}
	for _, name := range []string{"python-service", "release-tools", "infra-scripts", "careful-app", "docs-site", "monorepo", "legacy-widget"} {
		if found := g.asked("/repos/acme/" + name + "/"); len(found) > 0 {
			t.Errorf("no job of %s installs a package, and it was asked about: %v", name, found)
		}
	}
}

func TestRankingOfOneProject(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.rank(t, 0, "acme/checkout-api")
	for _, want := range []string{
		"Fire drill: which packages would expose the most if one were poisoned today?",
		"Read 1 project (acme/checkout-api) on GitHub, as its main branch is now, in 3 requests to\n  GitHub. Builds were not read.",
		"The files name 3 npm packages. A build job would install all 3 of them, each in a job that\n    holds a secret.",
		"packages take 1 place. Where a place holds several,",
		"  1.  web-kit, fast-cache, tiny-queue\n      3 packages, each: 1 project, 2 build jobs, 3 secrets in reach\n      Projects: checkout-api (2 jobs)\n",
		"STRIPE_API_KEY (payments)",
		"would wait for a lockfile to be updated in that project.",
		"In full: mad-act drill web-kit acme/checkout-api\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	if found := g.asked("/orgs/"); len(found) > 0 {
		t.Errorf("one project was asked for, and the organisation was listed: %v", found)
	}
}

func TestRankingTopAndAll(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.rank(t, 0, "--top", "2", "acme")
	if !strings.Contains(out, "  2.  web-kit\n") || strings.Contains(out, "  3.  ") ||
		!strings.Contains(out, "2 more places are not shown; --top 0 shows every place, and --json holds them all.") {
		t.Errorf("--top 2:\n%s", out)
	}
	if !strings.Contains(out, "DATABASE_URL (database) and 4 more\n") {
		t.Errorf("the long list of secrets is not cut short:\n%s", out)
	}

	out, _ = g.rank(t, 0, "--top", "1", "--all", "acme")
	if !strings.Contains(out, "API_KEY (not recognised), SLACK_WEBHOOK (chat or\n") || strings.Contains(out, " more\n") {
		t.Errorf("--all:\n%s", out)
	}
	out, _ = g.rank(t, 0, "--top", "0", "acme")
	if !strings.Contains(out, "  4.  some-linter\n") || strings.Contains(out, "not shown") {
		t.Errorf("--top 0:\n%s", out)
	}
}

func TestRankingSaysWhatItCouldNotRead(t *testing.T) {
	t.Run("secrets", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.refuse = "/actions/secrets"
		out, _ := g.rank(t, 0, "acme")
		if !strings.Contains(out, "  1.  fast-cache\n") || !strings.Contains(out, "- Where the secrets of ") ||
			!strings.Contains(out, "the token may not read the names and dates of this project's secrets") {
			t.Errorf("report:\n%s", out)
		}
	})

	t.Run("no token", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.anonymous = true
		t.Setenv("MAD_ACT_GITHUB_TOKEN", "")
		out, stderr := g.rank(t, 0, "acme")
		if !strings.Contains(stderr, "no token in MAD_ACT_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN: reading public projects only, without the stored secrets") {
			t.Errorf("stderr = %q", stderr)
		}
		if found := g.asked("secrets"); len(found) > 0 {
			t.Errorf("without a token the stored secrets were asked for: %v", found)
		}
		if !strings.Contains(out, "  1.  fast-cache\n      7 projects, 8 build jobs, 10 secrets in reach") || !strings.Contains(out, "gets: no token was given.") {
			t.Errorf("report:\n%s", out)
		}
	})

	t.Run("one project", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.repo("near-miss").broken = true
		out, stderr := g.rank(t, 2, "acme")
		if !strings.Contains(out, "COULD NOT BE READ, so not covered by this ranking: acme/near-miss") ||
			!strings.Contains(out, "Read 13 projects") || !strings.Contains(out, "  1.  fast-cache\n      6 projects") {
			t.Errorf("the rest should still be ranked:\n%s", out)
		}
		if !strings.Contains(stderr, "1 of the projects could not be read; the ranking does not cover them") {
			t.Errorf("stderr = %q", stderr)
		}
	})

	t.Run("request limit", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.limited = true
		out, stderr := g.rank(t, 2, "acme")
		if out != "" || !strings.Contains(stderr, "request limit is used up") {
			t.Errorf("stdout %q, stderr %q", out, stderr)
		}
	})
}

// With --folder the projects are read from disk, and nothing is asked of
// anybody.
func TestRankingOfFoldersOnDisk(t *testing.T) {
	g := newFakeGitHub(t)
	out, stderr := mustRun(t, 0, "drill", "--rank", "--api-url", g.server.URL, "--folder", org)
	if stderr != "" {
		t.Errorf("stderr = %q", stderr)
	}
	for _, want := range []string{
		"Read 14 projects from files on disk, as they are now. Stored secrets were not read:",
		"The files name 5 npm packages. A build job would install 4 of them, each in a job that holds a\n    secret.",
		"  1.  fast-cache\n      7 projects, 8 build jobs, 10 secrets in reach\n",
		"at the next build of mobile-backend and\n        tools-image, and would wait for a lockfile to be updated in the other 5.",
		"In full: mad-act drill --folder " + org + " fast-cache\n",
		"Not in the ranking: 1 package that the files name where the tool found no build job that\n  installs it: markdown-thing.",
		"May be counted too low: the files of 4 projects do not name every package a build installs",
		"- Builds and stored secrets. The jobs and the names of their secrets are read from the",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.requests) != 0 {
		t.Errorf("a ranking from disk sent requests: %v", g.requests)
	}

	jsonOut, _ := mustRun(t, 0, "drill", "--rank", "--json", "--folder", filepath.Join(org, "checkout-api"), "--folder", filepath.Join(org, "docs-site"))
	var got rankJSON
	if err := json.Unmarshal([]byte(jsonOut), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, jsonOut)
	}
	if got.Scan != nil || len(got.Folders) != 2 || got.Read != 2 || got.names() != "web-kit+fast-cache+tiny-queue" ||
		len(got.Unrecorded) != 1 || got.Unrecorded[0].Project != "docs-site" {
		t.Errorf("ranking = %+v", got)
	}
}

func TestRankingRefusesWhatItCannotRun(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--rank"}, "drill --rank needs an organisation, a user or a project to read"},
		{[]string{"--rank", "--folder", org, "acme"}, "either folders (--folder) or GitHub (acme), not both"},
		{[]string{"--rank", "acme", "--days", "3"}, "--days and --as-of are about builds, and a ranking reads none"},
		{[]string{"--rank", "acme", "--as-of", "2026-01-16"}, "--days and --as-of are about builds, and a ranking reads none"},
		{[]string{"--rank", "acme", "--top", "-1"}, "--top is a number of places, 0 or more"},
		{[]string{"--rank", "fast-cache@6.0.0", "acme"}, `"fast-cache@6.0.0" is not an organisation or user (acme) or a project (acme/checkout-api); with --rank no package is named`},
		{[]string{"--rank", "--folder", filepath.Join(org, "no-such-folder")}, "no-such-folder"},
		{[]string{"--top", "3", "fast-cache", "acme"}, "--top goes with --rank"},
	}
	for _, c := range cases {
		out, stderr := mustRun(t, 2, append([]string{"drill"}, c.args...)...)
		if out != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("drill %v: stdout %q, stderr %q, want %q", c.args, out, stderr, c.want)
		}
	}
}
