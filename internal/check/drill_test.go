package check

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/project"
)

// drillOrg runs a drill over every project of the planted organisation.
func drillOrg(t *testing.T, pretend Pretend) map[string]Exposure {
	t.Helper()
	roots, err := project.Find([]string{filepath.Join(testdata, "org")})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Exposure{}
	for _, root := range roots {
		p, err := project.Load(root)
		if err != nil {
			t.Fatal(err)
		}
		out[p.Name] = Options{}.Drill(pretend, p, nil)
	}
	return out
}

func assertStates(t *testing.T, got map[string]Exposure, want map[string]State) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("drilled %d projects, the planted organisation has %d", len(got), len(want))
	}
	for name, state := range want {
		if ex, ok := got[name]; !ok || ex.State != state {
			t.Errorf("%s is %s, want %s\nways: %+v\nnot recorded: %q", name, ex.State, state, ex.Ways, ex.Open)
		}
	}
}

func load(t *testing.T, root string) *project.Project {
	t.Helper()
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func hasWay(ex Exposure, newRelease, fragment string) bool {
	for _, w := range ex.Ways {
		if w.NewRelease == newRelease && strings.Contains(w.Text, fragment) {
			return true
		}
	}
	return false
}

func drillNote(ex Exposure, fragment string) bool {
	for _, note := range ex.Notes {
		if strings.Contains(note, fragment) {
			return true
		}
	}
	return false
}

// A drill without a version takes every version as poisoned: whichever one
// a project has. So the project that the fast-cache incident narrowly
// missed, by having an older version, is exposed in the drill.
func TestDrillOfAPackageOverThePlantedOrganisation(t *testing.T) {
	got := drillOrg(t, Pretend{Package: "fast-cache"})
	assertStates(t, got, map[string]State{
		"checkout-api": Exposed, "admin-portal": Exposed, "data-pipeline": Exposed, "locked-down": Exposed,
		"mobile-backend": Exposed, "tools-image": Exposed, "near-miss": Exposed,
		// These two name it or ask for it, and have no workflow at all.
		"monorepo": UsesIt, "legacy-widget": UsesIt,
		"docs-site":      NotRecorded,
		"python-service": NotExposed, "release-tools": NotExposed, "infra-scripts": NotExposed, "careful-app": NotExposed,
	})

	api := got["checkout-api"]
	if !hasWay(api, WithLockfile, "package-lock.json names fast-cache 6.0.0 (at node_modules/fast-cache); an install from it gets that version") {
		t.Errorf("checkout-api ways = %+v", api.Ways)
	}
	// The job that installs nothing is not listed, whatever it holds.
	if len(api.Jobs) != 2 || api.Jobs[0].Job.Job != "test" || api.Jobs[1].Job.Job != "deploy" {
		t.Fatalf("checkout-api jobs = %+v", api.Jobs)
	}
	if got := strings.Join(api.Jobs[1].Secrets, " "); got != "AWS_DEPLOY_KEY NPM_TOKEN STRIPE_API_KEY" {
		t.Errorf("deploy holds %q", got)
	}
	if api.Builds != nil || api.Jobs[1].Builds != 0 {
		t.Errorf("builds were not asked for: %+v", api.Builds)
	}

	if ex := got["mobile-backend"]; !hasWay(ex, AtNextBuild, `package.json asks for fast-cache "^6.0.0" and has no lockfile, so every build installs the newest version that rule accepts`) {
		t.Errorf("mobile-backend ways = %+v", ex.Ways)
	}
	if ex := got["tools-image"]; !hasWay(ex, AtNextBuild, `job image, runs "sudo npm install -g fast-cache", which fetches fast-cache from the registry in every build`) {
		t.Errorf("tools-image ways = %+v", ex.Ways)
	}
	if ex := got["near-miss"]; !hasWay(ex, WithLockfile, "names fast-cache 4.5.4") {
		t.Errorf("near-miss ways = %+v", ex.Ways)
	}
	if ex := got["monorepo"]; len(ex.Jobs) != 0 || !drillNote(ex, "no GitHub Actions workflows") {
		t.Errorf("monorepo = %+v", ex)
	}
	if ex := got["docs-site"]; len(ex.Open) != 1 || !strings.Contains(ex.Open[0], "has no lockfile") {
		t.Errorf("docs-site = %+v", ex)
	}

	// Install scripts that are off are said, and do not take the job off
	// the list: the pretended malware may be in the package's own code.
	for _, name := range []string{"locked-down", "data-pipeline"} {
		jobs := got[name].Jobs
		if len(jobs) != 1 || jobs[0].ScriptsOff == nil || !*jobs[0].ScriptsOff {
			t.Errorf("%s jobs = %+v", name, jobs)
		}
	}
}

// With a version, only that version counts: the same rules as for a real
// incident that names it.
func TestDrillOfOneVersion(t *testing.T) {
	got := drillOrg(t, Pretend{Package: "fast-cache", Versions: []string{"6.0.0"}})
	assertStates(t, got, map[string]State{
		"checkout-api": Exposed, "admin-portal": Exposed, "data-pipeline": Exposed, "locked-down": Exposed,
		"mobile-backend": Exposed, "tools-image": Exposed,
		"docs-site": NotRecorded, "legacy-widget": NotRecorded,
		"near-miss": NotExposed, "monorepo": NotExposed,
		"python-service": NotExposed, "release-tools": NotExposed, "infra-scripts": NotExposed, "careful-app": NotExposed,
	})
	if ex := got["mobile-backend"]; !hasWay(ex, AtNextBuild, `asks for fast-cache "^6.0.0", which accepts 6.0.0, and has no lockfile`) {
		t.Errorf("mobile-backend ways = %+v", ex.Ways)
	}
}

// A drill is not about a real attack, so nothing it says may read as if
// one had happened: no "poisoned version", no "malicious", no "attack",
// and nothing that "was installed".
func TestDrillSaysNothingInTheWordsOfARealAttack(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "app", "dependencies": {"fast-cache": "^6.0.0"}}`)
	write(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/fast-cache": {"version": "5.2.0"}}}`)
	write(t, root, "tools/package.json", `{"name": "tools", "dependencies": {"fast-cache": "latest", "left-pad": "^1.0.0"}}`)
	write(t, root, "tests/fixtures/old/package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/fast-cache": {"version": "6.0.0"}}}`)
	write(t, root, "tests/fixtures/older/package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/fast-cache": {"version": "6.0.0"}}}`)
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - run: npm install\n      - run: npx fast-cache@6.0.0 warm\n      - run: npm install\n        working-directory: tools\n")

	for _, pretend := range []Pretend{{Package: "fast-cache"}, {Package: "fast-cache", Versions: []string{"6.0.0"}}} {
		ex := Options{}.Drill(pretend, load(t, root), nil)
		if ex.State != Exposed || len(ex.Ways) < 2 {
			t.Fatalf("%s: state %s, ways %+v", pretend.Describe(), ex.State, ex.Ways)
		}
		data, err := json.Marshal(ex)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"poisoned", "malicious", "attack", "was installed", "would have"} {
			if strings.Contains(string(data), word) {
				t.Errorf("%s: the drill says %q:\n%s", pretend.Describe(), word, data)
			}
		}
		if !drillNote(ex, `2 files in folders of test files name or ask for fast-cache; no build installs from them, so they are not counted: "tests/fixtures/old/package-lock.json", "tests/fixtures/older/package-lock.json"`) {
			t.Errorf("%s: notes = %q", pretend.Describe(), ex.Notes)
		}
	}
}

// How soon a release that came out today would be installed depends on the
// way the package comes in.
func TestDrillSaysWhenANewReleaseWouldBeTaken(t *testing.T) {
	const lock = `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/fast-cache": {"version": "5.2.0"}}}`
	cases := []struct {
		name     string
		files    map[string]string
		want     string
		fragment string
	}{
		{"a lockfile and an install that keeps to it", map[string]string{
			"package.json":             `{"name": "app", "dependencies": {"fast-cache": "^5.0.0"}}`,
			"package-lock.json":        lock,
			".github/workflows/ci.yml": "jobs:\n  build:\n    steps:\n      - run: npm ci\n",
		}, WithLockfile, "a newer one only once the lockfile is updated"},
		{"no lockfile", map[string]string{
			"package.json":             `{"name": "app", "dependencies": {"fast-cache": "^5.0.0"}}`,
			".github/workflows/ci.yml": "jobs:\n  build:\n    steps:\n      - run: npm install\n",
		}, AtNextBuild, "has no lockfile, so every build installs the newest version that rule accepts"},
		{"a package.json that moved on from its lockfile, and npm install", map[string]string{
			"package.json":             `{"name": "app", "dependencies": {"fast-cache": "^6.0.0"}}`,
			"package-lock.json":        lock,
			".github/workflows/ci.yml": "jobs:\n  build:\n    steps:\n      - run: npm install\n",
		}, AtNextBuild, `"npm install" does not keep to the lockfile when the two disagree`},
		{"a command that fetches it by name", map[string]string{
			".github/workflows/ci.yml": "jobs:\n  build:\n    steps:\n      - run: npx fast-cache warm\n",
		}, AtNextBuild, `runs "npx fast-cache warm", which fetches fast-cache from the registry in every build`},
		{"a command that names one version", map[string]string{
			".github/workflows/ci.yml": "jobs:\n  build:\n    steps:\n      - run: npx fast-cache@5.2.0 warm\n",
		}, WithCommand, "the command names one version, so a newer one comes only when the command is changed"},
	}
	for _, c := range cases {
		root := t.TempDir()
		for name, content := range c.files {
			write(t, root, name, content)
		}
		ex := Options{}.Drill(Pretend{Package: "fast-cache"}, load(t, root), nil)
		if ex.State != Exposed || len(ex.Jobs) != 1 || !hasWay(ex, c.want, c.fragment) {
			t.Errorf("%s: state %s, jobs %d, ways %+v", c.name, ex.State, len(ex.Jobs), ex.Ways)
		}
	}
}

// In a project with several lockfiles, only the jobs that install from the
// one that names the package are listed.
func TestDrillListsOnlyTheJobsThatInstallIt(t *testing.T) {
	root := t.TempDir()
	write(t, root, "web/package.json", `{"name": "web"}`)
	write(t, root, "web/package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "web"}, "node_modules/fast-cache": {"version": "5.2.0"}}}`)
	write(t, root, "api/package.json", `{"name": "api"}`)
	write(t, root, "api/package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "api"}, "node_modules/left-pad": {"version": "1.3.0"}}}`)
	write(t, root, ".github/workflows/ci.yml", `jobs:
  web:
    steps:
      - run: npm ci
        working-directory: web
        env:
          KEY: ${{ secrets.WEB_DEPLOY_KEY }}
  api:
    steps:
      - run: npm ci
        working-directory: api
        env:
          KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
`)
	ex := Options{}.Drill(Pretend{Package: "fast-cache"}, load(t, root), nil)
	if ex.State != Exposed || len(ex.Jobs) != 1 || ex.Jobs[0].Job.Job != "web" || strings.Join(ex.Jobs[0].Secrets, " ") != "WEB_DEPLOY_KEY" {
		t.Fatalf("state %s, jobs %+v", ex.State, ex.Jobs)
	}
	if ex := (Options{}).Drill(Pretend{Package: "left-pad"}, load(t, root), nil); len(ex.Jobs) != 1 || ex.Jobs[0].Job.Job != "api" {
		t.Errorf("left-pad: jobs %+v", ex.Jobs)
	}
}

// The builds of the last days show how often each job really installs the
// package. A build is counted once, however many of its jobs installed.
func TestDrillCountsTheBuildsThatRanAnInstall(t *testing.T) {
	p := planted(t, "checkout-api")
	installs := func(when string) Run {
		return build(p, "ci.yml", when,
			job("test", "Run npm ci=success", "Run npm test=success"),
			job("deploy", "Run npm ci=success", "Run npm run deploy=success"),
			job("notify", `Run curl -X POST "$HOOK"=success`))
	}
	// The deploy job was skipped in the second build, and its install step
	// failed in the third: a step that failed may have run what it fetched.
	second := build(p, "ci.yml", "2026-01-13T10:00:00Z", job("test", "Run npm ci=success"), RunJob{Name: "deploy", Conclusion: "skipped"})
	second.URL = "https://github.example/acme/checkout-api/actions/runs/8"
	failed := job("deploy", "Run npm ci=failure", "Run npm run deploy=skipped")
	failed.Conclusion = "failure"
	third := build(p, "ci.yml", "2026-01-14T10:00:00Z", job("test", "Run npm ci=skipped"), failed)
	third.URL = "https://github.example/acme/checkout-api/actions/runs/9"
	// A build of a workflow that the project does not hold, as GitHub runs
	// by itself for a website, installs nothing of the project's.
	pages := build(p, "pages.yml", "2026-01-14T11:00:00Z", job("build", "Run npm ci=success"))
	pages.Workflow = "dynamic/pages/pages-build-deployment"

	rec := &Recent{Days: 14, Total: 4, Runs: []Run{installs("2026-01-12T10:00:00Z"), second, third, pages}}
	ex := Options{}.Drill(Pretend{Package: "fast-cache"}, p, rec)

	b := ex.Builds
	if b == nil || b.Days != 14 || b.Read != 4 || b.Held != 0 || b.Installed != 3 {
		t.Fatalf("builds = %+v", b)
	}
	if !b.Last.Equal(at("2026-01-14T10:00:10Z")) || b.LastURL != third.URL {
		t.Errorf("last build %v %s", b.Last, b.LastURL)
	}
	test, deploy := ex.Jobs[0], ex.Jobs[1]
	if test.Builds != 2 || !test.Last.Equal(at("2026-01-13T10:00:10Z")) || test.LastURL != second.URL {
		t.Errorf("test = %d builds, last %v %s", test.Builds, test.Last, test.LastURL)
	}
	if deploy.Builds != 2 || !deploy.Last.Equal(at("2026-01-14T10:00:10Z")) || deploy.LastURL != third.URL {
		t.Errorf("deploy = %d builds, last %v %s", deploy.Builds, deploy.Last, deploy.LastURL)
	}

	// More builds held than read is said.
	rec.Total = 60
	if b := (Options{}).Drill(Pretend{Package: "fast-cache"}, p, rec).Builds; b.Held != 60 || b.Read != 4 {
		t.Errorf("builds = %+v", b)
	}
}

// A job with a matrix is several jobs in one build. The build counts once.
func TestDrillCountsABuildWithAMatrixOnce(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "app"}`)
	write(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/fast-cache": {"version": "5.2.0"}}}`)
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  test:\n    strategy:\n      matrix:\n        node: [20, 22]\n    steps:\n      - run: npm ci\n")
	p := load(t, root)
	rec := &Recent{Days: 7, Total: 1, Runs: []Run{build(p, "ci.yml", "2026-01-12T10:00:00Z",
		job("test (20)", "Run npm ci=success"), job("test (22)", "Run npm ci=success"))}}
	ex := Options{}.Drill(Pretend{Package: "fast-cache"}, p, rec)
	if ex.Builds.Installed != 1 || len(ex.Jobs) != 1 || ex.Jobs[0].Builds != 1 {
		t.Errorf("builds %+v, jobs %+v", ex.Builds, ex.Jobs)
	}
}

// A build is read with the files of its own commit. On a branch those can
// differ from the files of today: a build that did not have the package
// yet does not count, and a job that today's files do not list is named
// in a note, without its secrets.
func TestDrillReadsABuildWithTheFilesOfItsCommit(t *testing.T) {
	const with = `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/fast-cache": {"version": "5.2.0"}}}`
	const without = `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/left-pad": {"version": "1.3.0"}}}`
	const ci = "jobs:\n  build:\n    steps:\n      - run: npm ci\n"
	make := func(lock, workflow string) *project.Project {
		root := t.TempDir()
		write(t, root, "package.json", `{"name": "app"}`)
		write(t, root, "package-lock.json", lock)
		write(t, root, ".github/workflows/ci.yml", workflow)
		return load(t, root)
	}
	today := make(with, ci)
	before := make(without, ci)
	branch := make(with, "jobs:\n  preview:\n    steps:\n      - run: npm ci\n        env:\n          KEY: ${{ secrets.PREVIEW_KEY }}\n")

	unread := build(today, "ci.yml", "2026-01-13T12:00:00Z", job("build", "Run npm ci=success"))
	unread.Files = nil
	rec := &Recent{Days: 14, Total: 4, Runs: []Run{
		build(before, "ci.yml", "2026-01-10T10:00:00Z", job("build", "Run npm ci=success")),
		build(today, "ci.yml", "2026-01-11T10:00:00Z", job("build", "Run npm ci=success")),
		build(branch, "ci.yml", "2026-01-12T10:00:00Z", job("preview", "Run npm ci=success")),
		unread,
	}}
	ex := Options{}.Drill(Pretend{Package: "fast-cache"}, today, rec)
	if ex.Builds.Installed != 2 || ex.Builds.Unread != 1 || len(ex.Jobs) != 1 || ex.Jobs[0].Builds != 1 {
		t.Fatalf("builds %+v, jobs %+v", ex.Builds, ex.Jobs)
	}
	if !drillNote(ex, "1 build ran an install of it in a job that the workflow files of today do not list, on a commit whose files differ: job preview of ci.yml; what those jobs hold is not listed") {
		t.Errorf("notes = %q", ex.Notes)
	}
	if !drillNote(ex, "1 build ran on a commit that could not be read, and is not counted") {
		t.Errorf("notes = %q", ex.Notes)
	}
}

// Build records that could not be read leave the jobs as the files give
// them, and say why.
func TestDrillWithBuildsThatCouldNotBeRead(t *testing.T) {
	p := planted(t, "checkout-api")
	ex := Options{}.Drill(Pretend{Package: "fast-cache"}, p, &Recent{Days: 14, Problem: "the token may not read this project's builds"})
	if ex.State != Exposed || len(ex.Jobs) != 2 || ex.Builds == nil || ex.Builds.Problem == "" || ex.Builds.Installed != 0 {
		t.Errorf("state %s, builds %+v", ex.State, ex.Builds)
	}
	// A project that would not install it has no builds read for it.
	if ex := (Options{}).Drill(Pretend{Package: "fast-cache"}, planted(t, "python-service"), &Recent{Days: 14}); ex.State != NotExposed || ex.Builds != nil {
		t.Errorf("python-service: state %s, builds %+v", ex.State, ex.Builds)
	}
}

// A drill reads the project as it is and leaves it as it was.
func TestDrillLeavesTheProjectAlone(t *testing.T) {
	p := planted(t, "checkout-api")
	before, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	Options{}.Drill(Pretend{Package: "fast-cache"}, p, &Recent{Days: 14, Total: 1, Runs: []Run{
		build(p, "ci.yml", "2026-01-12T10:00:00Z", job("test", "Run npm ci=success"))}})
	after, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("the drill changed the project it was given")
	}
}

func TestPretendDescribe(t *testing.T) {
	if got := (Pretend{Package: "fast-cache"}).Describe(); got != "every version of fast-cache" {
		t.Errorf("got %q", got)
	}
	if got := (Pretend{Package: "@acme/kit", Versions: []string{"1.2.3", "1.2.4"}}).Describe(); got != "@acme/kit 1.2.3, 1.2.4" {
		t.Errorf("got %q", got)
	}
}
