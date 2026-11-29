package check

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/project"
)

func (u Usage) use(t *testing.T, pkg string) Use {
	t.Helper()
	for _, use := range u.Uses {
		if use.Package == pkg {
			return use
		}
	}
	t.Fatalf("%s: no use of %s among %v", u.Project, pkg, u.names())
	return Use{}
}

func (u Usage) names() []string {
	names := make([]string, len(u.Uses))
	for i, use := range u.Uses {
		names[i] = use.Package
	}
	return names
}

// The drill of every package says for each package what the drill of that
// one package says: the same state, the same jobs, and as fast a route for
// a new release.
func TestDrillAllAgreesWithTheDrillOfEachPackage(t *testing.T) {
	roots, err := project.Find([]string{filepath.Join(testdata, "org")})
	if err != nil {
		t.Fatal(err)
	}
	drilled := 0
	for _, root := range roots {
		p := load(t, root)
		usage := Options{}.DrillAll(p)
		names, _ := Packages(p)
		kept := map[string]Use{}
		for _, use := range usage.Uses {
			kept[use.Package] = use
		}
		for _, name := range names {
			drilled++
			ex := Options{}.Drill(Pretend{Package: name}, p, nil)
			use, ok := kept[name]
			if ok != (ex.State >= UsesIt) {
				t.Errorf("%s, %s: the drill says %s, and the drill of all kept it: %t", p.Name, name, ex.State, ok)
				continue
			}
			if !ok {
				continue
			}
			soon := false
			for _, w := range ex.Ways {
				soon = soon || w.NewRelease == AtNextBuild
			}
			if use.State != ex.State || use.AtNextBuild != soon || (use.Reach != nil) != (ex.State == Exposed) {
				t.Errorf("%s, %s: use %+v, drill %s with ways %+v", p.Name, name, use, ex.State, ex.Ways)
			}
			if use.Reach != nil && !reflect.DeepEqual(use.Reach.Jobs, ex.Jobs) {
				t.Errorf("%s, %s: jobs %+v, the drill has %+v", p.Name, name, use.Reach.Jobs, ex.Jobs)
			}
		}
		if len(kept) != len(usage.Uses) {
			t.Errorf("%s: a package is kept twice: %v", p.Name, usage.names())
		}
	}
	if drilled < 10 {
		t.Errorf("only %d packages were drilled over the planted organisation", drilled)
	}
}

func TestDrillAllOverThePlantedOrganisation(t *testing.T) {
	// A lockfile: every package it names, with the jobs that install from it.
	api := Options{}.DrillAll(planted(t, "checkout-api"))
	if got := strings.Join(api.names(), " "); got != "fast-cache tiny-queue web-kit" {
		t.Errorf("checkout-api uses %s", got)
	}
	kit, cache := api.use(t, "web-kit"), api.use(t, "fast-cache")
	if !kit.Direct || cache.Direct || kit.State != Exposed || kit.AtNextBuild {
		t.Errorf("web-kit %+v, fast-cache %+v", kit, cache)
	}
	// The packages one lockfile names are installed by the same jobs, and
	// share what those jobs hold.
	if len(api.Reaches) != 1 || kit.Reach != cache.Reach || len(kit.Reach.Jobs) != 2 || len(api.Open) != 0 {
		t.Errorf("checkout-api: %d sets of jobs, open %q", len(api.Reaches), api.Open)
	}

	// No lockfile: the packages package.json asks for would come at the
	// next build, and what they bring in is not recorded.
	mobile := Options{}.DrillAll(planted(t, "mobile-backend"))
	if len(mobile.Uses) == 0 || len(mobile.Open) != 1 || !strings.Contains(mobile.Open[0], "has no lockfile") {
		t.Fatalf("mobile-backend: uses %v, open %q", mobile.names(), mobile.Open)
	}
	for _, use := range mobile.Uses {
		if !use.Direct || !use.AtNextBuild || use.State != Exposed {
			t.Errorf("mobile-backend: %+v", use)
		}
	}

	// A build command that fetches packages by name.
	tools := Options{}.DrillAll(planted(t, "tools-image"))
	if got := strings.Join(tools.names(), " "); got != "fast-cache some-linter" {
		t.Errorf("tools-image uses %s", got)
	}
	if linter := tools.use(t, "some-linter"); !linter.Direct || !linter.AtNextBuild || linter.State != Exposed {
		t.Errorf("some-linter = %+v", linter)
	}

	// No workflows: the packages are named, and no build job installs them.
	mono := Options{}.DrillAll(planted(t, "monorepo"))
	if len(mono.Uses) == 0 || len(mono.Reaches) != 0 {
		t.Fatalf("monorepo: uses %v, %d sets of jobs", mono.names(), len(mono.Reaches))
	}
	for _, use := range mono.Uses {
		if use.State != UsesIt || use.Reach != nil {
			t.Errorf("monorepo: %+v", use)
		}
	}

	// No npm files at all.
	if python := (Options{}).DrillAll(planted(t, "python-service")); len(python.Uses) != 0 || len(python.Open) != 0 {
		t.Errorf("python-service: uses %v, open %q", python.names(), python.Open)
	}
}

// In a project with several lockfiles, a package is counted with the jobs
// that install from the lockfile that names it, and no others.
func TestDrillAllKeepsTheJobsOfEachLockfileApart(t *testing.T) {
	root := t.TempDir()
	write(t, root, "web/package.json", `{"name": "web", "dependencies": {"fast-cache": "^5.0.0"}}`)
	write(t, root, "web/package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "web"},
		"node_modules/fast-cache": {"version": "5.2.0"}, "node_modules/tiny-queue": {"version": "2.4.0"}, "node_modules/shared": {"version": "1.0.0"}}}`)
	write(t, root, "api/package.json", `{"name": "api"}`)
	write(t, root, "api/package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "api"},
		"node_modules/left-pad": {"version": "1.3.0"}, "node_modules/shared": {"version": "1.0.0"}}}`)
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
	usage := Options{}.DrillAll(load(t, root))
	if got := strings.Join(usage.names(), " "); got != "fast-cache left-pad shared tiny-queue" {
		t.Fatalf("uses %s", got)
	}
	jobs := func(pkg string) string {
		var names []string
		for _, job := range usage.use(t, pkg).Reach.Jobs {
			names = append(names, job.Job.Job)
		}
		return strings.Join(names, " ")
	}
	for pkg, want := range map[string]string{"fast-cache": "web", "tiny-queue": "web", "left-pad": "api", "shared": "web api"} {
		if got := jobs(pkg); got != want {
			t.Errorf("%s would be installed by %q, want %q", pkg, got, want)
		}
	}
	if len(usage.Reaches) != 3 || usage.use(t, "fast-cache").Reach != usage.use(t, "tiny-queue").Reach {
		t.Errorf("%d sets of jobs, want 3: web, api, and both", len(usage.Reaches))
	}
}

// What comes from the project's own folders, from an address or through a
// variable is not a package of the registry, and is not ranked.
func TestPackagesNamesOnlyWhatComesFromTheRegistry(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "shop", "workspaces": ["packages/*"], "dependencies": {
		"@shop/ui": "workspace:*", "left-pad": "^1.3.0", "local-kit": "file:../kit", "forked": "github:acme/forked",
		"channel": "next", "real": "npm:@scope/real-name@^2.0.0"}}`)
	write(t, root, "packages/ui/package.json", `{"name": "@shop/ui", "dependencies": {"tiny-queue": "2.4.0"}}`)
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - run: npm install\n      - run: npx $TOOL --fix\n      - run: npm install -g some-linter@3 ./vendor/thing\n      - run: npx @shop/ui build\n")

	names, direct := Packages(load(t, root))
	if got := strings.Join(names, " "); got != "@scope/real-name channel left-pad some-linter tiny-queue" {
		t.Errorf("packages = %s", got)
	}
	for _, name := range names {
		if !direct[name] {
			t.Errorf("%s is asked for by name, and is not marked so", name)
		}
	}

	usage := Options{}.DrillAll(load(t, root))
	if got := strings.Join(usage.names(), " "); got != "@scope/real-name channel left-pad some-linter tiny-queue" {
		t.Errorf("uses = %s", got)
	}
	for _, use := range usage.Uses {
		if use.State != Exposed || !use.AtNextBuild {
			t.Errorf("%+v", use)
		}
	}
}

// A lockfile kept as a test file names packages that no build installs.
func TestDrillAllSetsTestFilesAside(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "scanner"}`)
	write(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "scanner"}, "node_modules/left-pad": {"version": "1.3.0"}}}`)
	write(t, root, "tests/fixtures/infected/package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/fast-cache": {"version": "6.0.0"}}}`)
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - run: npm ci\n")
	usage := Options{}.DrillAll(load(t, root))
	if got := strings.Join(usage.names(), " "); got != "left-pad" {
		t.Errorf("uses = %s", got)
	}
}

// Nothing the drill of every package says may read as if an attack had
// happened, and the stand-in for a package that no file names stays inside.
func TestDrillAllSaysNothingInTheWordsOfARealAttack(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "app", "dependencies": {"fast-cache": "^6.0.0", "left-pad": "^1.0.0"}}`)
	write(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/fast-cache": {"version": "5.2.0"}}}`)
	write(t, root, "tools/package.json", `{"name": "tools", "dependencies": {"tiny-queue": "latest"}}`)
	write(t, root, "broken/package.json", `{"name": `)
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - run: npm install\n      - run: npx some-linter .\n      - run: npm install\n        working-directory: tools\n")

	usage := Options{}.DrillAll(load(t, root))
	if len(usage.Uses) < 4 || len(usage.Open) == 0 || len(usage.Notes) == 0 {
		t.Fatalf("uses %v, open %q, notes %q", usage.names(), usage.Open, usage.Notes)
	}
	data, err := json.Marshal(usage)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"poisoned", "malicious", "attack", "was installed", "would have", noPackage} {
		if strings.Contains(string(data), word) {
			t.Errorf("the drill of every package says %q:\n%s", word, data)
		}
	}
}

// The drill of every package reads the project as it is and leaves it as
// it was.
func TestDrillAllLeavesTheProjectAlone(t *testing.T) {
	p := planted(t, "checkout-api")
	before, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	Options{}.DrillAll(p)
	after, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("the drill of every package changed the project it was given")
	}
}
