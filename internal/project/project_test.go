package project

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func write(t *testing.T, root, name, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const lock = `{"lockfileVersion": 3, "packages": {"": {"name": "x"}, "node_modules/web-kit": {"version": "2.3.0", "bin": {"kit": "cli.js"}}}}`

func TestLoadReadsTheProjectsOwnFilesOnly(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "shop", "workspaces": ["apps/*"]}`)
	write(t, root, "package-lock.json", lock)
	write(t, root, "apps/web/package.json", `{"name": "web", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "tools/gen/package.json", `{"name": "gen", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "tools/gen/yarn.lock", "web-kit@^2.0.0:\n  version \"2.3.0\"\n")
	write(t, root, "scripts/package.json", `{"name": "scripts", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "scripts/bun.lockb", "binary")
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - run: npm ci\n")
	write(t, root, ".github/workflows/notes.txt", "not a workflow")
	// Installed packages and hidden tool folders are not the project's files.
	write(t, root, "node_modules/web-kit/package.json", `{"name": "web-kit"}`)
	write(t, root, "node_modules/web-kit/package-lock.json", lock)
	write(t, root, ".cache/old/package-lock.json", lock)
	write(t, root, "apps/web/node_modules/x/yarn.lock", "x@1:\n  version \"1.0.0\"\n")

	p, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}

	var manifests, lockfiles []string
	for _, m := range p.Manifests {
		manifests = append(manifests, m.Path)
	}
	for _, l := range p.Lockfiles {
		lockfiles = append(lockfiles, l.Path)
	}
	sort.Strings(manifests)
	sort.Strings(lockfiles)
	if want := []string{"apps/web/package.json", "package.json", "scripts/package.json", "tools/gen/package.json"}; !reflect.DeepEqual(manifests, want) {
		t.Errorf("manifests = %v, want %v", manifests, want)
	}
	if want := []string{"package-lock.json", "tools/gen/yarn.lock"}; !reflect.DeepEqual(lockfiles, want) {
		t.Errorf("lockfiles = %v, want %v", lockfiles, want)
	}
	if want := []string{"scripts/bun.lockb"}; !reflect.DeepEqual(p.UnreadLockfiles, want) {
		t.Errorf("unread lockfiles = %v, want %v", p.UnreadLockfiles, want)
	}
	if len(p.Workflows) != 1 || p.Workflows[0].Path != ".github/workflows/ci.yml" {
		t.Errorf("workflows = %+v", p.Workflows)
	}
	if p.IsGit || len(p.Problems) != 0 {
		t.Errorf("IsGit = %v, problems = %+v", p.IsGit, p.Problems)
	}

	// A workspace is governed by the lockfile at the top; a folder with its
	// own lockfile by that one.
	for manifest, want := range map[string]string{
		"package.json":           "package-lock.json",
		"apps/web/package.json":  "package-lock.json",
		"tools/gen/package.json": "tools/gen/yarn.lock",
		// The Bun lockfile next to it governs, and the tool cannot read it.
		"scripts/package.json": "",
	} {
		if got, _ := p.LockfileFor(manifest); got != want {
			t.Errorf("LockfileFor(%q) = %q, want %q", manifest, got, want)
		}
	}
	if got, ok := p.UnreadLockfileFor("scripts/package.json"); !ok || got != "scripts/bun.lockb" {
		t.Errorf("UnreadLockfileFor = %q, %v", got, ok)
	}

	if !p.Locks("web-kit") || p.Locks("web") || p.Locks("zzz") {
		t.Error("Locks should be true for web-kit only")
	}
	if !p.Provides("kit") || p.Provides("web-kit") {
		t.Error("Provides should be true for the command kit only")
	}
}

func TestProblemsAreKept(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": `)
	write(t, root, "pnpm-lock.yaml", "packages: [unclosed")
	write(t, root, ".github/workflows/ci.yml", "jobs: [unclosed")
	p, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, problem := range p.Problems {
		paths = append(paths, problem.Path)
	}
	sort.Strings(paths)
	if want := []string{".github/workflows/ci.yml", "package.json", "pnpm-lock.yaml"}; !reflect.DeepEqual(paths, want) {
		t.Errorf("problems = %v, want %v", paths, want)
	}
}

func TestScriptsOffSettings(t *testing.T) {
	tests := []struct {
		name, content string
		want          bool
	}{
		{".npmrc", "ignore-scripts=true\n", true},
		{".npmrc", "registry=https://registry.npmjs.org/\nignore-scripts = true\n", true},
		{".npmrc", "ignore-scripts=false\n", false},
		{".npmrc", "# ignore-scripts=true\n; ignore-scripts=true\n", false},
		{".npmrc", "save-exact=true\n", false},
		{".yarnrc.yml", "enableScripts: false\n", true},
		{".yarnrc.yml", "enableScripts: true\nnodeLinker: node-modules\n", false},
	}
	for _, tt := range tests {
		if got := switchesScriptsOff(tt.name, []byte(tt.content)); got != tt.want {
			t.Errorf("switchesScriptsOff(%s, %q) = %v, want %v", tt.name, tt.content, got, tt.want)
		}
	}

	root := t.TempDir()
	write(t, root, "package.json", `{"name": "x"}`)
	write(t, root, ".npmrc", "ignore-scripts=true\n")
	p, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".npmrc"}; !reflect.DeepEqual(p.ScriptsOffConfig, want) {
		t.Errorf("ScriptsOffConfig = %v, want %v", p.ScriptsOffConfig, want)
	}
}

func TestFind(t *testing.T) {
	base := t.TempDir()
	write(t, base, "org/api/package.json", `{}`)
	write(t, base, "org/infra/.github/workflows/ci.yml", "jobs: {}\n")
	write(t, base, "org/site/.git/HEAD", "ref: refs/heads/main\n")
	write(t, base, "org/notes/readme.txt", "not a project")
	write(t, base, "org/.hidden/package.json", `{}`)
	write(t, base, "empty/readme.txt", "nothing here")

	names := func(roots []string) []string {
		var out []string
		for _, r := range roots {
			out = append(out, filepath.Base(r))
		}
		sort.Strings(out)
		return out
	}

	// A folder of projects stands in for an organisation.
	roots, err := Find([]string{filepath.Join(base, "org")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(roots), []string{"api", "infra", "site"}; !reflect.DeepEqual(got, want) {
		t.Errorf("projects = %v, want %v", got, want)
	}

	// A folder that is itself a project is one project, and naming it twice
	// does not check it twice.
	roots, err = Find([]string{filepath.Join(base, "org", "api"), filepath.Join(base, "org")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(roots), []string{"api", "infra", "site"}; !reflect.DeepEqual(got, want) {
		t.Errorf("projects = %v, want %v", got, want)
	}

	if _, err := Find([]string{filepath.Join(base, "empty")}); err == nil {
		t.Error("a folder with no projects must be an error, not a clean result")
	}
	if _, err := Find([]string{filepath.Join(base, "missing")}); err == nil {
		t.Error("a folder that does not exist must be an error")
	}
}

func TestPnpmHoldsInstallScripts(t *testing.T) {
	tests := []struct {
		name               string
		manifest, settings string
		npmrc              string
		lockfile           string
		want               string
	}{
		{name: "pnpm 10 and nothing allowed", manifest: `{"packageManager": "pnpm@10.34.5"}`, want: "pnpm 10"},
		{name: "a later pnpm, with a checksum", manifest: `{"packageManager": "pnpm@12.11.0+sha512.abc"}`, want: "pnpm 12"},
		{name: "other packages allowed", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "onlyBuiltDependencies:\n  - esbuild\n  - nx\n", want: "pnpm 10"},
		{name: "allowed in the workspace file", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "onlyBuiltDependencies:\n  - keyv\n"},
		{name: "one version allowed", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "allowBuilds:\n  esbuild: true\n  keyv@6.0.0 || 6.0.1: true\n"},
		{name: "named and refused", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "allowBuilds:\n  keyv: false\n", want: "pnpm 10"},
		{name: "allowed in package.json", manifest: `{"packageManager": "pnpm@10.1.0", "pnpm": {"onlyBuiltDependencies": ["keyv"]}}`},
		{name: "every package allowed", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "dangerouslyAllowAllBuilds: true\n"},
		{name: "every package allowed in .npmrc", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			npmrc: "dangerously-allow-all-builds=true\n"},
		{name: "only a list of refused packages", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "neverBuiltDependencies:\n  - core-js\n"},
		{name: "a list kept in another file", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "onlyBuiltDependenciesFile: allowed.json\n"},
		{name: "a settings file that cannot be read", manifest: `{"packageManager": "pnpm@10.34.5"}`,
			settings: "allowBuilds: [unclosed\n"},
		{name: "pnpm 9 runs them", manifest: `{"packageManager": "pnpm@9.15.0"}`},
		{name: "no version stated", manifest: `{"name": "x"}`},
		{name: "another install program", manifest: `{"packageManager": "pnpm@10.34.5"}`, lockfile: "package-lock.json"},
	}
	for _, tt := range tests {
		root := t.TempDir()
		write(t, root, "package.json", tt.manifest)
		if tt.settings != "" {
			write(t, root, "pnpm-workspace.yaml", tt.settings)
		}
		if tt.npmrc != "" {
			write(t, root, ".npmrc", tt.npmrc)
		}
		lock := tt.lockfile
		if lock == "" {
			lock = "pnpm-lock.yaml"
			write(t, root, lock, "lockfileVersion: '9.0'\n")
		} else {
			write(t, root, lock, `{"lockfileVersion": 3, "packages": {}}`)
		}
		p, err := Load(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Problems) > 0 {
			t.Errorf("%s: problems %v", tt.name, p.Problems)
		}
		by, held := p.HoldsScripts(lock, "keyv")
		if by != tt.want || held != (tt.want != "") {
			t.Errorf("%s: HoldsScripts = %q, %v; want %q", tt.name, by, held, tt.want)
		}
	}
}
