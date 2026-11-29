package check

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/project"
)

const testdata = "../../testdata"

func loadIncident(t *testing.T, name string) *incident.Incident {
	t.Helper()
	inc, err := incident.LoadFile(filepath.Join(testdata, "incidents", name))
	if err != nil {
		t.Fatal(err)
	}
	return inc
}

// checkOrg checks every project of the planted organisation.
func checkOrg(t *testing.T, inc *incident.Incident) map[string]Result {
	t.Helper()
	roots, err := project.Find([]string{filepath.Join(testdata, "org")})
	if err != nil {
		t.Fatal(err)
	}
	results := map[string]Result{}
	for _, root := range roots {
		p, err := project.Load(root)
		if err != nil {
			t.Fatal(err)
		}
		results[p.Name] = Project(inc, p, nil)
	}
	return results
}

func assertVerdicts(t *testing.T, results map[string]Result, want map[string]Verdict) {
	t.Helper()
	if len(results) != len(want) {
		t.Errorf("checked %d projects, the planted organisation has %d", len(results), len(want))
	}
	for name, verdict := range want {
		r, ok := results[name]
		if !ok {
			t.Errorf("%s was not checked", name)
			continue
		}
		if r.Verdict != verdict {
			t.Errorf("%s: verdict %s, want %s\nfindings: %+v", name, r.Verdict, verdict, r.Findings)
		}
	}
}

func TestPlantedOrganisationPoisonedPackage(t *testing.T) {
	results := checkOrg(t, loadIncident(t, "2026-fast-cache.yaml"))
	assertVerdicts(t, results, map[string]Verdict{
		"checkout-api":   Listed,
		"admin-portal":   Listed,
		"data-pipeline":  Listed,
		"locked-down":    Listed,
		"mobile-backend": Possible,
		"tools-image":    Possible,
		"docs-site":      Unknown,
		"legacy-widget":  Unknown,
		"near-miss":      Clear,
		"monorepo":       Clear,
		"python-service": Clear,
		"release-tools":  Clear,
		"infra-scripts":  Clear,
		"careful-app":    Clear,
	})

	t.Run("secrets are listed per job, only for jobs that install", func(t *testing.T) {
		jobs := results["checkout-api"].Jobs
		if len(jobs) != 2 {
			t.Fatalf("want the test and deploy jobs, got %+v", jobs)
		}
		test, deploy := jobs[0], jobs[1]
		if test.Job != "test" || len(test.Secrets) != 0 || test.Token != "read only" {
			t.Errorf("test job = %+v", test)
		}
		wantSecrets := []string{"AWS_DEPLOY_KEY", "NPM_TOKEN", "STRIPE_API_KEY"}
		if deploy.Job != "deploy" || !reflect.DeepEqual(deploy.Secrets, wantSecrets) {
			t.Errorf("deploy job = %+v, want secrets %v", deploy, wantSecrets)
		}
		if deploy.Token != "could change code, publish packages" {
			t.Errorf("deploy token = %q", deploy.Token)
		}
		// The notify job holds SLACK_WEBHOOK but never installs packages, and
		// runs on its own machine.
		for _, j := range jobs {
			for _, s := range j.Secrets {
				if s == "SLACK_WEBHOOK" {
					t.Error("SLACK_WEBHOOK belongs to a job that does not install packages")
				}
			}
		}
	})

	t.Run("install scripts on or off", func(t *testing.T) {
		for name, want := range map[string]bool{
			"checkout-api":  false,
			"admin-portal":  false,
			"data-pipeline": true, // --ignore-scripts on the command
			"locked-down":   true, // ignore-scripts=true in .npmrc
		} {
			jobs := results[name].Jobs
			if len(jobs) == 0 || jobs[0].ScriptsOff == nil {
				t.Errorf("%s: no install-script answer: %+v", name, jobs)
				continue
			}
			if got := *jobs[0].ScriptsOff; got != want {
				t.Errorf("%s: install scripts off = %v, want %v", name, got, want)
			}
		}
	})

	t.Run("no lockfile", func(t *testing.T) {
		mobile := results["mobile-backend"]
		if len(mobile.Findings) != 1 || !strings.Contains(mobile.Findings[0].Text, `asks for fast-cache "^6.0.0"`) {
			t.Errorf("mobile-backend findings = %+v", mobile.Findings)
		}
		if len(mobile.Jobs) != 1 || !mobile.Jobs[0].CloudKeys || !reflect.DeepEqual(mobile.Jobs[0].Secrets, []string{"PUSH_KEY"}) {
			t.Errorf("mobile-backend jobs = %+v", mobile.Jobs)
		}
		// Its own rule (^4.5.0) rules 6.0.0 out, but without a lockfile the
		// packages brought in by web-kit are not recorded.
		legacy := results["legacy-widget"]
		if len(legacy.Findings) != 1 || !strings.Contains(legacy.Findings[0].Text, "no lockfile") {
			t.Errorf("legacy-widget findings = %+v", legacy.Findings)
		}
	})

	t.Run("installs outside the lockfile", func(t *testing.T) {
		tools := results["tools-image"]
		if len(tools.Findings) != 1 || !strings.Contains(tools.Findings[0].Text, "npm install -g fast-cache") {
			t.Errorf("tools-image findings = %+v", tools.Findings)
		}
		if len(tools.Notes) == 0 || !strings.Contains(tools.Notes[0], "npx some-linter .") {
			t.Errorf("tools-image should note the npx command it did not follow: %v", tools.Notes)
		}
	})

	t.Run("a workspace is governed by the lockfile above it", func(t *testing.T) {
		if findings := results["monorepo"].Findings; len(findings) != 0 {
			t.Errorf("monorepo findings = %+v", findings)
		}
	})
}

func TestPlantedOrganisationHijackedBuildStep(t *testing.T) {
	results := checkOrg(t, loadIncident(t, "2026-release-step.yaml"))
	want := map[string]Verdict{
		"release-tools": Possible,
		"infra-scripts": Listed,
	}
	for name := range results {
		if _, set := want[name]; !set {
			want[name] = Clear
		}
	}
	assertVerdicts(t, results, want)

	jobs := results["release-tools"].Jobs
	if len(jobs) != 1 || jobs[0].Job != "publish" {
		t.Fatalf("only the publish job runs the step, got %+v", jobs)
	}
	if got, want := jobs[0].Secrets, []string{"RELEASE_TOKEN", "SIGNING_KEY"}; !reflect.DeepEqual(got, want) {
		t.Errorf("publish secrets = %v, want %v", got, want)
	}
	if jobs[0].ScriptsOff != nil {
		t.Error("install scripts do not matter for a hijacked build step")
	}
	if text := results["infra-scripts"].Findings[0].Text; !strings.Contains(text, "pinned to the bad commit 1111111") {
		t.Errorf("infra-scripts finding = %q", text)
	}
}

func TestUnreadableLockfileIsNotClear(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "broken", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "package-lock.json", `{"packages": {`)
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	r := Project(loadIncident(t, "2026-fast-cache.yaml"), p, nil)
	if r.Verdict != Unknown {
		t.Errorf("verdict %s, want UNKNOWN: %+v", r.Verdict, r.Findings)
	}
}

func TestBunLockfileIsReportedAsUnread(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "bun-app", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "bun.lockb", "binary")
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	r := Project(loadIncident(t, "2026-fast-cache.yaml"), p, nil)
	if r.Verdict != Unknown || !strings.Contains(r.Findings[0].Text, "the binary lockfile of older versions of Bun") {
		t.Errorf("verdict %s, findings %+v", r.Verdict, r.Findings)
	}
}

// Bun's text lockfile is read like the others.
func TestBunTextLockfile(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	lock := func(version string) string {
		return `{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "bun-app", "dependencies": { "web-kit": "^2.0.0", }, },
  },
  "packages": {
    "fast-cache": ["fast-cache@` + version + `", "", {}, "sha512-made-up"],

    "web-kit": ["web-kit@2.3.0", "", { "dependencies": { "fast-cache": "^` + version + `" } }, "sha512-made-up"],
  }
}
`
	}
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "bun-app", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "bun.lock", lock("6.0.0"))
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - run: bun install --frozen-lockfile\n")
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	r := Project(inc, p, nil)
	if r.Verdict != Listed || !hasFinding(r, Listed, "bun.lock names fast-cache 6.0.0 (at fast-cache)") || len(r.Jobs) != 1 {
		t.Errorf("verdict %s, findings %+v, jobs %+v", r.Verdict, r.Findings, r.Jobs)
	}
	if !adviceMentions(r, "minimumReleaseAge in bunfig.toml") || !adviceMentions(r, "ignoreScripts = true under [install] in bunfig.toml") {
		t.Errorf("advice = %q", r.Advice)
	}

	write(t, root, "bun.lock", lock("5.2.0"))
	if p, err = project.Load(root); err != nil {
		t.Fatal(err)
	}
	if r := Project(inc, p, nil); r.Verdict != Clear {
		t.Errorf("a clean lockfile: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
}

// A lockfile that named the poisoned version for two commits and was then
// fixed must still be reported, from git history.
func TestHistoryFindsAVersionThatWasLaterRemoved(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=test", "-c", "user.email=test@example.com",
			"-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_COMMITTER_DATE=2026-01-12T10:00:00Z", "GIT_AUTHOR_DATE=2026-01-12T10:00:00Z")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	lock := func(version string) string {
		return `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/fast-cache": {"version": "` + version + `"}}}`
	}

	git("init", "-q", "-b", "main")
	write(t, root, "web/package.json", `{"name": "app", "dependencies": {"fast-cache": "^6.0.0"}}`)
	write(t, root, "web/package-lock.json", lock("5.2.0"))
	git("add", ".")
	git("commit", "-q", "-m", "start")
	write(t, root, "web/package-lock.json", lock("6.0.0"))
	git("commit", "-q", "-am", "update packages")
	write(t, root, "web/package-lock.json", lock("6.0.0")+"\n")
	git("commit", "-q", "-am", "reformat")
	write(t, root, "web/package-lock.json", lock("6.0.1"))
	git("commit", "-q", "-am", "move to the fixed version")

	inc := loadIncident(t, "2026-fast-cache.yaml")
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}

	if r := Project(inc, p, nil); r.Verdict != Clear {
		t.Fatalf("without history the current files look clear, got %s", r.Verdict)
	}

	past, err := p.LockfileHistory(
		func(data []byte) bool { return bytes.Contains(data, []byte("fast-cache")) },
		func(e lockfile.Entry) bool { return e.Name == "fast-cache" },
	)
	if err != nil {
		t.Fatal(err)
	}
	r := Project(inc, p, past)
	if r.Verdict != Listed || len(r.Findings) != 1 {
		t.Fatalf("verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	f := r.Findings[0]
	for _, fragment := range []string{"web/package-lock.json named fast-cache 6.0.0 in the past", "on 2026-01-12", "(2 commits in all)", "the current file does not"} {
		if !strings.Contains(f.Text, fragment) {
			t.Errorf("finding %q does not mention %q", f.Text, fragment)
		}
	}
	if len(f.Commit) != 40 {
		t.Errorf("finding should carry the full commit ID, got %q", f.Commit)
	}
	// The commit is dated 25 minutes after the version was published.
	if want := "web/package-lock.json took fast-cache 6.0.0 less than an hour after it was published."; !adviceMentions(r, want) {
		t.Errorf("advice %q does not mention %q", r.Advice, want)
	}
}

func adviceMentions(r Result, fragment string) bool {
	for _, advice := range r.Advice {
		if strings.Contains(advice, fragment) {
			return true
		}
	}
	return false
}

func parseIncident(t *testing.T, text string) *incident.Incident {
	t.Helper()
	inc, err := incident.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return inc
}

// The advice to wait before taking new versions is only given where waiting
// would have helped, and says how soon the project took the version when git
// history shows it.
func TestAdviceToWaitDependsOnHowSoonTheVersionWasTaken(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "app", "dependencies": {"fast-cache": "^6.0.0"}}`)
	write(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/fast-cache": {"version": "6.0.0"}}}`)
	write(t, root, ".github/workflows/ci.yml", "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm ci\n        env:\n          TOKEN: ${{ secrets.NPM_TOKEN }}\n")
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	inc := loadIncident(t, "2026-fast-cache.yaml")
	published := *inc.Packages[0].Window.Start
	taken := func(after time.Duration) []project.PastLockfile {
		return []project.PastLockfile{
			{Commit: strings.Repeat("b", 40), Date: published.Add(after + 24*time.Hour), Path: "package-lock.json",
				Entries: []lockfile.Entry{{Name: "fast-cache", Version: "6.0.0"}}},
			{Commit: strings.Repeat("a", 40), Date: published.Add(after), Path: "package-lock.json",
				Entries: []lockfile.Entry{{Name: "fast-cache", Version: "6.0.0"}}},
		}
	}

	const wait = "Make installs wait a few days"
	for _, tt := range []struct {
		name   string
		past   []project.PastLockfile
		advice bool
		says   string
	}{
		{"history not read", nil, true, "min-release-age in .npmrc."},
		{"taken the same morning", taken(3 * time.Hour), true, "package-lock.json took fast-cache 6.0.0 about 3 hours after it was published."},
		{"taken three days later", taken(74 * time.Hour), true, "about 3 days after it was published."},
		{"taken a month later, from a cache or a mirror", taken(30 * 24 * time.Hour), false, ""},
	} {
		r := Project(inc, p, tt.past)
		if r.Verdict != Listed || len(r.Findings) != 1 {
			t.Fatalf("%s: verdict %s, findings %+v", tt.name, r.Verdict, r.Findings)
		}
		if got := adviceMentions(r, wait); got != tt.advice {
			t.Errorf("%s: advice to wait given = %v, want %v: %q", tt.name, got, tt.advice, r.Advice)
		}
		if tt.says != "" && !adviceMentions(r, tt.says) {
			t.Errorf("%s: advice %q does not mention %q", tt.name, r.Advice, tt.says)
		}
		for _, want := range []string{"Switch install scripts off: ignore-scripts=true in .npmrc. This malware would not have run.",
			"job build holds 1.", `Set "permissions:" in ci.yml`} {
			if !adviceMentions(r, want) {
				t.Errorf("%s: advice %q does not mention %q", tt.name, r.Advice, want)
			}
		}
	}

	// A clear project is given no advice.
	if r := Project(loadIncident(t, "2026-release-step.yaml"), p, nil); r.Verdict != Clear || len(r.Advice) != 0 {
		t.Errorf("verdict %s, advice %q", r.Verdict, r.Advice)
	}
}

// Feed records often give a run of versions, or the whole package, instead
// of a list.
func TestRangesAndWholePackages(t *testing.T) {
	ranged := parseIncident(t, `
id: ranged
title: a run of versions
packages:
  - ecosystem: npm
    name: web-kit
    ranges: [{from: "2.1.0", before: "2.4.0"}]
references: [https://example.com/x]`)
	whole := parseIncident(t, `
id: whole
title: a look-alike package
packages:
  - {ecosystem: npm, name: web-kit, all_versions: true}
references: [https://example.com/x]`)

	// checkout-api and data-pipeline lock web-kit 2.3.0, inside the run.
	// legacy-widget and mobile-backend have no lockfile and ask for ^2.0.0.
	results := checkOrg(t, ranged)
	for name, want := range map[string]Verdict{"checkout-api": Listed, "data-pipeline": Listed, "near-miss": Clear} {
		if got := results[name].Verdict; got != want {
			t.Errorf("ranged, %s: verdict %s, want %s", name, got, want)
		}
	}
	if got := results["mobile-backend"]; got.Verdict != Possible || !strings.Contains(got.Findings[0].Text, `"^2.0.0", which accepts the poisoned 2.1.0`) {
		t.Errorf("ranged, mobile-backend: %s %+v", got.Verdict, got.Findings)
	}

	results = checkOrg(t, whole)
	if got := results["mobile-backend"]; got.Verdict != Possible || !strings.Contains(got.Findings[0].Text, "every version of web-kit is malicious") {
		t.Errorf("whole, mobile-backend: %s %+v", got.Verdict, got.Findings)
	}
	if got := results["checkout-api"].Verdict; got != Listed {
		t.Errorf("whole, checkout-api: verdict %s", got)
	}

	// A rule is tried against the ends of a run and the versions it names.
	root := t.TempDir()
	for rule, want := range map[string]Verdict{
		"^2.2.0":         Possible, // names a version inside the run
		"2.1.0":          Possible, // the first poisoned version
		">=2.0.0 <2.2.0": Possible, // accepts 2.1.0
		"^2.4.0":         Unknown,  // starts at the first clean version
		"^1.0.0":         Unknown,
		"~2.0.0":         Unknown,
	} {
		write(t, root, "package.json", `{"name": "app", "dependencies": {"web-kit": "`+rule+`"}}`)
		p, err := project.Load(root)
		if err != nil {
			t.Fatal(err)
		}
		if got := Project(ranged, p, nil).Verdict; got != want {
			t.Errorf("rule %q: verdict %s, want %s", rule, got, want)
		}
	}
}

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

// A tool that looks for poisoned packages keeps lockfiles that name them,
// to test itself with. Nothing is installed from those.
func TestLockfilesKeptAsTestFilesAreSetAside(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	bad := `{"lockfileVersion": 3, "packages": {"": {"name": "x"}, "node_modules/fast-cache": {"version": "6.0.0"}}}`
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "scanner"}`)
	write(t, root, "tests/fixtures/infected/package.json", `{"name": "infected"}`)
	write(t, root, "tests/fixtures/infected/package-lock.json", bad)
	write(t, root, "test-cases/no-lockfile/package.json", `{"name": "y", "dependencies": {"fast-cache": "6.0.0"}}`)
	write(t, root, "testdata/clean/package.json", `{"name": "z", "dependencies": {"left-pad": "^1.0.0"}}`)
	write(t, root, "tests/fixtures/cut-off/package.json", `{"name": "w", "dependencies": {`)
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - run: npm ci\n")
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	r := Project(inc, p, nil)
	if r.Verdict != Clear || len(r.Findings) != 0 {
		t.Errorf("verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	if !hasNote(r, `2 files in folders of test files name or ask for a poisoned version; no build installs from them, so they are not counted: "test-cases/no-lockfile/package.json", "tests/fixtures/infected/package-lock.json"`) {
		t.Errorf("notes = %q", r.Notes)
	}
	if !hasNote(r, "tests/fixtures/cut-off/package.json is in a folder of test files and could not be read; no build installs from it, so it is not counted") {
		t.Errorf("notes = %q", r.Notes)
	}

	// A build that installs from the folder makes it the project's own.
	write(t, root, ".github/workflows/e2e.yml", "jobs:\n  e2e:\n    steps:\n      - run: npm ci\n        working-directory: tests/fixtures/infected\n")
	if p, err = project.Load(root); err != nil {
		t.Fatal(err)
	}
	r = Project(inc, p, nil)
	if r.Verdict != Listed || !hasFinding(r, Listed, "tests/fixtures/infected/package-lock.json names fast-cache 6.0.0") {
		t.Errorf("installed by a build: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
}
