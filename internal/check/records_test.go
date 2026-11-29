package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/manifest"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/tree"
)

// The tests below give the projects of the planted organisation made-up
// build records, and check what the records add to what the files say.

func planted(t *testing.T, name string) *project.Project {
	t.Helper()
	p, err := project.Load(filepath.Join(testdata, "org", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func at(stamp string) time.Time {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		panic(err)
	}
	return t
}

// build makes one build of a workflow of the project, on the project's
// files as they are, at the given time.
func build(p *project.Project, workflow, when string, jobs ...RunJob) Run {
	started := at(when)
	for i := range jobs {
		jobs[i].Started = started.Add(10 * time.Second)
		jobs[i].Ended = started.Add(90 * time.Second)
	}
	return Run{Number: 7, URL: "https://github.example/acme/" + p.Name + "/actions/runs/7",
		Workflow: ".github/workflows/" + workflow, Started: started, Files: p, Jobs: jobs}
}

// job makes a job that succeeded. Steps are "name=conclusion".
func job(name string, steps ...string) RunJob {
	j := RunJob{Name: name, Conclusion: "success"}
	for _, step := range append([]string{"Set up job=success"}, steps...) {
		name, conclusion, _ := strings.Cut(step, "=")
		j.Steps = append(j.Steps, RunStep{Name: name, Conclusion: conclusion})
	}
	return j
}

func hasFinding(r Result, verdict Verdict, fragment string) bool {
	for _, f := range r.Findings {
		if f.Verdict == verdict && strings.Contains(f.Text, fragment) {
			return true
		}
	}
	return false
}

func hasNote(r Result, fragment string) bool {
	for _, note := range r.Notes {
		if strings.Contains(note, fragment) {
			return true
		}
	}
	return false
}

const (
	duringFastCache = "2026-01-12T10:00:00Z"
	afterFastCache  = "2026-01-20T10:00:00Z"
)

// A lockfile that names the poisoned version, and a build whose install
// step finished, is the whole of CONFIRMED.
func TestBuildThatInstalledIsConfirmed(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "checkout-api")
	rec := &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache,
		job("test", "Run npm ci=success", "Run npm test=failure"),
		job("deploy", "Run npm ci=success"),
		job("notify", `Run curl -X POST "$HOOK"=success`))}}
	r := ProjectWithRecords(inc, p, nil, rec)

	if r.Verdict != Confirmed || !hasFinding(r, Confirmed, "1 build installed fast-cache 6.0.0: build 7 of ci.yml on 2026-01-12 at 10:00 UTC") {
		t.Fatalf("verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	// Only the jobs that installed are listed: notify ran on another
	// machine and installed nothing.
	if !r.JobsRan || len(r.Jobs) != 2 || r.Jobs[0].Job != "test" || r.Jobs[1].Job != "deploy" {
		t.Fatalf("jobs = %+v", r.Jobs)
	}
	if got := strings.Join(r.Jobs[1].Secrets, " "); got != "AWS_DEPLOY_KEY NPM_TOKEN STRIPE_API_KEY" || r.Jobs[1].Why != "installed it in 1 build" {
		t.Errorf("deploy = %+v", r.Jobs[1])
	}
	// A secret is safe again only when changed after the last such build.
	if r.AtRiskUntil == nil || !r.AtRiskUntil.Equal(at("2026-01-12T10:01:30Z")) {
		t.Errorf("at risk until %v", r.AtRiskUntil)
	}
}

// A cache or a company mirror can hand the poisoned version out after the
// public store has removed it, so a later build counts the same.
func TestBuildAfterTheAttackStillCounts(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "checkout-api")
	rec := &Records{Runs: []Run{build(p, "ci.yml", afterFastCache, job("test", "Run npm ci=success"))}}
	r := ProjectWithRecords(inc, p, nil, rec)
	if r.Verdict != Confirmed {
		t.Fatalf("verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	if !hasNote(r, "Earlier builds that ran the poisoned code may be missing") {
		t.Errorf("records that do not reach back to the attack must say so: %q", r.Notes)
	}
}

func TestInstallThatDidNotFinishOrDidNotRun(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "checkout-api")

	failed := job("test", "Run npm ci=failure", "Run npm test=skipped")
	failed.Conclusion = "failure"
	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, failed)}})
	if r.Verdict != Listed || !hasFinding(r, Possible, "started to install fast-cache 6.0.0") {
		t.Errorf("an install that failed part-way: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	if len(r.Jobs) != 1 || r.Jobs[0].Why != "may have installed it in 1 build" {
		t.Errorf("jobs = %+v", r.Jobs)
	}

	// A job that was skipped, or stopped before its install step, ran
	// nothing: with complete records that leaves no build at all.
	skipped := RunJob{Name: "test", Conclusion: "skipped"}
	early := job("test", "Run actions/checkout@v4=failure", "Run npm ci=skipped")
	early.Conclusion = "failure"
	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{
		build(p, "ci.yml", duringFastCache, skipped), build(p, "ci.yml", duringFastCache, early)}})
	if r.Verdict != Listed || len(r.Jobs) != 0 || !hasNote(r, "no build secrets are listed") {
		t.Errorf("no install ran: verdict %s, jobs %+v, notes %q", r.Verdict, r.Jobs, r.Notes)
	}
}

// GitHub names a job after its matrix values, and a step with no name
// after its command. A record that names neither as the file does must
// still be matched.
func TestNamesAsGitHubShowsThem(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "checkout-api")
	matrix := job("test (20, ubuntu-latest)", "Run actions/checkout@v4=success", "Install=success")
	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, matrix)}})
	// The step is not in the record under the name the file gives, so the
	// job's own result stands in for it.
	if r.Verdict != Confirmed || len(r.Jobs) != 1 || r.Jobs[0].Job != "test" {
		t.Errorf("verdict %s, jobs %+v", r.Verdict, r.Jobs)
	}
}

// The files alone say POSSIBLE for a project with no lockfile whose version
// rule allows the poisoned version. The records say whether a build
// installed anything while it could be downloaded.
func TestNoLockfile(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "mobile-backend")
	install := job("build", "Run npm install=success")

	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, install)}})
	if r.Verdict != Possible || !hasFinding(r, Possible, "1 build installed packages without a lockfile while fast-cache 6.0.0 could be downloaded") {
		t.Errorf("a build during the attack: verdict %s, findings %+v", r.Verdict, r.Findings)
	}

	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", afterFastCache, install)}})
	if r.Verdict != Clear || len(r.Jobs) != 0 || !hasNote(r, "going by the files alone this would be POSSIBLE") {
		t.Errorf("no build during the attack: verdict %s, findings %+v, notes %q", r.Verdict, r.Findings, r.Notes)
	}

	// Without a build from before the attack, an empty list may only mean
	// that GitHub has deleted the builds.
	r = ProjectWithRecords(inc, p, nil, &Records{Complete: false})
	if r.Verdict != Possible || r.JobsRan || len(r.Jobs) != 1 || !hasNote(r, "this comes from the files alone") {
		t.Errorf("records that do not reach back: verdict %s, jobs %+v, notes %q", r.Verdict, r.Jobs, r.Notes)
	}

	r = ProjectWithRecords(inc, p, nil, &Records{Problem: "the token may not read builds"})
	if r.Verdict != Possible || !hasNote(r, "the token may not read builds") {
		t.Errorf("records that could not be read: verdict %s, notes %q", r.Verdict, r.Notes)
	}
}

// A build that cannot be checked must not be counted as a build that did
// nothing.
func TestBuildThatCannotBeCheckedRulesNothingOut(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "mobile-backend")
	lost := build(p, "ci.yml", duringFastCache, job("build", "Run npm install=success"))
	lost.Files = nil
	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{lost}})
	if r.Verdict != Possible || !hasNote(r, "1 ran on a commit that could not be read") {
		t.Errorf("verdict %s, notes %q", r.Verdict, r.Notes)
	}
}

// A build step used by a label ran whatever the label pointed at. Only the
// build log records which commit that was.
func TestBuildStepUsedByLabel(t *testing.T) {
	inc := loadIncident(t, "2026-release-step.yaml")
	p := planted(t, "release-tools")
	const during, afterwards = "2026-02-03T10:15:00Z", "2026-02-04T10:15:00Z"
	publish := func(log *Log) RunJob {
		j := job("publish", "Run actions/checkout@v4=success", "Publish the release=success")
		j.Log = log
		return j
	}
	bad := &Log{Actions: map[string]string{"acme/release-step@v2": "1111111111111111111111111111111111111111"}}
	good := &Log{Actions: map[string]string{"acme/release-step@v2": "3333333333333333333333333333333333333333"}}

	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "release.yml", during, publish(bad))}})
	if r.Verdict != Confirmed || !hasFinding(r, Confirmed, "while that label pointed at the bad commit 1111111") {
		t.Fatalf("the log names the bad commit: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	// The question the files asked is answered, so it is not repeated.
	if len(r.Findings) != 1 || len(r.Jobs) != 1 || strings.Join(r.Jobs[0].Secrets, " ") != "RELEASE_TOKEN SIGNING_KEY" {
		t.Errorf("findings %+v, jobs %+v", r.Findings, r.Jobs)
	}

	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "release.yml", during, publish(good))}})
	if r.Verdict != Clear || !hasNote(r, "1 build ran acme/release-step@v2 during the attack and got a commit that the incident does not name as bad") {
		t.Errorf("the log names a clean commit: verdict %s, notes %q", r.Verdict, r.Notes)
	}

	for name, log := range map[string]*Log{"is no longer on GitHub": {Gone: true}, "was not read": nil} {
		r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "release.yml", during, publish(log))}})
		if r.Verdict != Possible || !hasFinding(r, Possible, "the log that names the code they ran "+name) {
			t.Errorf("a log that %s: verdict %s, findings %+v", name, r.Verdict, r.Findings)
		}
	}

	// The label was moved back when the attack ended.
	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "release.yml", afterwards, publish(nil))}})
	if r.Verdict != Clear {
		t.Errorf("a build after the attack: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
}

// A workflow pinned to the bad commit ran it whenever it ran.
func TestBuildStepPinnedToTheBadCommit(t *testing.T) {
	inc := loadIncident(t, "2026-release-step.yaml")
	p := planted(t, "infra-scripts")
	step := "Run acme/release-step@1111111111111111111111111111111111111111"

	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{
		build(p, "release.yml", "2026-03-01T08:00:00Z", job("publish", step+"=success"))}})
	if r.Verdict != Confirmed || !hasFinding(r, Confirmed, "ran acme/release-step pinned to the bad commit 1111111") {
		t.Errorf("verdict %s, findings %+v", r.Verdict, r.Findings)
	}

	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{
		build(p, "release.yml", "2026-03-01T08:00:00Z", job("publish", step+"=skipped"))}})
	if r.Verdict != Listed || len(r.Jobs) != 0 {
		t.Errorf("a step that was skipped: verdict %s, jobs %+v", r.Verdict, r.Jobs)
	}
}

// A trace of the malware in a build log is a build record that it ran,
// whatever the files say. A file name is weaker: other programs use the
// same names.
func TestTracesInLogs(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "near-miss")
	logged := func(trace string) Run {
		j := job("build", "Run npm ci=success")
		j.Log = &Log{Traces: map[string]bool{trace: true}}
		return build(p, "ci.yml", duringFastCache, j)
	}

	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{logged("example-exfil.invalid")}})
	if r.Verdict != Confirmed || !hasFinding(r, Confirmed, `"example-exfil.invalid", a web address this malware contacts, is in the log of 1 build`) {
		t.Errorf("a web address: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	if len(r.Jobs) != 1 || strings.Join(r.Jobs[0].Secrets, " ") != "API_KEY" {
		t.Errorf("jobs = %+v", r.Jobs)
	}

	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{logged("loader.mjs")}})
	if r.Verdict != Possible || !hasFinding(r, Possible, `"loader.mjs", the name of a file this malware leaves`) {
		t.Errorf("a file name: verdict %s, findings %+v", r.Verdict, r.Findings)
	}

	// A trace the incident does not name is not this incident's.
	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{logged("memdump.py")}})
	if r.Verdict != Clear {
		t.Errorf("another incident's trace: verdict %s", r.Verdict)
	}
}

// Many builds are one finding, with the first and the last named.
func TestManyBuildsAreOneFinding(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "data-pipeline")
	var runs []Run
	for i, when := range []string{"2026-01-12T10:00:00Z", "2026-01-12T11:00:00Z", "2026-01-13T09:00:00Z"} {
		run := build(p, "ci.yml", when, job("build", "Run pnpm install --frozen-lockfile --ignore-scripts=success"))
		run.Number = 10 + i
		runs = append(runs, run)
	}
	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: runs})
	want := "3 builds installed fast-cache 6.0.0. The first was build 10 of ci.yml on 2026-01-12 at 10:00 UTC, the last build 12 of ci.yml on 2026-01-13 at 09:00 UTC"
	if !hasFinding(r, Confirmed, want) {
		t.Fatalf("findings = %+v", r.Findings)
	}
	if len(r.Jobs) != 1 || r.Jobs[0].Why != "installed it in 3 builds" || r.Jobs[0].ScriptsOff == nil || !*r.Jobs[0].ScriptsOff {
		t.Errorf("jobs = %+v", r.Jobs)
	}
	if !r.AtRiskUntil.Equal(at("2026-01-13T09:01:30Z")) {
		t.Errorf("at risk until %v", r.AtRiskUntil)
	}
}

// Malware that only acts in the browser does not put build secrets at
// risk, whatever the build records show.
func TestBrowserMalwareListsNoJobs(t *testing.T) {
	inc := parseIncident(t, `
id: browser-only
title: made up
target: browser
packages:
  - {ecosystem: npm, name: fast-cache, versions: ["6.0.0"], window: {start: 2026-01-12T09:35:00Z}}
references: [https://example.com/advisory]
`)
	p := planted(t, "checkout-api")
	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{
		build(p, "ci.yml", duringFastCache, job("test", "Run npm ci=success"))}})
	if r.Verdict != Confirmed || len(r.Jobs) != 0 {
		t.Errorf("verdict %s, jobs %+v", r.Verdict, r.Jobs)
	}
}

// A project with several lockfiles: only a job that installs from the
// lockfile that names the poisoned version installed it. Which lockfile an
// install uses is read from the folder the workflow runs it in.
func TestSeveralLockfiles(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	root := t.TempDir()
	lockfile := func(version string) string {
		return `{"lockfileVersion": 3, "packages": {"": {"name": "x"}, "node_modules/fast-cache": {"version": "` + version + `"}}}`
	}
	write(t, root, "package.json", `{"name": "shop"}`)
	write(t, root, "package-lock.json", lockfile("5.2.0"))
	write(t, root, "labs/alpha/package.json", `{"name": "alpha"}`)
	write(t, root, "labs/alpha/package-lock.json", lockfile("6.0.0"))
	write(t, root, "labs/beta/package.json", `{"name": "beta"}`)
	write(t, root, "labs/beta/package-lock.json", lockfile("5.2.0"))
	write(t, root, ".github/workflows/ci.yml", `
jobs:
  unit:
    steps:
      - run: npm ci
        env:
          TOKEN: ${{ secrets.UNIT_TOKEN }}
  labs:
    strategy:
      matrix:
        lab: [alpha, beta]
    steps:
      - name: Install the lab
        working-directory: labs/${{ matrix.lab }}
        run: npm ci
        env:
          TOKEN: ${{ secrets.LAB_TOKEN }}
  beta-only:
    steps:
      - run: cd labs/beta && npm ci
  somewhere:
    steps:
      - run: cd "$WHERE" && npm ci
`)
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}

	// From the files alone: the jobs that would have fetched it are the
	// one that installs the labs and the one whose folder is not known.
	r := Project(inc, p, nil)
	var names []string
	for _, j := range r.Jobs {
		names = append(names, j.Job)
	}
	if r.Verdict != Listed || strings.Join(names, " ") != "labs somewhere" {
		t.Errorf("from the files: verdict %s, jobs %q", r.Verdict, names)
	}

	// The top lockfile is safe, so builds of the jobs that install from it
	// or from the other lab installed nothing poisoned.
	rec := &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache,
		job("unit", "Run npm ci=success"), job("beta-only", "Run cd labs/beta && npm ci=success"))}}
	r = ProjectWithRecords(inc, p, nil, rec)
	if r.Verdict != Listed || len(r.Jobs) != 0 || !hasNote(r, "no build secrets are listed") {
		t.Errorf("installs from other lockfiles: verdict %s, jobs %+v, notes %q", r.Verdict, r.Jobs, r.Notes)
	}

	rec = &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache,
		job("unit", "Run npm ci=success"), job("labs (alpha)", "Install the lab=success"), job("labs (beta)", "Install the lab=success"))}}
	r = ProjectWithRecords(inc, p, nil, rec)
	if r.Verdict != Confirmed || len(r.Jobs) != 1 || r.Jobs[0].Job != "labs" || strings.Join(r.Jobs[0].Secrets, " ") != "LAB_TOKEN" {
		t.Errorf("an install in the lab's folder: verdict %s, jobs %+v", r.Verdict, r.Jobs)
	}

	// A folder the workflow takes from a shell variable could be any.
	rec = &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, job("somewhere", `Run cd "$WHERE" && npm ci=success`))}}
	r = ProjectWithRecords(inc, p, nil, rec)
	if r.Verdict != Listed || !hasFinding(r, Possible, "which lockfile it used is not known") {
		t.Errorf("an install in a folder that is not known: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
}

// listing gives a job a log with the list of what it had installed, as
// "npm ls --all" prints it.
func listing(j RunJob, list Listing, installed ...string) RunJob {
	log := &Log{Lists: []Listing{list}, Installed: map[string][]string{}}
	for _, entry := range installed {
		name, version, _ := strings.Cut(entry, " ")
		log.Installed[name] = append(log.Installed[name], version)
	}
	j.Log = log
	return j
}

// A build that prints what it installed leaves the one record of the
// versions it really had. For a project without a lockfile that turns
// "possible" into "confirmed", or into "clear".
func TestListOfWhatABuildInstalled(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	full := Listing{Manager: "npm", Full: true}
	install := job("build", "Run npm install=success")

	p := planted(t, "mobile-backend")
	scan := func(j RunJob) Result {
		return ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, j)}})
	}
	r := scan(listing(install, full, "fast-cache 6.0.0", "web-kit 2.3.0"))
	if r.Verdict != Confirmed || !hasFinding(r, Confirmed, "1 build listed fast-cache 6.0.0 among the installed packages") {
		t.Errorf("a list that names it: %s, %+v", r.Verdict, r.Findings)
	}
	if len(r.Jobs) != 1 || strings.Join(r.Jobs[0].Secrets, " ") != "PUSH_KEY" || r.Jobs[0].Why != "installed it in 1 build" {
		t.Errorf("jobs = %+v", r.Jobs)
	}
	if hasFinding(r, Possible, "installed packages without a lockfile") {
		t.Errorf("the same build is also counted as one that may have installed it: %+v", r.Findings)
	}

	r = scan(listing(install, full, "fast-cache 5.2.0", "web-kit 2.3.0"))
	if r.Verdict != Clear || !r.RuledOut || !hasNote(r, "the one build that installed during the attack printed the list of what it had installed, which does not name the poisoned version") {
		t.Errorf("a full list without it: %s, %+v, %q", r.Verdict, r.Findings, r.Notes)
	}

	// A list of the packages the project asks for itself does not show
	// what those bring in.
	r = scan(listing(install, Listing{Manager: "npm"}, "web-kit 2.3.0"))
	if r.Verdict != Possible || !hasFinding(r, Possible, "installed packages without a lockfile") {
		t.Errorf("a list of the top only: %s, %+v", r.Verdict, r.Findings)
	}
	if r = scan(install); r.Verdict != Possible {
		t.Errorf("no list: %s", r.Verdict)
	}

	// A package installed for the whole machine is in the machine's list,
	// not in the project's.
	p = planted(t, "tools-image")
	image := job("image", "Run sudo npm install -g fast-cache=success")
	global := Listing{Manager: "npm", Global: true, Full: true}
	r = scan2(inc, p, "image.yml", listing(image, global, "fast-cache 6.0.0"))
	if r.Verdict != Confirmed {
		t.Errorf("the machine's list names it: %s, %+v", r.Verdict, r.Findings)
	}
	r = scan2(inc, p, "image.yml", listing(image, global, "fast-cache 5.2.0"))
	if r.Verdict != Clear || !r.RuledOut {
		t.Errorf("the machine's list names another version: %s, %+v", r.Verdict, r.Findings)
	}
	r = scan2(inc, p, "image.yml", listing(image, full, "left-pad 1.3.0"))
	if r.Verdict != Possible {
		t.Errorf("only the project's list: %s, %+v", r.Verdict, r.Findings)
	}
}

func scan2(inc *incident.Incident, p *project.Project, workflow string, j RunJob) Result {
	return ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, workflow, duringFastCache, j)}})
}

// A project without a lockfile that does not ask for the package itself is
// UNKNOWN from its files: another package may bring it in. A full list
// from every build of the attack settles that as well.
func TestListSettlesWhatPackagesBringIn(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name": "hidden-dep", "version": "1.0.0", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(".github/workflows/ci.yml", "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm install\n      - run: npm ls --all\n")
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r := Project(inc, p, nil); r.Verdict != Unknown {
		t.Fatalf("from the files: %s, %+v", r.Verdict, r.Findings)
	}
	full := Listing{Manager: "npm", Full: true}
	install := job("build", "Run npm install=success", "Run npm ls --all=success")

	r := scan2(inc, p, "ci.yml", listing(install, full, "web-kit 2.3.0", "fast-cache 6.0.0"))
	if r.Verdict != Confirmed || !hasFinding(r, Confirmed, "listed fast-cache 6.0.0") {
		t.Errorf("a list that names it: %s, %+v", r.Verdict, r.Findings)
	}
	r = scan2(inc, p, "ci.yml", listing(install, full, "web-kit 2.3.0", "fast-cache 5.2.0"))
	if r.Verdict != Clear || !hasNote(r, "the one build that installed from it during the attack printed the list of what it had installed, which names no poisoned version") {
		t.Errorf("a full list without it: %s, %+v, %q", r.Verdict, r.Findings, r.Notes)
	}
	if r = scan2(inc, p, "ci.yml", install); r.Verdict != Unknown {
		t.Errorf("no list: %s", r.Verdict)
	}
	// One build with a list and one without leaves the question open.
	rec := &Records{Complete: true, Runs: []Run{
		build(p, "ci.yml", duringFastCache, listing(install, full, "web-kit 2.3.0")),
		build(p, "ci.yml", "2026-01-12T11:00:00Z", install)}}
	if r = ProjectWithRecords(inc, p, nil, rec); r.Verdict != Unknown {
		t.Errorf("one build without a list: %s", r.Verdict)
	}
	// Without a build from before the attack, the builds that are left may
	// not be all of them.
	rec = &Records{Runs: []Run{build(p, "ci.yml", duringFastCache, listing(install, full, "web-kit 2.3.0"))}}
	if r = ProjectWithRecords(inc, p, nil, rec); r.Verdict != Unknown {
		t.Errorf("records with a gap: %s", r.Verdict)
	}
}

// pnpm from version 10 runs the install scripts only of the packages a
// project allows, so a build can install a poisoned version without
// running the script its malware starts from.
func TestPnpmThatDoesNotRunInstallScripts(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	make := func(allowed string) *project.Project {
		root := t.TempDir()
		write(t, root, "package.json", `{"name": "site", "packageManager": "pnpm@10.34.5", "dependencies": {"web-kit": "^2.0.0"}}`)
		write(t, root, "pnpm-workspace.yaml", "onlyBuiltDependencies:\n  - "+allowed+"\n")
		write(t, root, "pnpm-lock.yaml", `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      web-kit:
        specifier: ^2.0.0
        version: 2.3.0

packages:
  fast-cache@6.0.0:
    resolution: {integrity: sha512-made-up}
  web-kit@2.3.0:
    resolution: {integrity: sha512-made-up}

snapshots:
  fast-cache@6.0.0: {}
  web-kit@2.3.0:
    dependencies:
      fast-cache: 6.0.0
`)
		write(t, root, ".github/workflows/ci.yml", `
jobs:
  build:
    steps:
      - name: Install dependencies
        run: pnpm install --frozen-lockfile
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
`)
		p, err := project.Load(root)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	records := func(p *project.Project) *Records {
		return &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, job("build", "Install dependencies=success"))}}
	}

	// The project allows two other packages, so the script was not run.
	// The version was still installed, which is what CONFIRMED says.
	p := make("esbuild")
	for _, r := range []Result{Project(inc, p, nil), ProjectWithRecords(inc, p, nil, records(p))} {
		if len(r.Jobs) != 1 || r.Jobs[0].ScriptsOff == nil || !*r.Jobs[0].ScriptsOff || r.Jobs[0].ScriptsHeldBy != "pnpm 10" {
			t.Fatalf("verdict %s, jobs = %+v", r.Verdict, r.Jobs)
		}
		if adviceMentions(r, "Switch install scripts off") {
			t.Errorf("advice to switch off what pnpm already holds: %v", r.Advice)
		}
	}
	if r := ProjectWithRecords(inc, p, nil, records(p)); r.Verdict != Confirmed {
		t.Errorf("verdict %s, want CONFIRMED", r.Verdict)
	}

	// The project allows the poisoned package itself, so the script ran.
	p = make("fast-cache")
	for _, r := range []Result{Project(inc, p, nil), ProjectWithRecords(inc, p, nil, records(p))} {
		if len(r.Jobs) != 1 || r.Jobs[0].ScriptsOff == nil || *r.Jobs[0].ScriptsOff || r.Jobs[0].ScriptsHeldBy != "" {
			t.Fatalf("verdict %s, jobs = %+v", r.Verdict, r.Jobs)
		}
		if !adviceMentions(r, "Switch install scripts off") {
			t.Errorf("no advice to switch install scripts off: %v", r.Advice)
		}
	}
}

// drifted makes a project whose package.json asks for something its
// lockfile does not hold, and whose build installs with the given command.
func drifted(t *testing.T, dependencies, install string) *project.Project {
	t.Helper()
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "shop", "dependencies": {`+dependencies+`}}`)
	write(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"name": "shop"},
		"node_modules/web-kit": {"version": "2.3.0"},
		"node_modules/fast-cache": {"version": "5.2.0"}}}`)
	write(t, root, ".github/workflows/ci.yml", `
jobs:
  build:
    steps:
      - run: `+install+`
        env:
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
`)
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeTrees answers as the registry would: the newer web-kit asks for a
// fast-cache that the poisoned version fits.
type fakeTrees struct{ edges []tree.Edge }

func (f fakeTrees) Walk(rules []manifest.Rule, at time.Time, names []string) *tree.Result {
	return &tree.Result{Packages: 4, Edges: f.edges}
}

// "npm install" does not keep to a lockfile that package.json has moved on
// from: it chooses a version afresh, and whatever that version asks for.
func TestPackageJSONOutOfStepWithItsLockfile(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	const (
		inStep   = `"web-kit": "^2.0.0", "fast-cache": "^5.0.0"`
		direct   = `"web-kit": "^2.0.0", "fast-cache": "^6.0.0"`
		indirect = `"web-kit": "^3.0.0", "fast-cache": "^5.0.0"`
	)

	// The files alone.
	if r := Project(inc, drifted(t, inStep, "npm install"), nil); r.Verdict != Clear {
		t.Errorf("in step: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	for _, deps := range []string{direct, indirect} {
		if r := Project(inc, drifted(t, deps, "npm ci"), nil); r.Verdict != Clear {
			t.Errorf("npm ci stops when the two disagree: verdict %s, findings %+v", r.Verdict, r.Findings)
		}
	}
	r := Project(inc, drifted(t, direct, "npm install"), nil)
	if r.Verdict != Possible || !hasFinding(r, Possible, `package.json asks for fast-cache "^6.0.0", which accepts the poisoned 6.0.0; package-lock.json holds 5.2.0, and "npm install" does not keep to the lockfile`) {
		t.Errorf("the poisoned package itself: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	if !adviceMentions(r, "keeps to the lockfile") || adviceMentions(r, "Commit a lockfile") {
		t.Errorf("advice = %q", r.Advice)
	}
	r = Project(inc, drifted(t, indirect, "npm install"), nil)
	if r.Verdict != Unknown || !hasFinding(r, Unknown, `package.json asks for web-kit "^3.0.0", and package-lock.json holds 2.3.0; "npm install" then chooses versions afresh, and what those bring in is not recorded`) {
		t.Errorf("a package that may bring it in: verdict %s, findings %+v", r.Verdict, r.Findings)
	}

	// A command that installs another folder says nothing about this one,
	// though the folder has no lockfile of its own and so uses the same.
	if r := Project(inc, drifted(t, indirect, "npm install --prefix ./tools"), nil); r.Verdict != Clear {
		t.Errorf("an install in another folder: verdict %s, findings %+v", r.Verdict, r.Findings)
	}

	// With the registry, what the newer version brings in is worked out.
	p := drifted(t, indirect, "npm install")
	brings := Options{Trees: fakeTrees{edges: []tree.Edge{{Name: "fast-cache", Rule: "^6.0.0", Via: []string{"web-kit 3.0.0"}}}}}
	r = brings.Project(inc, p, nil, nil)
	if r.Verdict != Possible || !hasFinding(r, Possible, `and web-kit 3.0.0, which "npm install" would have installed, asks for fast-cache "^6.0.0", which accepts the poisoned 6.0.0`) {
		t.Errorf("worked out from the registry: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	r = Options{Trees: fakeTrees{}}.Project(inc, p, nil, nil)
	if r.Verdict != Clear || !hasNote(r, "holds no poisoned version") {
		t.Errorf("worked out from the registry, nothing poisoned: verdict %s, findings %+v, notes %q", r.Verdict, r.Findings, r.Notes)
	}

	// With build records. An install that failed may have got as far as
	// running what it fetched.
	failed := job("build", "Run npm install=failure")
	failed.Conclusion = "failure"
	p = drifted(t, indirect, "npm install")
	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, failed)}})
	if r.Verdict != Unknown || !hasFinding(r, Unknown, `1 build ran "npm install" during the attack, on a commit where package.json asked for web-kit "^3.0.0" that package-lock.json did not hold`) {
		t.Errorf("a build during the attack: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	if len(r.Findings) != 1 {
		t.Errorf("the finding from the files should give way to the one from the build: %+v", r.Findings)
	}
	r = ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", afterFastCache, failed)}})
	if r.Verdict != Clear {
		t.Errorf("no build during the attack: verdict %s, findings %+v", r.Verdict, r.Findings)
	}
	r = brings.Project(inc, p, nil, &Records{Complete: true, Runs: []Run{build(p, "ci.yml", duringFastCache, failed)}})
	if r.Verdict != Possible || !hasFinding(r, Possible, `1 build ran "npm install" while fast-cache 6.0.0 could be downloaded, on a commit where package.json asked for a version that its lockfile did not hold`) {
		t.Errorf("a build during the attack, with the registry: verdict %s, findings %+v", r.Verdict, r.Findings)
	}

	// The build of an earlier commit that was out of step, in a project
	// whose files are in step today.
	now := drifted(t, inStep, "npm install")
	then := drifted(t, direct, "npm install")
	run := build(then, "ci.yml", duringFastCache, job("build", "Run npm install=success"))
	r = ProjectWithRecords(inc, now, nil, &Records{Complete: true, Runs: []Run{run}})
	if r.Verdict != Possible || !hasFinding(r, Possible, `1 build ran "npm install" while fast-cache 6.0.0 could be downloaded`) || !adviceMentions(r, "keeps to the lockfile") {
		t.Errorf("an earlier commit: verdict %s, findings %+v, advice %q", r.Verdict, r.Findings, r.Advice)
	}
}

// The first and the last build of a finding are the first and the last by
// the times the finding prints, which are the times their jobs started.
func TestFirstAndLastBuildAreInTheOrderOfTheirTimes(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	p := planted(t, "checkout-api")
	// A build that was made first and whose job waited for a machine.
	waited := build(p, "ci.yml", "2026-01-12T10:00:00Z", job("test", "Run npm ci=success"))
	waited.Number = 8
	waited.Jobs[0].Started = at("2026-01-12T10:20:00Z")
	prompt := build(p, "ci.yml", "2026-01-12T10:05:00Z", job("test", "Run npm ci=success"))
	prompt.Number = 9
	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{waited, prompt}})
	if !hasFinding(r, Confirmed, "The first was build 9 of ci.yml on 2026-01-12 at 10:05 UTC, the last build 8 of ci.yml on 2026-01-12 at 10:20 UTC") {
		t.Errorf("findings = %+v", r.Findings)
	}
}

// A build whose jobs could not be checked is counted once, however many
// jobs it has.
func TestBuildThatCouldNotBeCheckedIsCountedOnce(t *testing.T) {
	inc := loadIncident(t, "2026-fast-cache.yaml")
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "shop"}`)
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  release:\n    uses: ./.github/workflows/release.yml\n")
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	run := build(p, "ci.yml", duringFastCache, job("release / linux"), job("release / macos"), job("release / windows"))
	r := ProjectWithRecords(inc, p, nil, &Records{Complete: true, Runs: []Run{run}})
	if !hasNote(r, "some builds could not be checked: 1 handed over to a workflow kept in another file") {
		t.Errorf("notes = %q", r.Notes)
	}
}
