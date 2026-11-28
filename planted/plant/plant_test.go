package main

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/registry"
	"gopkg.in/yaml.v3"
)

const (
	tarballs = "../tarballs"
	sources  = "../projects"
)

const testOwner = "planted-owner"

var testValues = values{
	Step:       testOwner + "/" + stepRepo,
	Registry:   storeAddress(testOwner, ""),
	GoodCommit: strings.Repeat("a", 40),
	BadCommit:  strings.Repeat("b", 40),
}

func testState() *State {
	began := time.Date(2026, 11, 28, 18, 0, 0, 0, time.UTC)
	ended := began.Add(12 * time.Minute)
	return &State{Owner: testOwner, GoodCommit: testValues.GoodCommit, BadCommit: testValues.BadCommit, Began: &began, Ended: &ended}
}

// The package store must answer the way the npm registry does, in each of
// the three phases of the planted attack.
func TestPackageStore(t *testing.T) {
	state := testState()
	times := Times{Poisoned: *state.Began, Removed: *state.Ended}
	for phase, want := range map[Phase]struct {
		latest    string
		installed bool // whether 6.0.0 can be installed
		timed     bool // whether its publish time is recorded
	}{
		Before: {"5.2.0", false, false},
		During: {"6.0.0", true, true},
		After:  {"6.0.1", false, true},
	} {
		dir := t.TempDir()
		server := httptest.NewServer(http.FileServer(http.Dir(dir)))
		defer server.Close()
		if err := writeRegistry(dir, tarballs, server.URL, phase, times); err != nil {
			t.Fatal(err)
		}

		pkg, err := registry.New(server.URL).Package(context.Background(), poisonedPackage)
		if err != nil {
			t.Fatalf("%s: %v", phase, err)
		}
		if pkg.Latest != want.latest {
			t.Errorf("%s: the newest version is %s, want %s", phase, pkg.Latest, want.latest)
		}
		published, timed := pkg.Times[poisonedVersion]
		if timed != want.timed || (timed && !published.Equal(*state.Began)) {
			t.Errorf("%s: publish time of %s = %v (recorded: %v)", phase, poisonedVersion, published, timed)
		}

		var doc struct {
			Versions map[string]struct {
				Dist struct {
					Tarball, Integrity string
				} `json:"dist"`
				HasInstallScript bool `json:"hasInstallScript"`
			} `json:"versions"`
		}
		data, err := os.ReadFile(filepath.Join(dir, poisonedPackage))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		version, installed := doc.Versions[poisonedVersion]
		_, statErr := os.Stat(filepath.Join(dir, "-", tarballName(poisonedPackage, poisonedVersion)))
		if installed != want.installed || (statErr == nil) != want.installed {
			t.Errorf("%s: %s can be installed: listed %v, packed file there %v, want %v", phase, poisonedVersion, installed, statErr == nil, want.installed)
		}
		if installed {
			if !version.HasInstallScript {
				t.Errorf("%s: the stand-in for the poisoned version must have an install script", phase)
			}
			resp, err := http.Get(version.Dist.Tarball)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: fetching %s: %v", phase, version.Dist.Tarball, err)
			}
			resp.Body.Close()
		}
	}
}

// integrity is what a lockfile records for a packed package.
func integrity(t *testing.T, name, version string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tarballs, tarballName(name, version)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(data)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// Every planted project must install from the planted package store and
// nowhere else. Its packages are made up, and a project that asked the real
// npm registry for them could be handed someone else's code.
func TestProjectsInstallFromThePlantedStoreOnly(t *testing.T) {
	folders, err := os.ReadDir(sources)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk, listed []string
	for _, f := range folders {
		onDisk = append(onDisk, f.Name())
	}
	for _, pr := range projects {
		listed = append(listed, pr.Name)
	}
	sort.Strings(listed)
	if strings.Join(onDisk, " ") != strings.Join(listed, " ") {
		t.Fatalf("projects on disk: %v\nprojects in the list: %v", onDisk, listed)
	}

	address := regexp.MustCompile(`https?://[^\s"'#,}]+`)
	for _, pr := range projects {
		for _, o := range overlays {
			if !hasOverlay(sources, pr.Name, o.Phase) {
				continue
			}
			dir := t.TempDir()
			if err := renderUpTo(sources, pr.Name, o.Phase, testValues, dir); err != nil {
				t.Fatalf("%s: %v", pr.Name, err)
			}
			err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
				if err != nil || info.IsDir() {
					return err
				}
				rel, _ := filepath.Rel(dir, path)
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				text := string(data)
				if strings.Contains(text, "__OWNER__") || strings.Contains(text, "__STEP__") || strings.Contains(text, "__REGISTRY__") || strings.Contains(text, "_COMMIT__") {
					t.Errorf("%s %s: %s still holds a placeholder", pr.Name, o.Folder, rel)
				}
				kind, isLock := lockfile.KindOf(rel)
				if !isLock {
					return nil
				}
				entries, err := lockfile.Parse(rel, data)
				if err != nil || len(entries) == 0 {
					t.Errorf("%s %s: %s: %d packages, %v", pr.Name, o.Folder, rel, len(entries), err)
				}
				for _, found := range address.FindAllString(text, -1) {
					if !strings.HasPrefix(found, testValues.Registry+"/-/") {
						t.Errorf("%s %s: %s (%s) fetches from %s", pr.Name, o.Folder, rel, kind, found)
					}
				}
				for _, e := range entries {
					if !strings.Contains(text, integrity(t, e.Name, e.Version)) {
						t.Errorf("%s %s: %s does not hold the checksum of %s %s as packed in planted/tarballs", pr.Name, o.Folder, rel, e.Name, e.Version)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}

			p, err := project.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Problems) > 0 {
				t.Errorf("%s %s: files the tool cannot read: %+v", pr.Name, o.Folder, p.Problems)
			}
			if len(p.Manifests) > 0 {
				npmrc, _ := os.ReadFile(filepath.Join(dir, ".npmrc"))
				if !strings.Contains(string(npmrc), "registry="+testValues.Registry+"/\n") {
					t.Errorf("%s %s: .npmrc does not point at the planted package store", pr.Name, o.Folder)
				}
			}
			// A build command that names a package to fetch must say where
			// from: a global install does not read the project's .npmrc.
			for _, wf := range p.Workflows {
				data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(wf.Path)))
				if err != nil {
					t.Fatal(err)
				}
				for _, line := range strings.Split(string(data), "\n") {
					if strings.Contains(line, "install") && strings.Contains(line, "-planted") && !strings.Contains(line, "--registry="+testValues.Registry+"/") {
						t.Errorf("%s %s: %s fetches a made-up package without naming the planted package store: %s", pr.Name, o.Folder, wf.Path, strings.TrimSpace(line))
					}
				}
			}
		}
	}
}

// What the files alone say about each project, before the attack and at its
// height. The build records on GitHub then raise or lower these.
func TestWhatTheFilesSay(t *testing.T) {
	files, err := incidentFiles(testState())
	if err != nil {
		t.Fatal(err)
	}
	incidents := map[string]*incident.Incident{}
	for _, text := range files {
		inc, err := incident.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		incidents[inc.ID] = inc
	}

	during := map[string][2]string{ // package incident, build step incident
		"checkout-api":   {"LISTED", "CLEAR"},
		"admin-portal":   {"LISTED", "CLEAR"},
		"data-pipeline":  {"LISTED", "CLEAR"},
		"locked-down":    {"LISTED", "CLEAR"},
		"mobile-backend": {"POSSIBLE", "CLEAR"},
		"hidden-dep":     {"UNKNOWN", "CLEAR"},
		"tools-image":    {"POSSIBLE", "CLEAR"},
		"late-image":     {"POSSIBLE", "CLEAR"},
		"docs-site":      {"UNKNOWN", "CLEAR"},
		"legacy-widget":  {"UNKNOWN", "CLEAR"},
		"near-miss":      {"CLEAR", "CLEAR"},
		"monorepo":       {"CLEAR", "CLEAR"},
		"python-service": {"CLEAR", "CLEAR"},
		"pr-preview":     {"LISTED", "CLEAR"}, // as the pull request has it
		"release-tools":  {"CLEAR", "POSSIBLE"},
		"infra-scripts":  {"CLEAR", "LISTED"},
		"careful-app":    {"CLEAR", "CLEAR"},
	}
	for _, pr := range projects {
		for _, phase := range []Phase{Before, During} {
			dir := filepath.Join(t.TempDir(), pr.Name)
			if err := renderUpTo(sources, pr.Name, phase, testValues, dir); err != nil {
				t.Fatal(err)
			}
			p, err := project.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			for i, id := range []string{packageIncident, stepIncident} {
				got := check.FromFiles(incidents[id], p, nil).String()
				want := during[pr.Name][i]
				if phase == Before && (want == "LISTED" || pr.Name == "release-tools") {
					// Before the attack no file names the poisoned version
					// or the hijacked copy. The label v2 is the exception:
					// a file that uses it reads the same before and after.
					if pr.Name == "release-tools" && id == stepIncident {
						want = "POSSIBLE"
					} else {
						want = "CLEAR"
					}
				}
				if got != want {
					t.Errorf("%s, %s, %s the attack: the files say %s, want %s", pr.Name, id, phase, got, want)
				}
			}
		}
	}
}

// The run waits for a known number of builds in each project, so that a
// build which has not appeared yet is not mistaken for none.
func TestBuildsEachPhaseStarts(t *testing.T) {
	byName := map[string]plantedProject{}
	for _, pr := range projects {
		byName[pr.Name] = pr
	}
	for name, want := range map[string][3]int{ // by the end of: before, during, after
		"checkout-api":  {1, 2, 3}, // a push in every phase
		"admin-portal":  {1, 2, 2},
		"locked-down":   {0, 0, 0}, // never built
		"tools-image":   {1, 2, 2}, // started by hand
		"late-image":    {1, 1, 2},
		"release-tools": {1, 2, 3}, // a tag in every phase
		"pr-preview":    {1, 2, 2}, // the main branch, then the pull request
		"near-miss":     {1, 2, 2}, // a push, then started by hand
		"docs-site":     {0, 0, 0},
	} {
		for i, phase := range []Phase{Before, During, After} {
			if got := buildsUpTo(sources, byName[name], phase); got != want[i] {
				t.Errorf("%s has had %d builds by the end of %q, want %d", name, got, phase, want[i])
			}
		}
	}
}

func TestScore(t *testing.T) {
	// A report in which every verdict is the designed one, apart from one
	// miss and one clean project that is flagged.
	type result struct {
		Project string `json:"project"`
		Verdict string `json:"verdict"`
	}
	report := map[string][]result{}
	for _, pr := range append(append([]plantedProject{}, projects...), supporting...) {
		pkg, step := pr.Package.Want, pr.Step.Want
		switch pr.Name {
		case "pr-preview":
			pkg = "CLEAR"
		case "near-miss":
			pkg = "POSSIBLE"
		}
		report[packageIncident] = append(report[packageIncident], result{pr.Name, pkg})
		report[stepIncident] = append(report[stepIncident], result{pr.Name, step})
	}
	var doc struct {
		Incidents []map[string]any `json:"incidents"`
	}
	for id, results := range report {
		doc.Incidents = append(doc.Incidents, map[string]any{"incident": map[string]string{"id": id}, "results": results})
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	rows, err := score(data, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2*(len(projects)+len(supporting)) {
		t.Fatalf("%d rows, want one for each project and incident", len(rows))
	}
	got := tally(rows)
	// Of the ten cases the poisoned code reached, four are flagged without
	// being confirmed: admin-portal and locked-down (LISTED), mobile-backend
	// and tools-image (POSSIBLE).
	want := Tally{
		Reached: 10, Confirmed: 4, Flagged: 4, NoAnswer: 1, Missed: 1,
		Clean: 28, Cleared: 25, CleanNoAnswer: 2, WronglyFlagged: 1,
		NotAsDesigned: 2,
	}
	if got != want {
		t.Errorf("tally = %+v\nwant    %+v", got, want)
	}
	text := markdown(rows)
	for _, fragment := range []string{
		"| pr-preview |", "| CLEAR | missed (designed to say CONFIRMED) |",
		"| near-miss |", "| POSSIBLE | wrongly flagged (designed to say CLEAR) |",
		"| hidden-dep |", "| UNKNOWN | no answer: without a lockfile nothing records the packages that other packages bring in |",
		"Clear, and rightly so, because they have nothing to do with it: ",
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("the results do not hold %q:\n%s", fragment, text)
		}
	}

	if _, err := score([]byte(`{"incidents": []}`), ""); err == nil {
		t.Error("a report that lacks a planted project must be an error")
	}
	// A project whose files name the version but which was never built is
	// wrongly flagged when the tool says a build ran it.
	if outcome(Named, "CONFIRMED") != WronglyFlagged || outcome(Named, "LISTED") != Found || outcome(Ran, "CLEAR") != Missed {
		t.Error("outcome does not tell found, missed and wrongly flagged apart")
	}
}

func TestIncidentFilesHoldTheTimesOfTheRun(t *testing.T) {
	state := testState()
	files, err := incidentFiles(state)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := incident.Parse([]byte(files[packageIncident+".yaml"]))
	if err != nil {
		t.Fatal(err)
	}
	// The package store goes on serving a removed version for a while, so
	// the package's window ends later than the moment it was removed.
	window := pkg.Packages[0].Window
	if !window.Start.Equal(*state.Began) || !window.End.After(state.Ended.Add(cacheTime)) || window.End.After(state.Ended.Add(cacheTime+time.Minute)) {
		t.Errorf("package window = %v to %v", window.Start, window.End)
	}
	if !pkg.IsBad(poisonedPackage, poisonedVersion) || pkg.IsBad(poisonedPackage, repairedVersion) {
		t.Error("the package incident must name 6.0.0 and not 6.0.1")
	}
	step, err := incident.Parse([]byte(files[stepIncident+".yaml"]))
	if err != nil {
		t.Fatal(err)
	}
	action := step.Action(testOwner + "/" + stepRepo)
	if action == nil || !action.HasCommit(testValues.BadCommit) || !action.TagMoved("v2") || action.TagMoved("v2.3.0") {
		t.Errorf("build step incident = %+v", action)
	}

	if _, err := incidentFiles(&State{Owner: "x"}); err == nil {
		t.Error("incident files cannot be written before the attack has begun and ended")
	}
}

// An owner that also holds real projects gets the planted ones under a
// prefix: the store, the build step and the results must all follow it.
func TestPrefix(t *testing.T) {
	h := hub{owner: testOwner, prefix: "planted-"}
	if got := h.full(stepRepo); got != "planted-owner/planted-release-step" {
		t.Errorf("full = %q", got)
	}
	if got := storeAddress(testOwner, "planted-"); got != "https://raw.githubusercontent.com/planted-owner/planted-registry/main" {
		t.Errorf("store = %q", got)
	}

	state := testState()
	state.Prefix = "planted-"
	files, err := incidentFiles(state)
	if err != nil {
		t.Fatal(err)
	}
	step, err := incident.Parse([]byte(files[stepIncident+".yaml"]))
	if err != nil {
		t.Fatal(err)
	}
	if step.Action("planted-owner/planted-release-step") == nil || step.Action("planted-owner/release-step") != nil {
		t.Errorf("the build step incident does not name the prefixed project:\n%s", files[stepIncident+".yaml"])
	}

	// The report of a scan of the whole owner: the planted projects under
	// their prefix, and a real project that is not part of the results.
	type result struct {
		Project string `json:"project"`
		Verdict string `json:"verdict"`
	}
	var doc struct {
		Incidents []map[string]any `json:"incidents"`
	}
	for _, id := range []string{packageIncident, stepIncident} {
		results := []result{{"a-real-project", "POSSIBLE"}}
		for _, pr := range append(append([]plantedProject{}, projects...), supporting...) {
			want := pr.Package.Want
			if id == stepIncident {
				want = pr.Step.Want
			}
			results = append(results, result{"planted-" + pr.Name, want})
		}
		doc.Incidents = append(doc.Incidents, map[string]any{"incident": map[string]string{"id": id}, "results": results})
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := score(data, "planted-")
	if err != nil {
		t.Fatal(err)
	}
	if got := tally(rows); got.NotAsDesigned != 0 || got.WronglyFlagged != 0 || len(rows) != 2*(len(projects)+len(supporting)) {
		t.Errorf("%d rows, tally = %+v", len(rows), got)
	}
	if _, err := score(data, ""); err == nil {
		t.Error("without the prefix the planted projects are not in the report")
	}
}

// GitHub refuses a build step whose file is not YAML, and every build that
// uses it then fails before its first step. A line to print that holds a
// colon and a space is the easy way to write one.
func TestTheBuildStepIsYAML(t *testing.T) {
	for _, says := range []string{
		"release-step 2.3.0: nothing is released",
		"PLANTED: the hijacked copy of release-step ran in this job.",
	} {
		var action struct {
			Runs struct {
				Using string `yaml:"using"`
				Steps []struct {
					Shell string `yaml:"shell"`
					Run   string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"runs"`
		}
		if err := yaml.Unmarshal([]byte(stepAction(says)), &action); err != nil {
			t.Fatalf("%q: %v", says, err)
		}
		if action.Runs.Using != "composite" || len(action.Runs.Steps) != 1 || !strings.Contains(action.Runs.Steps[0].Run, says) {
			t.Errorf("%q: %+v", says, action)
		}
	}
}
