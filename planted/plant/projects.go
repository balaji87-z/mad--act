package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The two planted incidents.
const (
	packageIncident = "planted-fast-cache"
	stepIncident    = "planted-release-step"
)

// Truth is what really happened to a project in the planted attack. It is
// decided by how the project was planted, and checked against the logs of
// its builds.
type Truth string

const (
	// Ran: a build installed the poisoned version and ran its install
	// script, or ran the hijacked build step.
	Ran Truth = "ran"
	// Downloaded: a build fetched the poisoned version without running its
	// install script, or its install step failed part-way.
	Downloaded Truth = "downloaded"
	// Named: the project's files name the poisoned version, and no build
	// ever used them.
	Named Truth = "named"
	// Untouched: the poisoned code never reached the project.
	Untouched Truth = "untouched"
)

// expectation is the planted truth for one project and one incident, and
// the verdict the tool is designed to give for it.
type expectation struct {
	Truth Truth
	// What says in a few words what was planted.
	What string
	// Want is the verdict the tool should reach. Where that is weaker than
	// the truth, Limit says which known limit of the tool it shows.
	Want  string
	Limit string
	// Rebuilt is the verdict the tool should reach when the scan also
	// works out the package tree from the package store (--rebuild-tree),
	// where that differs from Want.
	Rebuilt string
}

// project is one planted project. Its files are in planted/projects/NAME:
// the folder "base" is the project before the attack, and "attack" and
// "fix" are laid over it during and after.
type plantedProject struct {
	Name    string
	Secrets []string
	// OnPush is set when a push to the main branch, or a pull request,
	// starts a build.
	OnPush bool
	// Rotated are the secrets that are replaced after the attack.
	Rotated []string
	// Dispatch names the workflow files started by hand in each phase, for
	// builds that no push causes.
	Dispatch map[Phase][]string
	// Tag is a tag pushed in each phase, for a workflow that runs on tags.
	Tag map[Phase]string
	// PullRequest sends the "attack" folder to a branch with a pull
	// request instead of to the main branch.
	PullRequest bool
	Package     expectation
	Step        expectation
}

var untouched = expectation{Truth: Untouched, Want: "CLEAR"}

var projects = []plantedProject{
	{
		Name:    "checkout-api",
		OnPush:  true,
		Secrets: []string{"AWS_DEPLOY_KEY", "STRIPE_API_KEY", "NPM_TOKEN", "SLACK_WEBHOOK"},
		Rotated: []string{"AWS_DEPLOY_KEY"},
		Package: expectation{Truth: Ran, Want: "CONFIRMED",
			What: "npm lockfile took 6.0.0 during the attack; two jobs installed it, one with three secrets; repaired afterwards and one secret replaced"},
		Step: untouched,
	},
	{
		Name:    "admin-portal",
		OnPush:  true,
		Secrets: []string{"DATABASE_URL", "SLACK_WEBHOOK"},
		Package: expectation{Truth: Downloaded, Want: "LISTED",
			What:  "Yarn lockfile took 6.0.0 during the attack; the install step of its build failed part-way",
			Limit: "a failed install step does not show whether the install script ran"},
		Step: untouched,
	},
	{
		Name:    "data-pipeline",
		OnPush:  true,
		Secrets: []string{"WAREHOUSE_PASSWORD"},
		Package: expectation{Truth: Downloaded, Want: "CONFIRMED",
			What: "pnpm lockfile took 6.0.0 during the attack; its build installed it with install scripts switched off"},
		Step: untouched,
	},
	{
		Name:    "locked-down",
		Secrets: []string{"VAULT_TOKEN"},
		Package: expectation{Truth: Named, Want: "LISTED",
			What: "npm lockfile took 6.0.0 during the attack; the project has never been built"},
		Step: untouched,
	},
	{
		Name:     "mobile-backend",
		OnPush:   true,
		Secrets:  []string{"PUSH_KEY"},
		Rotated:  []string{"PUSH_KEY"},
		Dispatch: map[Phase][]string{During: {"ci.yml"}},
		Package: expectation{Truth: Ran, Want: "CONFIRMED",
			What: "no lockfile, and its own version rule accepts 6.0.0; a build installed it during the attack and printed what it had installed"},
		Step: untouched,
	},
	{
		Name:     "hidden-dep",
		OnPush:   true,
		Secrets:  []string{"SEARCH_API_KEY"},
		Dispatch: map[Phase][]string{During: {"ci.yml"}},
		Package: expectation{Truth: Ran, Want: "CONFIRMED",
			What: "no lockfile, and it does not ask for the package itself: web-kit-planted brought 6.0.0 in during the attack, and the build printed what it had installed"},
		Step: untouched,
	},
	{
		Name:     "tools-image",
		Secrets:  []string{"REGISTRY_PASSWORD"},
		Dispatch: map[Phase][]string{Before: {"image.yml"}, During: {"image.yml"}},
		Package: expectation{Truth: Ran, Want: "CONFIRMED",
			What: "a build ran \"npm install -g fast-cache-planted\" during the attack and printed the packages of the machine"},
		Step: untouched,
	},
	{
		Name:     "late-image",
		Secrets:  []string{"REGISTRY_PASSWORD"},
		Dispatch: map[Phase][]string{Before: {"image.yml"}, After: {"image.yml"}},
		Package: expectation{Truth: Untouched, Want: "CLEAR",
			What: "the same build command as tools-image, but its builds ran before the attack began and after it ended"},
		Step: untouched,
	},
	{
		Name: "docs-site",
		Package: expectation{Truth: Untouched, Want: "UNKNOWN", Rebuilt: "CLEAR",
			What:  "no lockfile and no builds; it does not use the package",
			Limit: "without a lockfile the tool cannot rule the package out, unless it works out the package tree"},
		Step: untouched,
	},
	{
		Name: "legacy-widget",
		Package: expectation{Truth: Untouched, Want: "UNKNOWN", Rebuilt: "CLEAR",
			What:  "no lockfile and no builds; its own version rule keeps to 4.x",
			Limit: "without a lockfile the tool cannot rule the package out, unless it works out the package tree"},
		Step: untouched,
	},
	{
		Name:     "near-miss",
		OnPush:   true,
		Secrets:  []string{"API_KEY"},
		Dispatch: map[Phase][]string{During: {"ci.yml"}},
		Package: expectation{Truth: Untouched, Want: "CLEAR",
			What: "npm lockfile pins 4.5.4; built during the attack"},
		Step: untouched,
	},
	{
		Name:     "monorepo",
		OnPush:   true,
		Secrets:  []string{"MONOREPO_TOKEN"},
		Dispatch: map[Phase][]string{During: {"ci.yml"}},
		Package: expectation{Truth: Untouched, Want: "CLEAR",
			What: "a workspace asks for a range that accepts 6.0.0, but the lockfile at the top pins 5.2.0; built during the attack"},
		Step: untouched,
	},
	{
		Name:     "python-service",
		OnPush:   true,
		Secrets:  []string{"PYPI_TOKEN"},
		Dispatch: map[Phase][]string{During: {"ci.yml"}},
		Package: expectation{Truth: Untouched, Want: "CLEAR",
			What: "does not use npm packages; built during the attack"},
		Step: untouched,
	},
	{
		Name:        "pr-preview",
		OnPush:      true,
		Secrets:     []string{"PREVIEW_TOKEN"},
		PullRequest: true,
		Package: expectation{Truth: Ran, Want: "CONFIRMED",
			What: "the main branch stayed on 5.2.0; a pull request took 6.0.0 and its build installed it"},
		Step: untouched,
	},
	{
		Name:    "release-tools",
		Secrets: []string{"LINT_TOKEN", "RELEASE_TOKEN", "SIGNING_KEY"},
		Rotated: []string{"RELEASE_TOKEN"},
		Tag:     map[Phase]string{Before: "v1.0.0", During: "v1.1.0", After: "v1.1.1"},
		Package: untouched,
		Step: expectation{Truth: Ran, Want: "CONFIRMED",
			What: "uses release-step by the label v2; released while the label pointed at the hijacked copy, and again after it was moved back"},
	},
	{
		Name:    "infra-scripts",
		OnPush:  true,
		Secrets: []string{"INFRA_RELEASE_TOKEN"},
		Package: untouched,
		Step: expectation{Truth: Ran, Want: "CONFIRMED",
			What: "pinned release-step to a commit ID during the attack, which was the hijacked copy, and built it"},
	},
	{
		Name:     "careful-app",
		Secrets:  []string{"CAREFUL_RELEASE_TOKEN"},
		Dispatch: map[Phase][]string{Before: {"release.yml"}, During: {"release.yml"}},
		Package:  untouched,
		Step: expectation{Truth: Untouched, Want: "CLEAR",
			What: "pinned release-step to a commit ID before the attack; built during it"},
	},
}

// supporting are the two projects the planted ones depend on. The scan
// reads them like any other project of the organisation.
var supporting = []plantedProject{
	{Name: storeRepo, Package: untouched, Step: untouched},
	{Name: stepRepo, Package: untouched, Step: untouched},
}

const (
	storeRepo = "registry"
	stepRepo  = "release-step"
)

// overlays are the folders of a project, in the order they are laid over
// each other, with the phase each belongs to.
var overlays = []struct {
	Folder string
	Phase  Phase
}{{"base", Before}, {"attack", During}, {"fix", After}}

// values are what the placeholders in the files of a project stand for.
type values struct {
	Step       string // the build step as a workflow names it: owner/project
	Registry   string // the address of the package store, without a trailing slash
	GoodCommit string
	BadCommit  string
}

// replace fills in the placeholders. It is an error for a file to use one
// that has no value yet.
func (v values) replace(text string) (string, error) {
	for _, pair := range [][2]string{
		{"__STEP__", v.Step},
		{"__REGISTRY__", v.Registry},
		{"__GOOD_COMMIT__", v.GoodCommit},
		{"__BAD_COMMIT__", v.BadCommit},
	} {
		if !strings.Contains(text, pair[0]) {
			continue
		}
		if pair[1] == "" {
			return "", fmt.Errorf("%s has no value yet", pair[0])
		}
		text = strings.ReplaceAll(text, pair[0], pair[1])
	}
	return text, nil
}

// storeAddress is where the package store is served from. The prefix is
// put before the name of every planted project, for an owner that also
// holds real projects.
func storeAddress(owner, prefix string) string {
	return "https://raw.githubusercontent.com/" + owner + "/" + prefix + storeRepo + "/main"
}

// hasOverlay reports whether a project has files for a phase.
func hasOverlay(source, name string, phase Phase) bool {
	for _, o := range overlays {
		if o.Phase == phase {
			_, err := os.Stat(filepath.Join(source, name, o.Folder))
			return err == nil
		}
	}
	return false
}

// render writes the files a project gains in one phase into dir, with the
// placeholders filled in. Files from earlier phases are left as they are.
func render(source, name string, phase Phase, v values, dir string) error {
	for _, o := range overlays {
		if o.Phase != phase {
			continue
		}
		root := filepath.Join(source, name, o.Folder)
		return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			text, err := v.replace(string(data))
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			target := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.WriteFile(target, []byte(text), 0o644)
		})
	}
	return fmt.Errorf("no such phase %q", phase)
}

// renderUpTo writes a project as it is at the end of a phase.
func renderUpTo(source, name string, phase Phase, v values, dir string) error {
	for _, o := range overlays {
		if hasOverlay(source, name, o.Phase) {
			if err := render(source, name, o.Phase, v, dir); err != nil {
				return err
			}
		}
		if o.Phase == phase {
			break
		}
	}
	return nil
}
