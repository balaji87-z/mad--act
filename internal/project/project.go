// Package project reads one project from a folder on disk: its package.json
// files, lockfiles, GitHub Actions workflows, and, for git checkouts, the
// past versions of its lockfiles.
package project

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/manifest"
	"github.com/balaji87-z/mad-act/internal/workflow"
)

type Project struct {
	Name  string
	Root  string
	IsGit bool

	Manifests []ManifestFile
	Lockfiles []Lockfile
	// UnreadLockfiles are lockfiles the tool cannot read (the binary
	// lockfile of older versions of Bun).
	UnreadLockfiles []string
	Workflows       []*workflow.File
	// ScriptsOffConfig lists the settings files that switch install scripts
	// off for the project.
	ScriptsOffConfig []string
	// Builds is what pnpm's settings files (pnpm-workspace.yaml, .npmrc)
	// say about install scripts, by the folder they are in. What a
	// package.json says is in its Manifest.
	Builds map[string]manifest.Builds
	// Problems lists files that exist but could not be read.
	Problems []Problem
}

// Paths inside a project always use forward slashes and are relative to its
// root.

type ManifestFile struct {
	Path     string
	Manifest *manifest.Manifest
}

type Lockfile struct {
	Path    string
	Kind    lockfile.Kind
	Entries []lockfile.Entry
	// Commands are the command names its packages provide, where the
	// lockfile format records them.
	Commands []string
}

type Problem struct {
	Path string
	Err  error
}

// Find turns the paths given on the command line into project folders. A
// path that is itself a project counts as one; any other folder is searched
// one level down, so a folder of checkouts stands in for an organisation.
func Find(paths []string) ([]string, error) {
	var roots []string
	seen := map[string]bool{}
	add := func(root string) {
		if !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%s is not a folder", p)
		}
		if isProject(abs) {
			add(abs)
			continue
		}
		children, err := os.ReadDir(abs)
		if err != nil {
			return nil, err
		}
		found := false
		for _, child := range children {
			if !child.IsDir() || strings.HasPrefix(child.Name(), ".") {
				continue
			}
			if dir := filepath.Join(abs, child.Name()); isProject(dir) {
				add(dir)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("no projects found in %s", p)
		}
	}
	return roots, nil
}

func isProject(dir string) bool {
	for _, marker := range []string{".git", "package.json", filepath.Join(".github", "workflows")} {
		if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
			return true
		}
	}
	return false
}

// Load reads the project in root as it is on disk now.
func Load(root string) (*Project, error) {
	p := &Project{Name: filepath.Base(root), Root: root}
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		p.IsGit = true
	}

	err := filepath.WalkDir(root, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			if full == root {
				return err
			}
			return nil
		}
		rel, _ := filepath.Rel(root, full)
		rel = filepath.ToSlash(rel)
		name := d.Name()

		if d.IsDir() {
			if full == root {
				return nil
			}
			// Installed packages are not the project's own files, and hidden
			// folders hold tool state. Workflows are read separately below.
			if name == "node_modules" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}

		if kindOf(name) != otherFile {
			p.add(rel, func() ([]byte, error) { return os.ReadFile(full) }, nil)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	p.loadWorkflows()
	return p, nil
}

// fileKind says what the tool does with a file, going by its name.
type fileKind int

const (
	otherFile fileKind = iota
	manifestFile
	unreadLockfile
	settingsFile
	lockfileFile
)

func kindOf(name string) fileKind {
	switch {
	case name == "package.json":
		return manifestFile
	case lockfile.IsUnread(name):
		return unreadLockfile
	case name == ".npmrc" || name == ".yarnrc.yml" || name == "pnpm-workspace.yaml" || name == "bunfig.toml":
		return settingsFile
	}
	if _, ok := lockfile.KindOf(name); ok {
		return lockfileFile
	}
	return otherFile
}

// parsedLockfile is what the tool keeps of one lockfile's content.
type parsedLockfile struct {
	entries  []lockfile.Entry
	commands []string
	err      error
}

// add takes one file of the project into account, at its path inside the
// project. parse reads a lockfile; nil means lockfile.Parse, and a caller
// that sees the same content many times passes one that remembers.
func (p *Project) add(rel string, read func() ([]byte, error), parse func(data []byte) parsedLockfile) {
	name := path.Base(rel)
	kind := kindOf(name)
	if kind == unreadLockfile {
		p.UnreadLockfiles = append(p.UnreadLockfiles, rel)
		return
	}
	data, err := read()
	if err != nil {
		// A settings file that cannot be read is treated as not there.
		if kind != settingsFile {
			p.Problems = append(p.Problems, Problem{rel, err})
		}
		return
	}
	switch kind {
	case manifestFile:
		m, err := manifest.Parse(data)
		if err != nil {
			p.Problems = append(p.Problems, Problem{rel, err})
			return
		}
		p.Manifests = append(p.Manifests, ManifestFile{Path: rel, Manifest: m})
	case settingsFile:
		if switchesScriptsOff(name, data) {
			p.ScriptsOffConfig = append(p.ScriptsOffConfig, rel)
		}
		if builds, ok := buildSettings(name, data); ok {
			if p.Builds == nil {
				p.Builds = map[string]manifest.Builds{}
			}
			b := p.Builds[path.Dir(rel)]
			b.Add(builds)
			p.Builds[path.Dir(rel)] = b
		}
	case lockfileFile:
		if parse == nil {
			parse = func(data []byte) parsedLockfile { return parseLockfile(name, data) }
		}
		parsed := parse(data)
		if parsed.err != nil {
			p.Problems = append(p.Problems, Problem{rel, parsed.err})
			return
		}
		kind, _ := lockfile.KindOf(name)
		p.Lockfiles = append(p.Lockfiles, Lockfile{Path: rel, Kind: kind, Entries: parsed.entries, Commands: parsed.commands})
	}
}

func parseLockfile(name string, data []byte) parsedLockfile {
	entries, err := lockfile.Parse(name, data)
	if err != nil {
		return parsedLockfile{err: err}
	}
	return parsedLockfile{entries: entries, commands: lockfile.Commands(name, data)}
}

// addWorkflow takes one workflow file into account.
func (p *Project) addWorkflow(rel string, data []byte, err error) {
	if err != nil {
		p.Problems = append(p.Problems, Problem{rel, err})
		return
	}
	wf, err := workflow.Parse(rel, data)
	if err != nil {
		p.Problems = append(p.Problems, Problem{rel, err})
		return
	}
	p.Workflows = append(p.Workflows, wf)
}

// isWorkflow reports whether a path inside a project is a workflow file.
func isWorkflow(rel string) bool {
	ext := path.Ext(rel)
	return path.Dir(rel) == ".github/workflows" && (ext == ".yml" || ext == ".yaml")
}

// Workflow returns the workflow file at a path inside the project, or nil.
func (p *Project) Workflow(rel string) *workflow.File {
	for _, wf := range p.Workflows {
		if wf.Path == rel {
			return wf
		}
	}
	return nil
}

func (p *Project) loadWorkflows() {
	dir := filepath.Join(p.Root, ".github", "workflows")
	files, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, f := range files {
		rel := path.Join(".github", "workflows", f.Name())
		if f.IsDir() || !isWorkflow(rel) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, f.Name()))
		p.addWorkflow(rel, data, err)
	}
	sort.Slice(p.Workflows, func(i, j int) bool { return p.Workflows[i].Path < p.Workflows[j].Path })
}

// LockfileFor returns the lockfile that governs a package.json: the nearest
// one in the same folder or a folder above it, as in a workspace where the
// lockfile sits at the top. It reports false when there is none, or when the
// nearest one is of a kind the tool cannot read.
func (p *Project) LockfileFor(manifestPath string) (string, bool) {
	lf, readable := p.nearestLockfile(manifestPath)
	if !readable {
		return "", false
	}
	return lf, true
}

// UnreadLockfileFor returns the governing lockfile when it is of a kind the
// tool cannot read.
func (p *Project) UnreadLockfileFor(manifestPath string) (string, bool) {
	lf, readable := p.nearestLockfile(manifestPath)
	if readable || lf == "" {
		return "", false
	}
	return lf, true
}

func (p *Project) nearestLockfile(manifestPath string) (lockfilePath string, readable bool) {
	dir := path.Dir(manifestPath)
	for {
		for _, lf := range p.Lockfiles {
			if path.Dir(lf.Path) == dir {
				return lf.Path, true
			}
		}
		for _, lf := range p.UnreadLockfiles {
			if path.Dir(lf) == dir {
				return lf, false
			}
		}
		if dir == "." || dir == "/" {
			return "", false
		}
		dir = path.Dir(dir)
	}
}

// HasLockfile reports whether the project has a lockfile at the path.
func (p *Project) HasLockfile(rel string) bool {
	for _, lf := range p.Lockfiles {
		if lf.Path == rel {
			return true
		}
	}
	return false
}

// Locks reports whether any lockfile in the project names the package, at
// any version.
func (p *Project) Locks(name string) bool {
	for _, lf := range p.Lockfiles {
		i := sort.Search(len(lf.Entries), func(i int) bool { return lf.Entries[i].Name >= name })
		if i < len(lf.Entries) && lf.Entries[i].Name == name {
			return true
		}
	}
	return false
}

// Provides reports whether a package in any lockfile provides the command,
// so that "npx command" runs the installed copy and downloads nothing.
func (p *Project) Provides(command string) bool {
	for _, lf := range p.Lockfiles {
		i := sort.SearchStrings(lf.Commands, command)
		if i < len(lf.Commands) && lf.Commands[i] == command {
			return true
		}
	}
	return false
}

// switchesScriptsOff reports whether a settings file stops install scripts
// from running: "ignore-scripts=true" in .npmrc (read by npm and pnpm),
// "enableScripts: false" in .yarnrc.yml, "ignoreScripts: true" in
// pnpm-workspace.yaml, or "ignoreScripts = true" in bunfig.toml.
func switchesScriptsOff(name string, data []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		separator := "="
		want := [2]string{"ignore-scripts", "true"}
		switch name {
		case ".yarnrc.yml":
			separator = ":"
			want = [2]string{"enableScripts", "false"}
		case "pnpm-workspace.yaml":
			separator = ":"
			want = [2]string{"ignoreScripts", "true"}
		case "bunfig.toml":
			want = [2]string{"ignoreScripts", "true"}
		}
		key, value, ok := strings.Cut(line, separator)
		if ok && strings.TrimSpace(key) == want[0] && strings.Trim(strings.TrimSpace(value), `"'`) == want[1] {
			return true
		}
	}
	return false
}

// buildSettings reads what a settings file says about which packages pnpm
// lets run their install scripts. A file that cannot be read, or says
// nothing about it, reports false.
func buildSettings(name string, data []byte) (manifest.Builds, bool) {
	switch name {
	case "pnpm-workspace.yaml":
		var settings map[string]any
		if err := yaml.Unmarshal(data, &settings); err != nil {
			// What it allows is not known, so nothing is taken as held.
			return manifest.Builds{All: true}, true
		}
		return manifest.BuildsFrom(settings), true
	case ".npmrc":
		// The same settings can be written here in another spelling. They
		// are rare in this file, so any of them is taken as allowing all.
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			key, _, _ := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
			key = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "_", "-"))
			if strings.Contains(key, "allow-all-builds") || strings.Contains(key, "built-dependencies") || strings.Contains(key, "allow-builds") {
				return manifest.Builds{All: true}, true
			}
		}
	}
	return manifest.Builds{}, false
}

// HoldsScripts reports whether the install program would have left the
// install script of a package unrun when installing from the lockfile at
// the path, and names the program. pnpm from version 10 runs the install
// scripts only of the packages a project allows. The version is taken from
// "packageManager" in the package.json beside the lockfile; where that does
// not name pnpm 10 or later, the answer is no.
func (p *Project) HoldsScripts(lockfilePath, pkg string) (by string, held bool) {
	kind, _ := lockfile.KindOf(lockfilePath)
	if kind != lockfile.PNPM {
		return "", false
	}
	dir := path.Dir(lockfilePath)
	var mf *manifest.Manifest
	for _, m := range p.Manifests {
		if path.Dir(m.Path) == dir {
			mf = m.Manifest
		}
	}
	if mf == nil {
		return "", false
	}
	major, ok := pnpmMajor(mf.PackageManager)
	if !ok || major < 10 {
		return "", false
	}
	builds := mf.Builds
	builds.Add(p.Builds[dir])
	if builds.Allows(pkg) {
		return "", false
	}
	return "pnpm " + strconv.Itoa(major), true
}

// pnpmMajor reads the major version out of "pnpm@10.4.1+sha512...".
func pnpmMajor(packageManager string) (int, bool) {
	version, ok := strings.CutPrefix(strings.TrimSpace(packageManager), "pnpm@")
	if !ok {
		return 0, false
	}
	first, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(first)
	return major, err == nil
}

// Drift is a rule of a package.json that its lockfile does not answer: the
// lockfile names no version of the package that the rule accepts. An
// install that keeps to the lockfile ("npm ci") stops there; "npm install"
// chooses a version afresh, and with it whatever that version asks for.
type Drift struct {
	Rule manifest.Rule
	// Locked are the versions of the package the lockfile does name.
	Locked []string
}

// OutOfStep lists the rules of a package.json that the lockfile governing
// it does not answer, and names that lockfile. Rules that the registry does
// not answer with a version number are left out, and so are the ones a
// lockfile can rightly differ from: the project's own packages, packages it
// forces a version on, and optional and peer packages.
func (p *Project) OutOfStep(mf ManifestFile) (lockfilePath string, drifts []Drift) {
	lockfilePath, ok := p.LockfileFor(mf.Path)
	if !ok {
		return "", nil
	}
	var entries []lockfile.Entry
	for _, lf := range p.Lockfiles {
		if lf.Path == lockfilePath {
			entries = lf.Entries
		}
	}
	own := map[string]bool{}
	var top *manifest.Manifest
	for _, m := range p.Manifests {
		own[m.Manifest.Name] = true
		if path.Dir(m.Path) == path.Dir(lockfilePath) {
			top = m.Manifest
		}
	}
	for _, rule := range mf.Manifest.Rules {
		if rule.Group != "dependencies" && rule.Group != "devDependencies" {
			continue
		}
		if rule.Name != rule.Package || own[rule.Package] || !manifest.FromRegistry(rule.Spec) {
			continue
		}
		if mf.Manifest.Overridden(rule.Package) || (top != nil && top.Overridden(rule.Package)) {
			continue
		}
		var locked []string
		fits := false
		i := sort.Search(len(entries), func(i int) bool { return entries[i].Name >= rule.Package })
		for ; i < len(entries) && entries[i].Name == rule.Package; i++ {
			v := entries[i].Version
			if manifest.Allows(rule.Spec, v) != manifest.No {
				fits = true
				break
			}
			if len(locked) == 0 || locked[len(locked)-1] != v {
				locked = append(locked, v)
			}
		}
		if !fits {
			drifts = append(drifts, Drift{Rule: rule, Locked: locked})
		}
	}
	return lockfilePath, drifts
}
