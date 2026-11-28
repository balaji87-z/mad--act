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
	"strings"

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
	// UnreadLockfiles are lockfiles of install programs the tool cannot
	// read yet (Bun).
	UnreadLockfiles []string
	Workflows       []*workflow.File
	// ScriptsOffConfig lists the settings files that switch install scripts
	// off for the project.
	ScriptsOffConfig []string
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

		switch {
		case name == "package.json":
			data, err := os.ReadFile(full)
			if err != nil {
				p.Problems = append(p.Problems, Problem{rel, err})
				return nil
			}
			m, err := manifest.Parse(data)
			if err != nil {
				p.Problems = append(p.Problems, Problem{rel, err})
				return nil
			}
			p.Manifests = append(p.Manifests, ManifestFile{Path: rel, Manifest: m})

		case lockfile.IsUnread(name):
			p.UnreadLockfiles = append(p.UnreadLockfiles, rel)

		case name == ".npmrc" || name == ".yarnrc.yml":
			if data, err := os.ReadFile(full); err == nil && switchesScriptsOff(name, data) {
				p.ScriptsOffConfig = append(p.ScriptsOffConfig, rel)
			}

		default:
			kind, ok := lockfile.KindOf(name)
			if !ok {
				return nil
			}
			data, err := os.ReadFile(full)
			if err != nil {
				p.Problems = append(p.Problems, Problem{rel, err})
				return nil
			}
			entries, err := lockfile.Parse(name, data)
			if err != nil {
				p.Problems = append(p.Problems, Problem{rel, err})
				return nil
			}
			p.Lockfiles = append(p.Lockfiles, Lockfile{Path: rel, Kind: kind, Entries: entries,
				Commands: lockfile.Commands(name, data)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	p.loadWorkflows()
	return p, nil
}

func (p *Project) loadWorkflows() {
	dir := filepath.Join(p.Root, ".github", "workflows")
	files, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, f := range files {
		ext := filepath.Ext(f.Name())
		if f.IsDir() || (ext != ".yml" && ext != ".yaml") {
			continue
		}
		rel := path.Join(".github", "workflows", f.Name())
		data, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			p.Problems = append(p.Problems, Problem{rel, err})
			continue
		}
		wf, err := workflow.Parse(rel, data)
		if err != nil {
			p.Problems = append(p.Problems, Problem{rel, err})
			continue
		}
		p.Workflows = append(p.Workflows, wf)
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
// from running: "ignore-scripts=true" in .npmrc (read by npm and pnpm) or
// "enableScripts: false" in .yarnrc.yml.
func switchesScriptsOff(name string, data []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		separator := "="
		want := [2]string{"ignore-scripts", "true"}
		if name == ".yarnrc.yml" {
			separator = ":"
			want = [2]string{"enableScripts", "false"}
		}
		key, value, ok := strings.Cut(line, separator)
		if ok && strings.TrimSpace(key) == want[0] && strings.Trim(strings.TrimSpace(value), `"'`) == want[1] {
			return true
		}
	}
	return false
}
