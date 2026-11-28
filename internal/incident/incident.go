// Package incident reads incident files: one small YAML file per attack that
// names the poisoned packages or build steps, when they were available, and
// the traces the malware leaves behind.
package incident

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"gopkg.in/yaml.v3"
)

const (
	StartsFromInstallScript = "install-script"
	StartsFromPackageCode   = "package-code"
	StartsFromBoth          = "both"

	// TargetBuildSecrets is malware that steals from the machine that installs it.
	TargetBuildSecrets = "build-secrets"
	// TargetBrowser is malware that only acts in the browser of people using a
	// site built with the package. Build secrets are not at risk.
	TargetBrowser = "browser"
)

type Incident struct {
	ID         string    `yaml:"id" json:"id"`
	Title      string    `yaml:"title" json:"title"`
	Summary    string    `yaml:"summary" json:"summary,omitempty"`
	Target     string    `yaml:"target" json:"target,omitempty"`
	Incomplete string    `yaml:"incomplete" json:"incomplete,omitempty"`
	Packages   []Package `yaml:"packages" json:"packages,omitempty"`
	Actions    []Action  `yaml:"actions" json:"actions,omitempty"`
	Traces     Traces    `yaml:"traces" json:"traces"`
	References []string  `yaml:"references" json:"references"`
}

// Window is the time a poisoned version could be downloaded. Either end may be
// unknown.
type Window struct {
	Start *time.Time `yaml:"start" json:"start,omitempty"`
	End   *time.Time `yaml:"end" json:"end,omitempty"`
}

type Package struct {
	Ecosystem  string   `yaml:"ecosystem" json:"ecosystem"`
	Name       string   `yaml:"name" json:"name"`
	Versions   []string `yaml:"versions" json:"versions"`
	Window     Window   `yaml:"window" json:"window"`
	StartsFrom string   `yaml:"starts_from" json:"starts_from,omitempty"`
}

// Action is a hijacked GitHub Actions build step.
type Action struct {
	Name    string   `yaml:"name" json:"name"`
	Commits []string `yaml:"commits" json:"commits,omitempty"`
	Tags    []string `yaml:"tags" json:"tags,omitempty"`
	// AllTags means every label of the action must be treated as moved to bad
	// code, because no complete list of the moved labels exists.
	AllTags bool   `yaml:"all_tags" json:"all_tags,omitempty"`
	Window  Window `yaml:"window" json:"window"`
}

type Traces struct {
	Files   []string `yaml:"files" json:"files,omitempty"`
	Domains []string `yaml:"domains" json:"domains,omitempty"`
	Strings []string `yaml:"strings" json:"strings,omitempty"`
}

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	actionPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?$`)
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Parse reads one incident file. Unknown fields are an error, so a misspelt
// field cannot silently drop part of an incident.
func Parse(data []byte) (*Incident, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var inc Incident
	if err := dec.Decode(&inc); err != nil {
		return nil, err
	}
	if err := inc.Validate(); err != nil {
		return nil, err
	}
	return &inc, nil
}

func (inc *Incident) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if !idPattern.MatchString(inc.ID) {
		add("id %q must be lower-case letters, digits and dashes", inc.ID)
	}
	if strings.TrimSpace(inc.Title) == "" {
		add("title is missing")
	}
	switch inc.Target {
	case "", TargetBuildSecrets, TargetBrowser:
	default:
		add("target %q must be %q or %q", inc.Target, TargetBuildSecrets, TargetBrowser)
	}
	if len(inc.Packages) == 0 && len(inc.Actions) == 0 {
		add("an incident needs at least one package or action")
	}
	if len(inc.References) == 0 {
		add("references is empty: every incident needs a public source")
	}
	for _, ref := range inc.References {
		if !strings.HasPrefix(ref, "https://") {
			add("reference %q must be an https link", ref)
		}
	}

	for i, p := range inc.Packages {
		where := fmt.Sprintf("packages[%d] (%s)", i, p.Name)
		if p.Ecosystem != "npm" {
			add("%s: ecosystem %q is not supported yet, only npm", where, p.Ecosystem)
		}
		if strings.TrimSpace(p.Name) == "" {
			add("%s: name is missing", where)
		}
		if len(p.Versions) == 0 {
			add("%s: versions is empty", where)
		}
		for _, v := range p.Versions {
			if _, err := semver.StrictNewVersion(v); err != nil {
				add("%s: %q is not an exact version", where, v)
			}
		}
		switch p.StartsFrom {
		case "", StartsFromInstallScript, StartsFromPackageCode, StartsFromBoth:
		default:
			add("%s: starts_from %q must be %q, %q or %q", where, p.StartsFrom,
				StartsFromInstallScript, StartsFromPackageCode, StartsFromBoth)
		}
		if err := p.Window.validate(); err != nil {
			add("%s: %v", where, err)
		}
	}

	for i, a := range inc.Actions {
		where := fmt.Sprintf("actions[%d] (%s)", i, a.Name)
		if !actionPattern.MatchString(a.Name) {
			add("%s: name must look like owner/repo", where)
		}
		if len(a.Commits) == 0 && len(a.Tags) == 0 && !a.AllTags {
			add("%s: needs commits, tags or all_tags", where)
		}
		for _, c := range a.Commits {
			if !commitPattern.MatchString(c) {
				add("%s: commit %q must be a full 40-character commit ID", where, c)
			}
		}
		if err := a.Window.validate(); err != nil {
			add("%s: %v", where, err)
		}
	}
	return errors.Join(errs...)
}

func (w Window) validate() error {
	if w.Start != nil && w.End != nil && !w.End.After(*w.Start) {
		return errors.New("window end must be after its start")
	}
	return nil
}

// BadVersions returns the poisoned versions of a package, or nil when the
// incident does not name it. A package may appear in several entries, each
// with its own time window.
func (inc *Incident) BadVersions(name string) []string {
	var versions []string
	for _, p := range inc.Packages {
		if p.Name == name {
			versions = append(versions, p.Versions...)
		}
	}
	return versions
}

// IsBad reports whether name at version is one of the poisoned versions.
func (inc *Incident) IsBad(name, version string) bool {
	for i := range inc.Packages {
		if inc.Packages[i].Name == name && inc.Packages[i].Has(version) {
			return true
		}
	}
	return false
}

// PackageNames returns the distinct package names in the incident, in file
// order.
func (inc *Incident) PackageNames() []string {
	var names []string
	seen := map[string]bool{}
	for _, p := range inc.Packages {
		if !seen[p.Name] {
			seen[p.Name] = true
			names = append(names, p.Name)
		}
	}
	return names
}

func (p *Package) Has(version string) bool {
	version = strings.TrimPrefix(version, "v")
	for _, v := range p.Versions {
		if strings.TrimPrefix(v, "v") == version {
			return true
		}
	}
	return false
}

// Action returns the incident's entry for a build step such as
// "owner/repo" or "owner/repo/path", or nil. Names are compared without
// regard to case, as GitHub does.
func (inc *Incident) Action(name string) *Action {
	name = strings.ToLower(name)
	for i := range inc.Actions {
		bad := strings.ToLower(inc.Actions[i].Name)
		if name == bad || strings.HasPrefix(name, bad+"/") {
			return &inc.Actions[i]
		}
	}
	return nil
}

func (a *Action) HasCommit(commit string) bool {
	commit = strings.ToLower(commit)
	for _, c := range a.Commits {
		if c == commit {
			return true
		}
	}
	return false
}

// TagMoved reports whether a label such as "v45" pointed at bad code during
// the attack.
func (a *Action) TagMoved(tag string) bool {
	if a.AllTags {
		return true
	}
	for _, t := range a.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// RunsOnInstallOnly reports whether every poisoned package in the incident
// starts from an install script, so a build with install scripts switched off
// did not run the malware.
func (inc *Incident) RunsOnInstallOnly() bool {
	if len(inc.Packages) == 0 {
		return false
	}
	for _, p := range inc.Packages {
		if p.StartsFrom != StartsFromInstallScript {
			return false
		}
	}
	return true
}

func LoadFile(path string) (*Incident, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	inc, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return inc, nil
}

// LoadPath reads one incident file, or every .yaml file in a directory.
func LoadPath(path string) ([]*Incident, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		inc, err := LoadFile(path)
		if err != nil {
			return nil, err
		}
		return []*Incident{inc}, nil
	}
	return LoadFS(os.DirFS(path), ".")
}

// LoadFS reads every .yaml file in dir, sorted by incident ID.
func LoadFS(fsys fs.FS, dir string) ([]*Incident, error) {
	names, err := fs.Glob(fsys, filepath.ToSlash(filepath.Join(dir, "*.yaml")))
	if err != nil {
		return nil, err
	}
	var incidents []*Incident
	seen := map[string]string{}
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		inc, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if other, dup := seen[inc.ID]; dup {
			return nil, fmt.Errorf("%s and %s both use the id %q", other, name, inc.ID)
		}
		seen[inc.ID] = name
		incidents = append(incidents, inc)
	}
	sort.Slice(incidents, func(i, j int) bool { return incidents[i].ID < incidents[j].ID })
	return incidents, nil
}
