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
	// TargetUnknown is for incidents whose source does not say what the
	// malware does, as with records taken from a public feed. Build secrets
	// are treated as at risk.
	TargetUnknown = "unknown"

	// placeholder is the version npm publishes in place of a package it has
	// removed. It holds no code.
	placeholder = "0.0.1-security"
)

type Incident struct {
	ID         string `yaml:"id" json:"id"`
	Title      string `yaml:"title" json:"title"`
	Summary    string `yaml:"summary,omitempty" json:"summary,omitempty"`
	Target     string `yaml:"target,omitempty" json:"target,omitempty"`
	Incomplete string `yaml:"incomplete,omitempty" json:"incomplete,omitempty"`
	// Reported is when the attack was made public: the moment a team could
	// first have known to act. The time-to-safe measurement starts there.
	Reported   *time.Time `yaml:"reported,omitempty" json:"reported,omitempty"`
	Packages   []Package  `yaml:"packages,omitempty" json:"packages,omitempty"`
	Actions    []Action   `yaml:"actions,omitempty" json:"actions,omitempty"`
	Traces     Traces     `yaml:"traces,omitempty" json:"traces"`
	References []string   `yaml:"references" json:"references"`
}

// Window is the time a poisoned version could be downloaded. Either end may be
// unknown.
type Window struct {
	Start *time.Time `yaml:"start,omitempty" json:"start,omitempty"`
	End   *time.Time `yaml:"end,omitempty" json:"end,omitempty"`
}

type Package struct {
	Ecosystem string   `yaml:"ecosystem" json:"ecosystem"`
	Name      string   `yaml:"name" json:"name"`
	Versions  []string `yaml:"versions,omitempty,flow" json:"versions,omitempty"`
	// AllVersions means the whole package is malicious, as with a package
	// published under a look-alike name. Versions then lists the ones the
	// source names, and may be empty.
	AllVersions bool `yaml:"all_versions,omitempty" json:"all_versions,omitempty"`
	// Ranges are runs of poisoned versions, for sources that give the two
	// ends of a run instead of a list.
	Ranges     []Range `yaml:"ranges,omitempty" json:"ranges,omitempty"`
	Window     Window  `yaml:"window,omitempty" json:"window"`
	StartsFrom string  `yaml:"starts_from,omitempty" json:"starts_from,omitempty"`
}

// Range is a run of poisoned versions. It ends either just before a version
// (Before, the first clean one) or at a version (Through, the last poisoned
// one); with neither, it has no end.
type Range struct {
	// From is the first poisoned version. Empty means the first version of
	// the package.
	From    string `yaml:"from,omitempty" json:"from,omitempty"`
	Before  string `yaml:"before,omitempty" json:"before,omitempty"`
	Through string `yaml:"through,omitempty" json:"through,omitempty"`
}

// Action is a hijacked GitHub Actions build step.
type Action struct {
	Name    string   `yaml:"name" json:"name"`
	Commits []string `yaml:"commits,omitempty,flow" json:"commits,omitempty"`
	Tags    []string `yaml:"tags,omitempty,flow" json:"tags,omitempty"`
	// AllTags means every label of the action must be treated as moved to bad
	// code, because no complete list of the moved labels exists.
	AllTags bool   `yaml:"all_tags,omitempty" json:"all_tags,omitempty"`
	Window  Window `yaml:"window,omitempty" json:"window"`
}

type Traces struct {
	Files   []string `yaml:"files,omitempty,flow" json:"files,omitempty"`
	Domains []string `yaml:"domains,omitempty,flow" json:"domains,omitempty"`
	Strings []string `yaml:"strings,omitempty,flow" json:"strings,omitempty"`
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
	case "", TargetBuildSecrets, TargetBrowser, TargetUnknown:
	default:
		add("target %q must be %q, %q or %q", inc.Target, TargetBuildSecrets, TargetBrowser, TargetUnknown)
	}
	if len(inc.Packages) == 0 && len(inc.Actions) == 0 {
		add("an incident needs at least one package or action")
	}
	if span := inc.Span(); inc.Reported != nil && span.Start != nil && inc.Reported.Before(*span.Start) {
		add("reported is before the attack began")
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
		if len(p.Versions) == 0 && len(p.Ranges) == 0 && !p.AllVersions {
			add("%s: needs versions, ranges or all_versions", where)
		}
		for _, r := range p.Ranges {
			for _, end := range []string{r.From, r.Before, r.Through} {
				if _, err := semver.StrictNewVersion(end); end != "" && err != nil {
					add("%s: range end %q is not an exact version", where, end)
				}
			}
			switch {
			case r == Range{}:
				add("%s: a range needs from, before or through; use all_versions for the whole package", where)
			case r.Before != "" && r.Through != "":
				add("%s: a range ends at before or at through, not both", where)
			}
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

// Holds reports whether a moment is inside the window. An end that is not
// known is taken as not yet reached.
func (w Window) Holds(t time.Time) bool {
	return (w.Start == nil || !t.Before(*w.Start)) && (w.End == nil || !t.After(*w.End))
}

// widen returns the window that covers both w and other.
func (w Window) widen(other Window, first bool) Window {
	if first {
		return other
	}
	if w.Start != nil && (other.Start == nil || other.Start.Before(*w.Start)) {
		w.Start = other.Start
	}
	if w.End != nil && (other.End == nil || other.End.After(*w.End)) {
		w.End = other.End
	}
	return w
}

// Span returns the window that covers every package and build step of the
// incident: from the earliest start to the latest end. An end is only given
// when every part of the incident has one.
func (inc *Incident) Span() Window {
	var span Window
	first := true
	for _, p := range inc.Packages {
		span, first = span.widen(p.Window, first), false
	}
	for _, a := range inc.Actions {
		span, first = span.widen(a.Window, first), false
	}
	return span
}

// PackageWindow returns the window in which the poisoned versions of a
// package could be downloaded.
func (inc *Incident) PackageWindow(name string) Window {
	var span Window
	first := true
	for _, p := range inc.Packages {
		if p.Name == name {
			span, first = span.widen(p.Window, first), false
		}
	}
	return span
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

// AllVersions reports whether the incident treats every version of the
// package as malicious.
func (inc *Incident) AllVersions(name string) bool {
	for _, p := range inc.Packages {
		if p.Name == name && p.AllVersions {
			return true
		}
	}
	return false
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
	if p.AllVersions {
		return !IsPlaceholder(version)
	}
	for _, v := range p.Versions {
		if strings.TrimPrefix(v, "v") == version {
			return true
		}
	}
	if len(p.Ranges) > 0 && !IsPlaceholder(version) {
		if v, err := semver.NewVersion(version); err == nil {
			for _, r := range p.Ranges {
				if r.contains(v) {
					return true
				}
			}
		}
	}
	return false
}

func (r Range) contains(v *semver.Version) bool {
	// The ends were checked by Validate, so they parse.
	end := func(s string) *semver.Version { e, _ := semver.NewVersion(s); return e }
	switch {
	case r.From != "" && v.LessThan(end(r.From)):
		return false
	case r.Before != "" && !v.LessThan(end(r.Before)):
		return false
	case r.Through != "" && v.GreaterThan(end(r.Through)):
		return false
	}
	return true
}

// String puts the range in words.
func (r Range) String() string {
	switch {
	case r.From != "" && r.Before != "":
		return r.From + " up to, but not including, " + r.Before
	case r.From != "" && r.Through != "":
		return r.From + " to " + r.Through
	case r.From != "":
		return r.From + " and later"
	case r.Before != "":
		return "every version before " + r.Before
	}
	return "every version up to " + r.Through
}

// Samples returns versions that stand for the poisoned ones when a version
// rule is tested: the listed versions and the two ends of each range.
func (inc *Incident) Samples(name string) []string {
	var versions []string
	for _, p := range inc.Packages {
		if p.Name != name {
			continue
		}
		versions = append(versions, p.Versions...)
		for _, r := range p.Ranges {
			for _, end := range []string{r.From, r.Through} {
				if end != "" {
					versions = append(versions, end)
				}
			}
		}
	}
	return versions
}

// Describe puts the poisoned versions of a package in words.
func (inc *Incident) Describe(name string) string {
	var parts []string
	for _, p := range inc.Packages {
		if p.Name != name {
			continue
		}
		if p.AllVersions {
			return name + " (every version)"
		}
		parts = append(parts, p.Versions...)
		for _, r := range p.Ranges {
			parts = append(parts, r.String())
		}
	}
	return name + " " + strings.Join(parts, ", ")
}

// IsPlaceholder reports whether version is the empty stand-in npm publishes
// after removing a package ("0.0.1-security", sometimes with a suffix).
func IsPlaceholder(version string) bool {
	return version == placeholder || strings.HasPrefix(version, placeholder+".") || strings.HasPrefix(version, placeholder+"-")
}

// Marshal writes the incident in the format Parse reads.
func (inc *Incident) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(inc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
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
