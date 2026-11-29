// Package manifest reads package.json, the file where a project states which
// packages it wants and which versions it will accept (the version rule).
package manifest

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/Masterminds/semver/v3"
)

type Manifest struct {
	Name  string `json:"name"`
	Rules []Rule `json:"rules"`
	// PackageManager is the install program the project pins and its
	// version, such as "pnpm@10.4.1".
	PackageManager string `json:"package_manager,omitempty"`
	// Builds is what the file's "pnpm" block says about install scripts.
	Builds Builds `json:"builds"`
	// Overrides are the entries of the blocks that force a version on a
	// package whatever the rules ask for ("overrides", "resolutions"), as
	// they are written.
	Overrides []string `json:"overrides,omitempty"`
}

// Overridden reports whether the file forces a version on the package, so
// that the version in the lockfile need not fit the rule that asks for it.
func (m *Manifest) Overridden(pkg string) bool {
	for _, entry := range m.Overrides {
		if strings.Contains(entry, pkg) {
			return true
		}
	}
	return false
}

// FromRegistry reports whether a version rule is answered by the registry
// with a version number: a range or an exact version, and not a path, an
// address, a workspace, or a release channel such as "next".
func FromRegistry(spec string) bool {
	return notLocal(spec) && Allows(spec, "0.0.0-0") != Maybe
}

// OnRegistry reports whether a version rule is answered from the registry
// at all: a range, an exact version or a release channel, and not a path,
// an address or a workspace.
func OnRegistry(spec string) bool { return notLocal(spec) }

// notLocal reports whether a rule names something on the registry.
func notLocal(spec string) bool {
	spec = strings.TrimSpace(spec)
	for _, prefix := range localPrefixes {
		if strings.HasPrefix(spec, prefix) {
			return false
		}
	}
	return !strings.Contains(spec, "/")
}

var localPrefixes = []string{"file:", "link:", "portal:", "workspace:", "git+", "git:", "git@",
	"github:", "gitlab:", "bitbucket:", "http:", "https:", "patch:", "exec:"}

// Builds is what a pnpm project says about the install scripts of the
// packages it installs. pnpm from version 10 runs them only for the
// packages a project allows.
type Builds struct {
	// All is set when the project lets every package run its install
	// scripts, or decides it in a way the tool does not follow.
	All bool `json:"all,omitempty"`
	// Allowed are the packages the project names as allowed.
	Allowed []string `json:"allowed,omitempty"`
}

// Allows reports whether the settings let the package run its install
// scripts.
func (b Builds) Allows(pkg string) bool {
	if b.All {
		return true
	}
	for _, name := range b.Allowed {
		if name == pkg {
			return true
		}
	}
	return false
}

// Add takes the settings of another file of the same project into account.
func (b *Builds) Add(other Builds) {
	b.All = b.All || other.All
	b.Allowed = append(b.Allowed, other.Allowed...)
}

// BuildsFrom reads pnpm's settings about install scripts, from the "pnpm"
// block of package.json or from pnpm-workspace.yaml. A setting that allows
// some versions of a package counts as allowing the package.
func BuildsFrom(settings map[string]any) Builds {
	var b Builds
	allow := func(matcher string) {
		if name, _ := splitAlias(strings.TrimSpace(matcher)); name != "" {
			b.Allowed = append(b.Allowed, name)
		}
	}
	if list, ok := settings["onlyBuiltDependencies"].([]any); ok {
		for _, item := range list {
			if matcher, ok := item.(string); ok {
				allow(matcher)
			}
		}
	}
	if byPackage, ok := settings["allowBuilds"].(map[string]any); ok {
		for matcher, allowed := range byPackage {
			if allowed == true {
				allow(matcher)
			}
		}
	}
	// What "permissions" grants a package is not read: naming it is taken
	// as allowing it.
	if byPackage, ok := settings["permissions"].(map[string]any); ok {
		for matcher := range byPackage {
			allow(matcher)
		}
	}
	if settings["dangerouslyAllowAllBuilds"] == true {
		b.All = true
	}
	// A list kept in another file is not read. And where a project only
	// names the packages that must not run scripts, every other may.
	for _, key := range []string{"onlyBuiltDependenciesFile", "neverBuiltDependencies"} {
		if _, set := settings[key]; set {
			b.All = true
		}
	}
	sort.Strings(b.Allowed)
	return b
}

// Rule is one line of a dependency list in package.json.
type Rule struct {
	// Name is the name the project installs the package under.
	Name string `json:"name"`
	// Package is the real package on the registry. It differs from Name
	// only for aliases such as "npm:real-name@^1.0.0".
	Package string `json:"package"`
	Spec    string `json:"spec"`
	Group   string `json:"group"`
}

var groups = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}

func Parse(data []byte) (*Manifest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	m := &Manifest{}
	_ = json.Unmarshal(raw["name"], &m.Name)
	_ = json.Unmarshal(raw["packageManager"], &m.PackageManager)
	var pnpm map[string]any
	if json.Unmarshal(raw["pnpm"], &pnpm) == nil {
		m.Builds = BuildsFrom(pnpm)
	}
	for _, block := range []any{field(raw, "overrides"), field(raw, "resolutions"), pnpm["overrides"]} {
		m.Overrides = append(m.Overrides, keysOf(block)...)
	}
	sort.Strings(m.Overrides)

	for _, group := range groups {
		var deps map[string]any
		if err := json.Unmarshal(raw[group], &deps); err != nil {
			continue
		}
		for name, value := range deps {
			spec, ok := value.(string)
			if !ok {
				continue
			}
			rule := Rule{Name: name, Package: name, Spec: strings.TrimSpace(spec), Group: group}
			if rest, ok := strings.CutPrefix(rule.Spec, "npm:"); ok {
				rule.Package, rule.Spec = splitAlias(rest)
			}
			m.Rules = append(m.Rules, rule)
		}
	}
	sort.Slice(m.Rules, func(i, j int) bool {
		if m.Rules[i].Name != m.Rules[j].Name {
			return m.Rules[i].Name < m.Rules[j].Name
		}
		return m.Rules[i].Group < m.Rules[j].Group
	})
	return m, nil
}

// RulesFor returns the rules that install the given registry package.
func (m *Manifest) RulesFor(pkg string) []Rule {
	var rules []Rule
	for _, r := range m.Rules {
		if r.Package == pkg {
			rules = append(rules, r)
		}
	}
	return rules
}

// splitAlias splits "real-name@^1.0.0" or "@scope/real@^1.0.0".
func splitAlias(s string) (name, spec string) {
	if s == "" {
		return "", ""
	}
	i := strings.Index(s[1:], "@")
	if i < 0 {
		return s, ""
	}
	return s[:i+1], s[i+2:]
}

// Answer says whether a version rule accepts a version.
type Answer int

const (
	No Answer = iota
	// Maybe is for rules the tool cannot evaluate from the file alone, such
	// as a release channel name ("next"), whose meaning lives on the registry.
	Maybe
	Yes
)

// andSpace finds the space between two comparators in an npm range, so
// ">=1.2.0 <2.0.0" can be rewritten with the comma the library expects.
var andSpace = regexp.MustCompile(`([0-9A-Za-z*])\s+([<>=~^0-9vxX*])`)

// Allows reports whether an npm version rule accepts the given exact version.
// Rules that do not fetch from the registry (a git address, a local path, a
// workspace) answer No, because a poisoned registry version cannot arrive
// through them.
func Allows(spec, version string) Answer {
	spec = strings.TrimSpace(spec)
	switch spec {
	case "", "*", "x", "X", "latest":
		return Yes
	}
	for _, prefix := range localPrefixes {
		if strings.HasPrefix(spec, prefix) {
			return No
		}
	}
	if strings.HasPrefix(spec, "catalog:") {
		return Maybe
	}
	// "user/repo" is shorthand for a GitHub repository.
	if strings.Contains(spec, "/") {
		return No
	}

	v, err := semver.NewVersion(version)
	if err != nil {
		return Maybe
	}

	for _, alternative := range strings.Split(spec, "||") {
		alternative = strings.TrimSpace(alternative)
		if alternative == "" {
			return Yes
		}
		if !strings.Contains(alternative, " - ") {
			// Applied twice because matches cannot overlap: in "a b c" the
			// first pass only rewrites the first gap.
			alternative = andSpace.ReplaceAllString(alternative, "$1, $2")
			alternative = andSpace.ReplaceAllString(alternative, "$1, $2")
		}
		constraint, err := semver.NewConstraint(alternative)
		if err != nil {
			return Maybe
		}
		if constraint.Check(v) {
			return Yes
		}
	}
	return No
}

func field(raw map[string]json.RawMessage, name string) any {
	var value any
	_ = json.Unmarshal(raw[name], &value)
	return value
}

// keysOf lists the keys of a block and of the blocks inside it.
func keysOf(block any) []string {
	var keys []string
	if m, ok := block.(map[string]any); ok {
		for key, value := range m {
			keys = append(keys, key)
			keys = append(keys, keysOf(value)...)
		}
	}
	return keys
}
