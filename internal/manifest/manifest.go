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
	for _, prefix := range []string{"file:", "link:", "portal:", "workspace:", "git+", "git:", "git@",
		"github:", "gitlab:", "bitbucket:", "http:", "https:", "patch:", "exec:"} {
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
