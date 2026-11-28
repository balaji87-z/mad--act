// Package tree works out which packages a project without a lockfile would
// have installed at a past moment. The npm registry records when every
// version of a package was published, and keeps that record for versions
// it later removed, so the newest version a rule accepted at that moment
// can be found again, and from it the rules of the packages below.
//
// The result is a calculation, not a record: npm can settle two rules for
// one package on an older version than the newest, and a company mirror or
// a cache can hand out something else.
package tree

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/balaji87-z/mad-act/internal/manifest"
	"github.com/balaji87-z/mad-act/internal/registry"
)

// Source is where the packages are asked about: the npm registry, or a
// mirror of it.
type Source interface {
	Package(ctx context.Context, name string) (*registry.Package, error)
}

// Limit is the most packages one tree is followed through.
const Limit = 5000

// atOnce is how many packages are asked about at the same time.
const atOnce = 8

type Resolver struct {
	Source Source
	// Cache is a folder that keeps what the registry said for a day, or ""
	// for none.
	Cache string
	// Now is the time of the check.
	Now time.Time

	mu    sync.Mutex
	packs map[string]*pack
	errs  map[string]error
	// Asked counts the packages the registry was asked about.
	Asked int
}

// pack is what the tool keeps of the registry's answer about one package.
type pack struct {
	Fetched  time.Time            `json:"fetched"`
	Times    map[string]time.Time `json:"published"`
	Versions map[string]asks      `json:"versions"`
}

// asks are the rules of one version: the packages it asks for.
type asks map[string]string

// Edge is one place in the tree where a package is asked for.
type Edge struct {
	Name string
	// Rule is the version rule it is asked for with.
	Rule string
	// Via are the packages that lead to it, from the project's own down
	// to the one that asks, each as "name version". It is empty when the
	// project asks for it itself.
	Via []string
}

// Result is the tree of one package.json at one moment.
type Result struct {
	// Packages is how many versions the tree holds.
	Packages int
	// Edges are the places that ask for one of the wanted packages.
	Edges []Edge
	// Problems say why the tree could not be followed to its end. A tree
	// with a problem shows what it shows and rules nothing out.
	Problems []string
}

// Whole reports whether the tree was followed to its end.
func (r *Result) Whole() bool { return len(r.Problems) == 0 }

type ask struct {
	name, rule string
	via        []string
}

// Walk follows the rules of a package.json as npm would have at the given
// moment, and reports every place that asks for one of the wanted packages.
func (r *Resolver) Walk(ctx context.Context, rules []manifest.Rule, at time.Time, wanted []string) *Result {
	want := map[string]bool{}
	for _, name := range wanted {
		want[name] = true
	}
	res := &Result{}
	problems := map[string]bool{}
	problem := func(format string, args ...any) {
		text := fmt.Sprintf(format, args...)
		if !problems[text] {
			problems[text] = true
			res.Problems = append(res.Problems, text)
		}
	}

	var level []ask
	asked := map[[2]string]bool{}
	add := func(name, rule string, via []string) {
		if rest, ok := strings.CutPrefix(rule, "npm:"); ok {
			// "npm:real-name@^1.0.0" installs another package under this name.
			if i := strings.LastIndex(rest, "@"); i > 0 {
				name, rule = rest[:i], rest[i+1:]
			} else {
				name, rule = rest, ""
			}
		}
		if key := [2]string{name, rule}; !asked[key] {
			asked[key] = true
			level = append(level, ask{name, strings.TrimSpace(rule), via})
		}
	}
	for _, rule := range rules {
		add(rule.Package, rule.Spec, nil)
	}

	held := map[[2]string]bool{}
	for len(level) > 0 {
		if err := ctx.Err(); err != nil {
			problem("the check was stopped before the tree was followed to its end")
			break
		}
		now := level
		level = nil
		var names []string
		for _, a := range now {
			if fromRegistry(a.rule) {
				names = append(names, a.name)
			}
		}
		r.fetch(ctx, names)

		for _, a := range now {
			if want[a.name] {
				res.Edges = append(res.Edges, Edge{Name: a.name, Rule: a.rule, Via: a.via})
			}
			if !fromRegistry(a.rule) {
				problem("%s comes from %q and not from the registry, so what it brings in was not followed", a.name, a.rule)
				continue
			}
			p, err := r.pack(a.name)
			if err != nil {
				problem("%s: %v", a.name, err)
				continue
			}
			version, why := pick(p, a.rule, at)
			if version == "" {
				problem("%s %q: %s", a.name, a.rule, why)
				continue
			}
			if key := [2]string{a.name, version}; held[key] {
				continue
			} else {
				held[key] = true
			}
			if res.Packages++; res.Packages > Limit {
				problem("the tree holds more than %d packages", Limit)
				sortEdges(res)
				return res
			}
			deps, ok := p.Versions[version]
			if !ok {
				// A wanted package that was removed is the poisoned
				// version itself; what it asked for does not matter.
				if !want[a.name] {
					problem("%s %s is no longer on the registry, so what it asked for is not on record", a.name, version)
				}
				continue
			}
			via := append(append([]string{}, a.via...), a.name+" "+version)
			names := make([]string, 0, len(deps))
			for dep := range deps {
				names = append(names, dep)
			}
			sort.Strings(names)
			for _, dep := range names {
				add(dep, deps[dep], via)
			}
		}
	}
	sortEdges(res)
	return res
}

func sortEdges(res *Result) {
	sort.SliceStable(res.Edges, func(i, j int) bool {
		a, b := res.Edges[i], res.Edges[j]
		if len(a.Via) != len(b.Via) {
			return len(a.Via) < len(b.Via)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return strings.Join(a.Via, ">") < strings.Join(b.Via, ">")
	})
	sort.Strings(res.Problems)
}

// fromRegistry reports whether a version rule is answered by the registry.
// A git address, a path on disk or another project of the same workspace
// is not.
func fromRegistry(rule string) bool {
	for _, prefix := range []string{"file:", "link:", "portal:", "workspace:", "git+", "git:", "git@",
		"github:", "gitlab:", "bitbucket:", "http:", "https:", "patch:", "exec:", "catalog:"} {
		if strings.HasPrefix(rule, prefix) {
			return false
		}
	}
	return !strings.Contains(rule, "/")
}

var tagName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)

// pick returns the version npm would have installed for a rule at a
// moment: the newest one the rule accepts that had been published by then.
// When there is none it says why.
func pick(p *pack, rule string, at time.Time) (version, why string) {
	any := rule == "" || rule == "*" || rule == "x" || rule == "X" || rule == "latest"
	if !any && tagName.MatchString(rule) && !strings.HasPrefix(rule, "v") {
		// A named release channel, such as "next". Which version it stood
		// for on a past day is not on record.
		return "", "the rule is a release channel, and the registry does not record what it pointed at then"
	}
	var best *semver.Version
	bestText := ""
	for text, published := range p.Times {
		if published.After(at) {
			continue
		}
		v, err := semver.NewVersion(text)
		if err != nil {
			continue
		}
		if any {
			// Without a rule npm takes the newest finished release.
			if v.Prerelease() != "" {
				continue
			}
		} else if manifest.Allows(rule, text) != manifest.Yes {
			continue
		}
		if best == nil || v.GreaterThan(best) {
			best, bestText = v, text
		}
	}
	if best == nil {
		return "", "no version that the rule accepts had been published by then"
	}
	return bestText, ""
}

// fetch asks the registry about the packages that are not known yet,
// several at once.
func (r *Resolver) fetch(ctx context.Context, names []string) {
	r.mu.Lock()
	if r.packs == nil {
		r.packs, r.errs = map[string]*pack{}, map[string]error{}
	}
	var missing []string
	seen := map[string]bool{}
	for _, name := range names {
		if _, ok := r.packs[name]; ok || r.errs[name] != nil || seen[name] {
			continue
		}
		seen[name] = true
		missing = append(missing, name)
	}
	r.mu.Unlock()

	var wg sync.WaitGroup
	limit := make(chan struct{}, atOnce)
	for _, name := range missing {
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			p, err := r.ask(ctx, name)
			r.mu.Lock()
			defer r.mu.Unlock()
			if err != nil {
				r.errs[name] = err
				return
			}
			r.packs[name] = p
		}()
	}
	wg.Wait()
}

func (r *Resolver) pack(name string) (*pack, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.errs[name]; err != nil {
		return nil, err
	}
	if p := r.packs[name]; p != nil {
		return p, nil
	}
	return nil, errors.New("the registry was not asked")
}

func (r *Resolver) ask(ctx context.Context, name string) (*pack, error) {
	if p := r.load(name); p != nil {
		return p, nil
	}
	r.mu.Lock()
	r.Asked++
	r.mu.Unlock()
	answer, err := r.Source.Package(ctx, name)
	if errors.Is(err, registry.ErrNotFound) {
		return nil, errors.New("the registry does not know the package")
	}
	if err != nil {
		return nil, err
	}
	now := r.Now
	if now.IsZero() {
		now = time.Now()
	}
	p := &pack{Fetched: now.UTC(), Times: answer.Times, Versions: map[string]asks{}}
	for version := range answer.Times {
		v, ok := answer.Version(version)
		if !ok {
			continue
		}
		deps := asks{}
		for dep, rule := range v.Peers {
			deps[dep] = rule
		}
		for dep, rule := range v.Dependencies {
			deps[dep] = rule
		}
		p.Versions[version] = deps
	}
	r.save(name, p)
	return p, nil
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9._@-]`)

func (r *Resolver) file(name string) string {
	return filepath.Join(r.Cache, unsafe.ReplaceAllString(strings.ReplaceAll(name, "/", "__"), "_")+".json")
}

// load returns what an earlier check kept about a package, when that is
// less than a day old. The registry's answer changes: versions are added,
// and removed ones lose their description.
func (r *Resolver) load(name string) *pack {
	if r.Cache == "" {
		return nil
	}
	data, err := os.ReadFile(r.file(name))
	if err != nil {
		return nil
	}
	var p pack
	if json.Unmarshal(data, &p) != nil || p.Times == nil {
		return nil
	}
	now := r.Now
	if now.IsZero() {
		now = time.Now()
	}
	if now.Sub(p.Fetched) > 24*time.Hour {
		return nil
	}
	return &p
}

func (r *Resolver) save(name string, p *pack) {
	if r.Cache == "" {
		return
	}
	data, err := json.Marshal(p)
	if err != nil || os.MkdirAll(r.Cache, 0o755) != nil {
		return
	}
	_ = os.WriteFile(r.file(name), data, 0o644)
}

// Trees answers Walk for one check and keeps every answer, because the
// same package.json is asked about once for each build that used it.
type Trees struct {
	Ctx      context.Context
	Resolver *Resolver

	mu   sync.Mutex
	memo map[string]*Result
}

func (t *Trees) Walk(rules []manifest.Rule, at time.Time, names []string) *Result {
	var key strings.Builder
	key.WriteString(at.UTC().Format(time.RFC3339))
	for _, name := range names {
		key.WriteString("\x00" + name)
	}
	for _, rule := range rules {
		key.WriteString("\x01" + rule.Package + "\x00" + rule.Spec)
	}
	t.mu.Lock()
	res, ok := t.memo[key.String()]
	t.mu.Unlock()
	if ok {
		return res
	}
	ctx := t.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	res = t.Resolver.Walk(ctx, rules, at, names)
	t.mu.Lock()
	if t.memo == nil {
		t.memo = map[string]*Result{}
	}
	t.memo[key.String()] = res
	t.mu.Unlock()
	return res
}
