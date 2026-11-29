package check

import (
	"encoding/json"
	"regexp"
	"sort"

	"github.com/balaji87-z/mad-act/internal/manifest"
	"github.com/balaji87-z/mad-act/internal/project"
)

// Use is what a fire drill of one package found for one project, cut down
// to what a ranking of every package needs.
type Use struct {
	Package string
	// Direct is set when a package.json of the project asks for the package
	// itself or a build command names it. Without it the package is only
	// there because another package brings it in.
	Direct bool
	// State is UsesIt or Exposed; the packages a project's files rule out
	// are not kept.
	State State
	// AtNextBuild is set when a build would install a version released
	// today without anyone changing a file first.
	AtNextBuild bool
	// Reach is what the build jobs that would run the package hold. It is
	// nil unless the state is Exposed.
	Reach *Reach
}

// Reach is a set of build jobs of one project with what they hold. The
// packages of a project that the same jobs would install share one.
type Reach struct {
	Jobs []DrillJob
	// Stored, StoredRead and StoredUnread are what GitHub records about the
	// secrets in reach of those jobs, as in an Exposure.
	Stored       []Stored
	StoredRead   bool
	StoredUnread string
}

// Usage is a fire drill of every package the files of one project name.
type Usage struct {
	Project string
	// Uses holds the packages a build job would install and the ones the
	// files name where no build job installs them, by name.
	Uses []Use
	// Reaches are the sets of jobs the uses point at, each once.
	Reaches []*Reach
	// Open are the reasons the files do not name every package a build of
	// the project installs, and Notes what else the files leave out.
	Open  []string
	Notes []string
}

// noPackage stands for a package that no file names. A drill of it leaves
// what the files do not record, whichever package is asked about. No file
// can name it: a package name holds no space.
const noPackage = "a package no file names"

// DrillAll runs the fire drill of one project once for every package its
// files name, each time pretending that every version of that one package
// is poisoned. It is the same drill as Drill, so the two cannot disagree
// about which jobs would install a package.
func (o Options) DrillAll(p *project.Project) Usage {
	u := Usage{Project: p.Name}
	names, direct := Packages(p)
	shared := map[string]*Reach{}
	kept := map[string]outOfStep{}
	for _, name := range names {
		ex := o.drill(Pretend{Package: name}, p, nil, kept)
		if ex.State < UsesIt {
			continue
		}
		use := Use{Package: name, Direct: direct[name], State: ex.State}
		for _, w := range ex.Ways {
			use.AtNextBuild = use.AtNextBuild || w.NewRelease == AtNextBuild
		}
		if ex.State == Exposed {
			key, _ := json.Marshal(ex.Jobs)
			reach := shared[string(key)]
			if reach == nil {
				reach = &Reach{Jobs: ex.Jobs}
				shared[string(key)] = reach
				u.Reaches = append(u.Reaches, reach)
			}
			use.Reach = reach
		}
		u.Uses = append(u.Uses, use)
	}

	none := o.drill(Pretend{Package: noPackage}, p, nil, kept)
	u.Open, u.Notes = none.Open, none.Notes
	return u
}

// registryName is the shape of a name the npm registry accepts. A build
// command can name a package through a variable ("npx $TOOL"), which names
// nothing the tool can follow.
var registryName = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)

// Packages names every npm package the files of a project name, in order:
// the ones a lockfile names, the ones a package.json asks the registry for
// and the ones a build command fetches by name. direct holds the ones that
// a package.json or a build command names itself.
//
// The project's own packages are left out. A workspace asks for them by
// name, and they come from the project's folders and not from the registry.
func Packages(p *project.Project) (names []string, direct map[string]bool) {
	own := map[string]bool{}
	for _, mf := range p.Manifests {
		if mf.Manifest.Name != "" {
			own[mf.Manifest.Name] = true
		}
	}
	seen := map[string]bool{}
	direct = map[string]bool{}
	add := func(name string, asked bool) {
		if own[name] || !registryName.MatchString(name) {
			return
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
		if asked {
			direct[name] = true
		}
	}
	for _, lf := range p.Lockfiles {
		for _, e := range lf.Entries {
			add(e.Name, false)
		}
	}
	for _, mf := range p.Manifests {
		for _, rule := range mf.Manifest.Rules {
			if manifest.OnRegistry(rule.Spec) {
				add(rule.Package, true)
			}
		}
	}
	for _, wf := range p.Workflows {
		for _, job := range wf.Jobs {
			for _, in := range job.Installs {
				if !in.Outside {
					continue
				}
				for _, pkg := range in.Packages {
					add(pkg.Name, true)
				}
			}
		}
	}
	sort.Strings(names)
	return names, direct
}
