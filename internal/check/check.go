// Package check compares one project with one incident and decides a
// verdict from what the project's own files say.
package check

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/manifest"
	"github.com/balaji87-z/mad-act/internal/project"
)

// Verdict is how strong the evidence is that a project met the poisoned
// version. Higher is worse.
type Verdict int

const (
	// Clear: the project's files rule the poisoned version out.
	Clear Verdict = iota
	// Unknown: the files do not record enough to say either way.
	Unknown
	// Possible: the files allowed the poisoned version but do not record
	// which version was installed.
	Possible
	// Listed: the files name the poisoned version itself. Whether a build
	// installed it needs build records, which files on disk do not hold.
	Listed
	// Confirmed: a build record shows the poisoned version was installed.
	Confirmed
)

func (v Verdict) String() string {
	return [...]string{"CLEAR", "UNKNOWN", "POSSIBLE", "LISTED", "CONFIRMED"}[v]
}

func (v Verdict) MarshalJSON() ([]byte, error) { return json.Marshal(v.String()) }

// Finding is one piece of evidence.
type Finding struct {
	Verdict Verdict `json:"verdict"`
	Text    string  `json:"text"`
	File    string  `json:"file,omitempty"`
	Package string  `json:"package,omitempty"`
	Version string  `json:"version,omitempty"`
	Commit  string  `json:"commit,omitempty"`
	Date    string  `json:"date,omitempty"`
}

// Job is a build job that would have run the poisoned code, with what the
// malware could reach from inside it.
type Job struct {
	Workflow string `json:"workflow"`
	Job      string `json:"job"`
	Why      string `json:"why"`
	// ScriptsOff is nil when install scripts do not matter for this finding.
	ScriptsOff *bool    `json:"install_scripts_off,omitempty"`
	Secrets    []string `json:"secrets"`
	AllSecrets bool     `json:"all_secrets,omitempty"`
	Token      string   `json:"built_in_token"`
	CloudKeys  bool     `json:"can_request_cloud_keys,omitempty"`
}

type Result struct {
	Project  string    `json:"project"`
	Path     string    `json:"path"`
	Verdict  Verdict   `json:"verdict"`
	Findings []Finding `json:"findings,omitempty"`
	Jobs     []Job     `json:"jobs,omitempty"`
	Notes    []string  `json:"notes,omitempty"`
}

// Project checks one project against one incident. past holds earlier
// versions of the project's lockfiles, or nil when history was not read.
func Project(inc *incident.Incident, p *project.Project, past []project.PastLockfile) Result {
	c := &checker{inc: inc, p: p, result: Result{Project: p.Name, Path: p.Root}}

	if len(inc.Packages) > 0 {
		c.lockfiles()
		c.history(past)
		c.rulesWithoutLockfile()
		c.installsOutsideLockfile()
	}
	if len(inc.Actions) > 0 {
		c.buildSteps()
	}
	c.unreadableFiles()

	for _, f := range c.result.Findings {
		if f.Verdict > c.result.Verdict {
			c.result.Verdict = f.Verdict
		}
	}
	sort.SliceStable(c.result.Findings, func(i, j int) bool {
		return c.result.Findings[i].Verdict > c.result.Findings[j].Verdict
	})
	// Malware that only acts in the browser cannot reach build secrets, so
	// listing them would send people to replace keys that were never at risk.
	if c.result.Verdict >= Possible && inc.Target != incident.TargetBrowser {
		c.jobs()
	}
	return c.result
}

type checker struct {
	inc    *incident.Incident
	p      *project.Project
	result Result

	// packageHit and actionJobs record why jobs are exposed.
	packageHit bool
	// pastOnly is set when a finding comes from an earlier commit.
	pastOnly   bool
	actionJobs map[[2]string]string
}

func (c *checker) add(f Finding) { c.result.Findings = append(c.result.Findings, f) }

func (c *checker) note(format string, args ...any) {
	c.result.Notes = append(c.result.Notes, fmt.Sprintf(format, args...))
}

// lockfiles looks for the poisoned versions in the lockfiles as they are now.
func (c *checker) lockfiles() {
	for _, lf := range c.p.Lockfiles {
		type key struct{ name, version string }
		places := map[key][]string{}
		var order []key
		for _, e := range lf.Entries {
			if !c.inc.IsBad(e.Name, e.Version) {
				continue
			}
			k := key{e.Name, e.Version}
			if _, seen := places[k]; !seen {
				order = append(order, k)
			}
			places[k] = append(places[k], e.Where)
		}
		for _, k := range order {
			text := fmt.Sprintf("%s names %s %s", lf.Path, k.name, k.version)
			if where := places[k]; where[0] != "" {
				text += " (at " + where[0]
				if len(where) > 1 {
					text += fmt.Sprintf(" and %d more places", len(where)-1)
				}
				text += ")"
			}
			c.packageHit = true
			c.add(Finding{Verdict: Listed, Text: text, File: lf.Path, Package: k.name, Version: k.version})
		}
	}
}

// history reports poisoned versions that a lockfile named in an earlier
// commit and no longer names.
func (c *checker) history(past []project.PastLockfile) {
	type key struct{ path, name, version string }
	current := map[key]bool{}
	for _, f := range c.result.Findings {
		current[key{f.File, f.Package, f.Version}] = true
	}

	type span struct {
		first   project.PastLockfile
		commits map[string]bool
	}
	spans := map[key]*span{}
	var order []key
	for _, old := range past {
		for _, e := range old.Entries {
			k := key{old.Path, e.Name, e.Version}
			if !c.inc.IsBad(e.Name, e.Version) || current[k] {
				continue
			}
			s := spans[k]
			if s == nil {
				s = &span{first: old, commits: map[string]bool{}}
				spans[k] = s
				order = append(order, k)
			}
			s.commits[old.Commit] = true
			if old.Date.Before(s.first.Date) {
				s.first = old
			}
		}
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.path != b.path {
			return a.path < b.path
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.version < b.version
	})
	for _, k := range order {
		s := spans[k]
		date := s.first.Date.UTC().Format("2006-01-02")
		text := fmt.Sprintf("%s named %s %s in the past, first in commit %s on %s",
			k.path, k.name, k.version, short(s.first.Commit), date)
		if n := len(s.commits); n > 1 {
			text += fmt.Sprintf(" (%d commits in all)", n)
		}
		text += "; the current file does not"
		c.packageHit = true
		c.pastOnly = true
		c.add(Finding{Verdict: Listed, Text: text, File: k.path, Package: k.name, Version: k.version,
			Commit: s.first.Commit, Date: date})
	}
}

// rulesWithoutLockfile handles every package.json that no lockfile governs.
// Its version rules say what could have been installed, not what was.
func (c *checker) rulesWithoutLockfile() {
	for _, mf := range c.p.Manifests {
		if _, locked := c.p.LockfileFor(mf.Path); locked {
			continue
		}
		direct := false
		for _, name := range c.inc.PackageNames() {
			for _, rule := range mf.Manifest.RulesFor(name) {
				answer, version := allowsAny(rule.Spec, c.inc.BadVersions(name))
				switch answer {
				case manifest.Yes:
					direct = true
					c.packageHit = true
					c.add(Finding{Verdict: Possible, File: mf.Path, Package: name, Version: version,
						Text: fmt.Sprintf("%s asks for %s %q, which accepts the poisoned %s, and there is no lockfile to say which version was installed",
							mf.Path, name, rule.Spec, version)})
				case manifest.Maybe:
					direct = true
					c.packageHit = true
					c.add(Finding{Verdict: Possible, File: mf.Path, Package: name,
						Text: fmt.Sprintf("%s asks for %s %q; the tool cannot work out which versions that accepts, and there is no lockfile",
							mf.Path, name, rule.Spec)})
				}
			}
		}
		if direct || len(mf.Manifest.Rules) == 0 {
			continue
		}
		text := fmt.Sprintf("%s has no lockfile, so the versions of packages that its packages bring in are not recorded", mf.Path)
		if unread, ok := c.p.UnreadLockfileFor(mf.Path); ok {
			text = fmt.Sprintf("%s is governed by %s, a Bun lockfile, which the tool cannot read yet", mf.Path, unread)
		}
		c.add(Finding{Verdict: Unknown, File: mf.Path, Text: text})
	}
}

// installsOutsideLockfile looks at workflow commands that fetch a package
// fresh, such as "npm install -g name" or "npx name".
func (c *checker) installsOutsideLockfile() {
	var notFollowed []string
	seen := map[string]bool{}
	for _, wf := range c.p.Workflows {
		for _, job := range wf.Jobs {
			for _, in := range job.Installs {
				if !in.Outside {
					continue
				}
				followed := true
				for _, pkg := range in.Packages {
					// npx runs the project's own copy when there is one, and
					// that copy is covered by the lockfile check.
					if in.Manager == "npx" && pkg.Spec == "" && (c.p.Locks(pkg.Name) || c.p.Provides(pkg.Name)) {
						continue
					}
					bad := c.inc.BadVersions(pkg.Name)
					if len(bad) == 0 {
						followed = false
						continue
					}
					if answer, _ := allowsAny(pkg.Spec, bad); answer == manifest.No {
						continue
					}
					c.packageHit = true
					c.add(Finding{Verdict: Possible, File: wf.Path, Package: pkg.Name,
						Text: fmt.Sprintf("%s, job %s, runs %q, which fetches %s fresh instead of using the lockfile",
							wf.Path, job.Label(), in.Command, pkg.Name)})
				}
				if len(in.Packages) == 0 {
					followed = false
				}
				if !followed && !seen[in.Command] {
					seen[in.Command] = true
					notFollowed = append(notFollowed, in.Command)
				}
			}
		}
	}
	if len(notFollowed) > 0 {
		c.note("%s outside the lockfile; the tool did not follow what they bring in: %s",
			plural(len(notFollowed), "build command fetches packages", "build commands fetch packages"),
			quoteList(notFollowed, 3))
	}
}

// buildSteps looks for hijacked GitHub Actions in the workflow files.
func (c *checker) buildSteps() {
	c.actionJobs = map[[2]string]string{}
	for _, wf := range c.p.Workflows {
		for _, job := range wf.Jobs {
			for _, ref := range job.Actions {
				bad := c.inc.Action(ref.Name)
				if bad == nil {
					continue
				}
				switch {
				case ref.Pinned && bad.HasCommit(ref.Ref):
					c.add(Finding{Verdict: Listed, File: wf.Path, Package: ref.Name, Version: ref.Ref,
						Text: fmt.Sprintf("%s, job %s, runs %s pinned to the bad commit %s",
							wf.Path, job.Label(), ref.Name, short(ref.Ref))})
				case !ref.Pinned && bad.TagMoved(ref.Ref):
					c.add(Finding{Verdict: Possible, File: wf.Path, Package: ref.Name, Version: ref.Ref,
						Text: fmt.Sprintf("%s, job %s, runs %s@%s, a label that pointed at bad code during the attack; the files cannot show whether a build ran then",
							wf.Path, job.Label(), ref.Name, ref.Ref)})
				default:
					continue
				}
				c.actionJobs[[2]string{wf.Path, job.ID}] = "runs " + ref.Name + "@" + short(ref.Ref)
			}
		}
	}
}

// unreadableFiles stops a project from being called clear when one of its
// files could not be read.
func (c *checker) unreadableFiles() {
	for _, problem := range c.p.Problems {
		c.add(Finding{Verdict: Unknown, File: problem.Path,
			Text: fmt.Sprintf("%s could not be read: %v", problem.Path, problem.Err)})
	}
}

// jobs lists the build jobs that would have run the poisoned code.
func (c *checker) jobs() {
	if len(c.p.Workflows) == 0 {
		c.note("the project has no GitHub Actions workflows, so no build secrets are listed")
		return
	}
	scriptsMatter := c.packageHit
	for _, wf := range c.p.Workflows {
		for _, job := range wf.Jobs {
			why, usesAction := c.actionJobs[[2]string{wf.Path, job.ID}]
			installs := c.packageHit && job.InstallsPackages()
			if !usesAction && !installs {
				if c.packageHit && job.Reusable != "" {
					c.note("%s, job %s, hands over to %s, which the tool did not read", wf.Path, job.Label(), job.Reusable)
				}
				continue
			}
			if !usesAction {
				why = "installs packages"
			}
			out := Job{
				Workflow:   wf.Path,
				Job:        job.Label(),
				Why:        why,
				Secrets:    job.Secrets,
				AllSecrets: job.AllSecrets,
				Token:      job.Token.Describe(),
				CloudKeys:  job.Token.CanRequestCloudKeys(),
			}
			if installs && scriptsMatter {
				off := job.ScriptsOff() || len(c.p.ScriptsOffConfig) > 0
				out.ScriptsOff = &off
			}
			c.result.Jobs = append(c.result.Jobs, out)
		}
	}
	if c.packageHit && len(c.result.Jobs) == 0 {
		c.note("no job in the workflow files runs an install command the tool recognises")
	}
	if c.pastOnly && len(c.result.Jobs) > 0 {
		c.note("the build jobs are read from the workflow files as they are now, which may differ from the ones at that commit")
	}
}

// allowsAny reports the strongest answer a rule gives for any of the
// versions, and the version it gave it for.
func allowsAny(spec string, versions []string) (manifest.Answer, string) {
	best, which := manifest.No, ""
	for _, v := range versions {
		if answer := manifest.Allows(spec, v); answer > best {
			best, which = answer, v
		}
	}
	return best, which
}

// Worst returns the highest verdict among results.
func Worst(results []Result) Verdict {
	worst := Clear
	for _, r := range results {
		if r.Verdict > worst {
			worst = r.Verdict
		}
	}
	return worst
}

func short(commit string) string {
	if len(commit) > 7 && isHex(commit) {
		return commit[:7]
	}
	return commit
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func quoteList(items []string, max int) string {
	shown := items
	if len(shown) > max {
		shown = shown[:max]
	}
	quoted := make([]string, len(shown))
	for i, item := range shown {
		quoted[i] = fmt.Sprintf("%q", item)
	}
	text := strings.Join(quoted, ", ")
	if extra := len(items) - len(shown); extra > 0 {
		text += fmt.Sprintf(" and %d more", extra)
	}
	return text
}
