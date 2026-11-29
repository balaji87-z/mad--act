// Package check compares one project with one incident and decides a
// verdict from what the project's own files say.
package check

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/manifest"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/tree"
	"github.com/balaji87-z/mad-act/internal/workflow"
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

// ParseVerdict reads a verdict as String writes it.
func ParseVerdict(s string) (Verdict, bool) {
	for v := Clear; v <= Confirmed; v++ {
		if v.String() == s {
			return v, true
		}
	}
	return Clear, false
}

// Finding is one piece of evidence.
type Finding struct {
	Verdict Verdict `json:"verdict"`
	Text    string  `json:"text"`
	File    string  `json:"file,omitempty"`
	Package string  `json:"package,omitempty"`
	Version string  `json:"version,omitempty"`
	Commit  string  `json:"commit,omitempty"`
	Date    string  `json:"date,omitempty"`
	// Builds counts the builds a finding from the build records rests on,
	// and Links are the pages of the first and the last of them.
	Builds int      `json:"builds,omitempty"`
	Links  []string `json:"links,omitempty"`
	// First and Last are when the first and the last of those builds ran.
	First *time.Time `json:"first_build,omitempty"`
	Last  *time.Time `json:"last_build,omitempty"`
}

// Job is a build job that would have run the poisoned code, with what the
// malware could reach from inside it.
type Job struct {
	Workflow string `json:"workflow"`
	Job      string `json:"job"`
	Why      string `json:"why"`
	// ScriptsOff is nil when install scripts do not matter for this finding.
	ScriptsOff *bool `json:"install_scripts_off,omitempty"`
	// ScriptsHeldBy names the install program ("pnpm 10") when the scripts
	// are off because that program does not run the install script of a
	// package the project has not allowed, and not by a setting.
	ScriptsHeldBy string   `json:"install_scripts_held_by,omitempty"`
	Secrets       []string `json:"secrets"`
	AllSecrets    bool     `json:"all_secrets,omitempty"`
	Token         string   `json:"built_in_token"`
	CloudKeys     bool     `json:"can_request_cloud_keys,omitempty"`
	// Environment is the deployment environment the job names, whose
	// secrets it is handed as well.
	Environment string `json:"environment,omitempty"`
}

type Result struct {
	Project  string    `json:"project"`
	Path     string    `json:"path"`
	Verdict  Verdict   `json:"verdict"`
	Findings []Finding `json:"findings,omitempty"`
	Jobs     []Job     `json:"jobs,omitempty"`
	// Advice says what would keep the project out of the next attack of
	// this kind. It is only given for LISTED and POSSIBLE.
	Advice []string `json:"advice,omitempty"`
	Notes  []string `json:"notes,omitempty"`

	// The rest is filled in only when build records were read.

	// RuledOut is set when the files alone gave POSSIBLE and the build
	// records show that no build could have fetched the poisoned code.
	RuledOut bool `json:"ruled_out_by_build_records,omitempty"`
	// JobsRan is set when Jobs are the jobs that build records show ran the
	// poisoned code, and not the ones the files say would have.
	JobsRan bool `json:"jobs_from_build_records,omitempty"`
	// AtRiskUntil is the last moment the secrets in reach were exposed: the
	// end of the last build that ran the poisoned code, or else the end of
	// the attack. A secret counts as replaced when it was changed after it.
	AtRiskUntil *time.Time `json:"secrets_at_risk_until,omitempty"`
	// Stored says when GitHub last recorded a change to each secret in
	// reach. A name that is in reach and not here is not stored on GitHub
	// under that name now.
	Stored []Stored `json:"stored_secrets,omitempty"`
	// StoredUnread says why the dates of the secrets could not be read.
	StoredUnread string `json:"stored_secrets_unread,omitempty"`
}

// Stored is what GitHub records about one stored secret.
type Stored struct {
	Name string `json:"name"`
	// Where it is stored: "repository", "organisation" or "environment
	// <name>".
	Where   string    `json:"where"`
	Changed time.Time `json:"last_changed"`
}

// Options are the sources a check may use beyond the project's files.
type Options struct {
	// Trees works out what a package.json without a lockfile would have
	// installed during the attack. Nil leaves that question open.
	Trees Trees
	// Now is the time of the check; the zero value is the present.
	Now time.Time
}

// Trees follows the rules of a package.json as npm would have at a past
// moment, and reports where the named packages are asked for.
type Trees interface {
	Walk(rules []manifest.Rule, at time.Time, names []string) *tree.Result
}

// Project checks one project against one incident. past holds earlier
// versions of the project's lockfiles, or nil when history was not read.
func Project(inc *incident.Incident, p *project.Project, past []project.PastLockfile) Result {
	return ProjectWithRecords(inc, p, past, nil)
}

// FromFiles reports the verdict the project's files give by themselves, for
// deciding how many build records are worth reading.
func FromFiles(inc *incident.Incident, p *project.Project, past []project.PastLockfile) Verdict {
	return Options{}.FromFiles(inc, p, past)
}

// FromFiles is FromFiles with the sources the options name.
func (o Options) FromFiles(inc *incident.Incident, p *project.Project, past []project.PastLockfile) Verdict {
	c := &checker{inc: inc, p: p, opts: o}
	c.files(past)
	return c.verdict()
}

// ProjectWithRecords is Project with GitHub's build records as well, which
// can show that a build installed the poisoned version, or that none did.
// records may be nil.
func ProjectWithRecords(inc *incident.Incident, p *project.Project, past []project.PastLockfile, records *Records) Result {
	return Options{}.Project(inc, p, past, records)
}

// Project is ProjectWithRecords with the sources the options name.
func (o Options) Project(inc *incident.Incident, p *project.Project, past []project.PastLockfile, records *Records) Result {
	c := &checker{inc: inc, p: p, opts: o, result: Result{Project: p.Name, Path: p.Root}}
	c.files(past)
	if records != nil {
		c.records(records)
	}

	c.result.Verdict = c.verdict()
	sort.SliceStable(c.result.Findings, func(i, j int) bool {
		return c.result.Findings[i].Verdict > c.result.Findings[j].Verdict
	})
	// Malware that only acts in the browser cannot reach build secrets, so
	// listing them would send people to replace keys that were never at risk.
	if c.result.Verdict >= Possible && inc.Target != incident.TargetBrowser {
		switch {
		case len(c.exposures) > 0:
			c.jobsThatRan()
		case !c.noBuild:
			c.jobs()
		}
	}
	if c.result.Verdict >= Possible {
		c.advice()
		if records != nil {
			c.result.AtRiskUntil = c.atRiskUntil()
		}
	}
	return c.result
}

// files reads what the project's own files say.
func (c *checker) files(past []project.PastLockfile) {
	if len(c.inc.Packages) > 0 {
		c.lockfiles()
		c.history(past)
		c.rulesWithoutLockfile()
		c.outOfStep()
		c.installsOutsideLockfile()
	}
	if len(c.inc.Actions) > 0 {
		c.buildSteps()
	}
	c.unreadableFiles()
	switch n := len(c.aside); {
	case n == 1:
		c.note("%s is in a folder of test files and names or asks for a poisoned version; no build installs from it, so it is not counted", c.aside[0])
	case n > 1:
		sort.Strings(c.aside)
		c.note("%d files in folders of test files name or ask for a poisoned version; no build installs from them, so they are not counted: %s",
			n, quoteList(c.aside, 3))
	}
}

// testFolders are the folder names that hold a project's test files.
var testFolders = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "testdata": true, "test-data": true, "test_data": true,
	"fixture": true, "fixtures": true, "__fixtures__": true, "test-cases": true, "test_cases": true,
	"testcases": true, "__mocks__": true,
}

// testFile reports whether a lockfile or a package.json is test material
// and not the project's own: it is under a folder of test files, and no
// build command installs from its folder. Tools that look for poisoned
// packages keep lockfiles that name them, to test themselves with.
func (c *checker) testFile(file string) bool {
	dir := path.Dir(file)
	under := false
	for _, folder := range strings.Split(dir, "/") {
		if testFolders[strings.ToLower(folder)] {
			under = true
		}
	}
	if !under {
		return false
	}
	for _, wf := range c.p.Workflows {
		for _, job := range wf.Jobs {
			for _, in := range job.Installs {
				if !in.Outside && in.Dir != "" && workflow.SameName(in.Dir, dir) {
					return false
				}
			}
		}
	}
	return true
}

func (c *checker) verdict() Verdict {
	worst := Clear
	for _, f := range c.result.Findings {
		if f.Verdict > worst {
			worst = f.Verdict
		}
	}
	return worst
}

type checker struct {
	inc    *incident.Incident
	p      *project.Project
	opts   Options
	result Result

	// packageHit and actionJobs record why jobs are exposed.
	packageHit bool
	// pastOnly is set when a finding comes from an earlier commit.
	pastOnly   bool
	actionJobs map[[2]string]string

	// The rest records how the project came to be exposed, for the advice.
	taken      []taken
	noLockfile bool
	fetched    []string // build commands that fetch a poisoned package fresh
	labels     []string // build steps named by a label that was moved
	looseToken []string // workflow files whose exposed jobs leave the token wide

	rules   []ruleHit
	fetches []fetchHit
	// aside are the files in folders of test files that name or ask for a
	// poisoned version and that no build installs from.
	aside []string
	// loose are the build commands that do not keep to a lockfile which
	// package.json has moved on from, where that let a poisoned version in.
	loose []string
	// drifts are the package.json files that ask for a version their
	// lockfile does not hold, where nothing records what a build that does
	// not keep to the lockfile installed for it. driftSaid holds the texts
	// of the findings that say so.
	drifts    []drift
	driftSaid map[string]bool
	// outOfSteps keeps, by package.json, where each is out of step with its
	// lockfile, for the checks of the same project that follow this one. It
	// is nil when no check follows.
	outOfSteps map[string]outOfStep

	// asks marks, by its place in the findings, a finding that says the
	// files cannot tell whether a build ran the code.
	asks map[int]bool

	// The rest comes from build records.
	exposures []exposure
	// open are the builds whose record leaves a question open: they are
	// reported, and do not count as having run the poisoned code.
	open []exposure
	// noBuild is set when the records show that no build ran the poisoned
	// code, so no build secrets were in reach.
	noBuild bool
	// listedClean are the builds that could have fetched the poisoned
	// version and whose own list of installed packages does not name it.
	listedClean map[*Run]bool
	// unrecorded are the package.json files without a lockfile whose
	// packages bring in others that nothing records. The two counts are
	// the jobs that installed from each during the attack, with a full
	// list of what they had installed and without one.
	unrecorded                       []string
	unrecordedListed, unrecordedOpen map[string]int
}

// taken is a poisoned version that a lockfile recorded.
type taken struct {
	path, name, version string
	// at is when the lockfile first recorded it, where git history says.
	at time.Time
}

func (c *checker) add(f Finding) { c.result.Findings = append(c.result.Findings, f) }

func (c *checker) note(format string, args ...any) {
	c.result.Notes = append(c.result.Notes, fmt.Sprintf(format, args...))
}

// lockfiles looks for the poisoned versions in the lockfiles as they are now.
func (c *checker) lockfiles() {
	for _, lf := range c.p.Lockfiles {
		if c.testFile(lf.Path) {
			for _, e := range lf.Entries {
				if c.inc.IsBad(e.Name, e.Version) {
					c.aside = appendNew(c.aside, lf.Path)
					break
				}
			}
			continue
		}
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
			c.taken = append(c.taken, taken{path: lf.Path, name: k.name, version: k.version})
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
			if !c.inc.IsBad(e.Name, e.Version) {
				continue
			}
			if c.testFile(old.Path) {
				c.aside = appendNew(c.aside, old.Path)
				continue
			}
			if current[k] {
				for i := range c.taken {
					t := &c.taken[i]
					if (key{t.path, t.name, t.version}) == k && (t.at.IsZero() || old.Date.Before(t.at)) {
						t.at = old.Date
					}
				}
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
		c.taken = append(c.taken, taken{path: k.path, name: k.name, version: k.version, at: s.first.Date})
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
		if c.testFile(mf.Path) {
			for _, name := range c.inc.PackageNames() {
				for _, rule := range mf.Manifest.RulesFor(name) {
					if answer, _ := c.accepts(name, rule.Spec); c.inc.AllVersions(name) || answer != manifest.No {
						c.aside = appendNew(c.aside, mf.Path)
					}
				}
			}
			continue
		}
		direct := false
		for _, name := range c.inc.PackageNames() {
			for _, rule := range mf.Manifest.RulesFor(name) {
				if c.inc.AllVersions(name) {
					direct = true
					c.packageHit = true
					c.noLockfile = true
					c.rules = append(c.rules, ruleHit{pkg: name, path: mf.Path, spec: rule.Spec})
					c.add(Finding{Verdict: Possible, File: mf.Path, Package: name,
						Text: fmt.Sprintf("%s asks for %s %q, and every version of %s is malicious; there is no lockfile to say which version was installed",
							mf.Path, name, rule.Spec, name)})
					continue
				}
				answer, version := c.accepts(name, rule.Spec)
				switch answer {
				case manifest.Yes:
					direct = true
					c.packageHit = true
					c.noLockfile = true
					c.rules = append(c.rules, ruleHit{pkg: name, version: version, path: mf.Path, spec: rule.Spec})
					c.add(Finding{Verdict: Possible, File: mf.Path, Package: name, Version: version,
						Text: fmt.Sprintf("%s asks for %s %q, which accepts the poisoned %s, and there is no lockfile to say which version was installed",
							mf.Path, name, rule.Spec, version)})
				case manifest.Maybe:
					direct = true
					c.packageHit = true
					c.noLockfile = true
					c.rules = append(c.rules, ruleHit{pkg: name, path: mf.Path, spec: rule.Spec})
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
			text = fmt.Sprintf("%s is governed by %s, the binary lockfile of older versions of Bun, which the tool cannot read", mf.Path, unread)
		} else {
			if c.opts.Trees != nil {
				why, settled := c.broughtIn(mf.Path, mf.Manifest)
				if settled {
					continue
				}
				text += "; " + why
			}
			c.unrecorded = append(c.unrecorded, mf.Path)
		}
		c.add(Finding{Verdict: Unknown, File: mf.Path, Text: text})
	}
}

// broughtIn works out, for a package.json without a lockfile, whether the
// packages it asks for would have brought in a poisoned one during the
// attack. It reports whether that settled the question, and when it did
// not, why.
func (c *checker) broughtIn(path string, mf *manifest.Manifest) (why string, settled bool) {
	return c.walk(unlocked{path: path, lead: path + " has no lockfile", installs: "it would have installed"}, mf.Rules)
}

// unlocked describes rules of a package.json whose answer no lockfile
// records, for the findings about what they bring in.
type unlocked struct {
	path string
	// lead says why nothing records it, and installs who would have
	// installed what the rules ask for.
	lead, installs string
	// command is the build command that does not keep to the lockfile,
	// when there is a lockfile.
	command string
}

// walk follows rules through the registry as it was during the attack and
// reports the poisoned packages they would have brought in.
func (c *checker) walk(u unlocked, rules []manifest.Rule) (why string, settled bool) {
	path := u.path
	at := c.opts.Now
	if at.IsZero() {
		at = time.Now()
	}
	span := c.inc.Span()
	switch {
	case span.End != nil && span.End.Before(at):
		at = *span.End
	case span.End == nil && span.Start != nil && span.Start.Add(assumedLength).Before(at):
		at = span.Start.Add(assumedLength)
	}
	res := c.opts.Trees.Walk(rules, at, c.inc.PackageNames())

	hit := false
	said := map[string]bool{}
	for _, edge := range res.Edges {
		if len(edge.Via) == 0 {
			// The project's own rule, which was looked at already.
			continue
		}
		var text, version string
		asker := edge.Via[len(edge.Via)-1]
		if c.inc.AllVersions(edge.Name) {
			text = fmt.Sprintf("asks for %s, and every version of %s is malicious", edge.Name, edge.Name)
		} else {
			answer, v := c.accepts(edge.Name, edge.Rule)
			switch answer {
			case manifest.No:
				continue
			case manifest.Yes:
				version = v
				text = fmt.Sprintf("asks for %s %q, which accepts the poisoned %s", edge.Name, edge.Rule, v)
			default:
				text = fmt.Sprintf("asks for %s %q, and the tool cannot work out which versions that accepts", edge.Name, edge.Rule)
			}
		}
		hit = true
		if said[asker+text] {
			continue
		}
		said[asker+text] = true
		c.packageHit = true
		if u.command == "" {
			c.noLockfile = true
		} else {
			c.loose = appendNew(c.loose, u.command)
		}
		c.rules = append(c.rules, ruleHit{pkg: edge.Name, version: version, path: path, spec: edge.Rule, loose: u.command})
		c.add(Finding{Verdict: Possible, File: path, Package: edge.Name, Version: version,
			Text: fmt.Sprintf("%s, and %s, which %s%s, %s (worked out from the registry as it was on %s)",
				u.lead, asker, u.installs, through(edge.Via), text, at.UTC().Format("2006-01-02 at 15:04 UTC"))})
	}
	switch {
	case hit:
		return "", true
	case !res.Whole():
		why = "what they would have brought in could not be worked out: " + res.Problems[0]
		if n := len(res.Problems); n > 1 {
			why += fmt.Sprintf(" (and %d more like it)", n-1)
		}
		return why, false
	}
	c.note("%s. Worked out from the registry as it was on %s, what %s (%s) holds no poisoned version. That is a calculation, not a record.",
		u.lead, at.UTC().Format("2006-01-02 at 15:04 UTC"), u.installs, plural(res.Packages, "package", "packages"))
	return "", true
}

// drift is a package.json that asks for versions its lockfile does not
// hold, in a project with a build command that does not keep to the
// lockfile then.
type drift struct {
	path, lockfile, command string
	// what names the rules, for a finding.
	what string
}

// outOfStep handles a package.json that asks for a version its lockfile
// does not hold. A build that installs with "npm ci" stops there. One that
// installs with "npm install" chooses a version afresh, the newest the rule
// accepts, and with it whatever that version asks for; the lockfile says
// nothing about either.
func (c *checker) outOfStep() {
	poisoned := map[string]bool{}
	for _, name := range c.inc.PackageNames() {
		poisoned[name] = true
	}
	for _, mf := range c.p.Manifests {
		lf, drifts := c.outOfStepOf(mf)
		if len(drifts) == 0 || c.testFile(mf.Path) {
			continue
		}
		command := c.looseInstall(lf, mf.Path)
		if command == "" {
			continue
		}
		var others []project.Drift
		for _, d := range drifts {
			name := d.Rule.Package
			if !poisoned[name] {
				others = append(others, d)
				continue
			}
			answer, version := manifest.Yes, ""
			if !c.inc.AllVersions(name) {
				answer, version = c.accepts(name, d.Rule.Spec)
			}
			if answer == manifest.No {
				continue
			}
			accepts := "which accepts the poisoned " + version
			switch {
			case c.inc.AllVersions(name):
				accepts = fmt.Sprintf("and every version of %s is malicious", name)
			case answer == manifest.Maybe:
				accepts = "and the tool cannot work out which versions that accepts"
			}
			c.packageHit = true
			c.loose = appendNew(c.loose, command)
			c.rules = append(c.rules, ruleHit{pkg: name, version: version, path: mf.Path, spec: d.Rule.Spec, loose: command})
			c.add(Finding{Verdict: Possible, File: mf.Path, Package: name, Version: version,
				Text: fmt.Sprintf("%s asks for %s %q, %s; %s, and %q does not keep to the lockfile when the two disagree",
					mf.Path, name, d.Rule.Spec, accepts, holds(lf, d), command)})
		}
		if len(others) == 0 {
			continue
		}
		what := fmt.Sprintf("%s %q", others[0].Rule.Package, others[0].Rule.Spec)
		if n := len(others) - 1; n > 0 {
			what += fmt.Sprintf(" and %s", plural(n, "more package", "more packages"))
		}
		lead := fmt.Sprintf("%s asks for %s, and %s", mf.Path, what, holds(lf, others[0]))
		text := fmt.Sprintf("%s; %q then chooses versions afresh, and what those bring in is not recorded", lead, command)
		if c.opts.Trees != nil {
			rules := make([]manifest.Rule, len(others))
			for i, d := range others {
				rules[i] = d.Rule
			}
			why, settled := c.walk(unlocked{path: mf.Path, lead: lead, command: command,
				installs: fmt.Sprintf("%q would have installed", command)}, rules)
			if settled {
				continue
			}
			text += "; " + why
		}
		c.drifts = append(c.drifts, drift{path: mf.Path, lockfile: lf, command: command, what: what})
		if c.driftSaid == nil {
			c.driftSaid = map[string]bool{}
		}
		c.driftSaid[text] = true
		c.add(Finding{Verdict: Unknown, File: mf.Path, Text: text})
	}
}

// outOfStep is where one package.json is out of step with its lockfile.
type outOfStep struct {
	lockfile string
	drifts   []project.Drift
}

// outOfStepOf is the project's OutOfStep, worked out once for each
// package.json where the answer is kept.
func (c *checker) outOfStepOf(mf project.ManifestFile) (string, []project.Drift) {
	if c.outOfSteps == nil {
		return c.p.OutOfStep(mf)
	}
	found, ok := c.outOfSteps[mf.Path]
	if !ok {
		found.lockfile, found.drifts = c.p.OutOfStep(mf)
		c.outOfSteps[mf.Path] = found
	}
	return found.lockfile, found.drifts
}

// holds says what a lockfile has in place of the version a rule asks for.
func holds(lockfilePath string, d project.Drift) string {
	if len(d.Locked) == 0 {
		return lockfilePath + " does not name it"
	}
	return fmt.Sprintf("%s holds %s", lockfilePath, strings.Join(d.Locked, " and "))
}

// looseInstall returns a build command that installs the packages of a
// package.json from its lockfile and does not keep to the lockfile when
// the two disagree, or "" when no workflow has one. A command run in
// another folder that happens to use the same lockfile is not one: it
// installs what that folder asks for.
func (c *checker) looseInstall(lockfilePath, manifestPath string) string {
	for _, wf := range c.p.Workflows {
		for _, job := range wf.Jobs {
			for _, in := range job.Installs {
				if in.Loose && !in.Outside && follows(c.p, in, lockfilePath) != no && follows(c.p, in, manifestPath) != no {
					return in.Command
				}
			}
		}
	}
	return ""
}

// assumedLength is how long a poisoned version is taken to have been
// downloadable when the incident does not record its removal.
const assumedLength = 72 * time.Hour

// through says by which packages of the project a package deep in the tree
// is reached.
func through(via []string) string {
	if len(via) < 2 {
		return ""
	}
	return " through " + strings.Join(via[:len(via)-1], " and then ")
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
					if !c.inc.AllVersions(pkg.Name) {
						if len(c.inc.Samples(pkg.Name)) == 0 {
							followed = false
							continue
						}
						if answer, _ := c.accepts(pkg.Name, pkg.Spec); answer == manifest.No {
							continue
						}
					}
					c.packageHit = true
					c.fetched = appendNew(c.fetched, in.Command)
					c.fetches = append(c.fetches, fetchHit{pkg: pkg.Name, path: wf.Path, job: job.ID, install: in})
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
					c.labels = appendNew(c.labels, ref.Name+"@"+ref.Ref)
					if c.asks == nil {
						c.asks = map[int]bool{}
					}
					c.asks[len(c.result.Findings)] = true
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
	var broken []string
	for _, problem := range c.p.Problems {
		// Test files are often broken on purpose.
		if c.testFile(problem.Path) {
			broken = append(broken, problem.Path)
			continue
		}
		c.add(Finding{Verdict: Unknown, File: problem.Path,
			Text: fmt.Sprintf("%s could not be read: %v", problem.Path, problem.Err)})
	}
	switch n := len(broken); {
	case n == 1:
		c.note("%s is in a folder of test files and could not be read; no build installs from it, so it is not counted", broken[0])
	case n > 1:
		sort.Strings(broken)
		c.note("%d files in folders of test files could not be read; no build installs from them, so they are not counted: %s",
			n, quoteList(broken, 3))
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
			installs := c.packageHit && c.reaches(wf.Path, &job)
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

				Environment: job.Environment,
			}
			if installs && scriptsMatter {
				off := job.ScriptsOff() || len(c.p.ScriptsOffConfig) > 0
				if !off {
					out.ScriptsHeldBy = c.heldBy()
					off = out.ScriptsHeldBy != ""
				}
				out.ScriptsOff = &off
			}
			if !job.Token.Stated || job.Token.All == "write-all" {
				c.looseToken = appendNew(c.looseToken, wf.Path)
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

// heldBy names the install program that would have left the install script
// of every poisoned package the files name unrun, or "" when one of them
// could have run: a lockfile that program does not govern, or a route that
// follows no lockfile.
func (c *checker) heldBy() string {
	if len(c.taken) == 0 || len(c.rules) > 0 || len(c.fetches) > 0 {
		return ""
	}
	by := ""
	for _, t := range c.taken {
		program, held := c.p.HoldsScripts(t.path, t.name)
		if !held {
			return ""
		}
		by = program
	}
	return by
}

// reaches reports whether a job would have fetched the poisoned package:
// it runs a command that fetches it fresh, or it installs from one of the
// files the findings rest on. In a project with several lockfiles, a job
// that installs from another one is left out.
func (c *checker) reaches(workflowPath string, job *workflow.Job) bool {
	for _, hit := range c.fetches {
		if hit.path == workflowPath && hit.job == job.ID {
			return true
		}
	}
	for _, in := range job.Installs {
		if in.Outside {
			continue
		}
		for _, t := range c.taken {
			if follows(c.p, in, t.path) != no {
				return true
			}
		}
		for _, hit := range c.rules {
			if follows(c.p, in, hit.path) != no {
				return true
			}
		}
	}
	return false
}

// follows reports whether an install command installs the packages of one
// file of the project: a lockfile, or a package.json that no lockfile
// governs. The answer is maybe when the workflow does not say which folder
// the command runs in.
func follows(p *project.Project, in workflow.Install, file string) answer {
	if in.Dir == "" {
		return maybe
	}
	dir := path.Dir(file)
	_, isLockfile := lockfile.KindOf(path.Base(file))
	if !strings.Contains(in.Dir, "${{") {
		if !isLockfile {
			// An install in a folder above it installs it too, as in a
			// workspace.
			if in.Dir == "." || in.Dir == dir || strings.HasPrefix(dir, in.Dir+"/") {
				return yes
			}
			return no
		}
		used, ok := p.LockfileFor(path.Join(in.Dir, "package.json"))
		switch {
		case ok && used == file:
			return yes
		case !p.HasLockfile(file):
			// A lockfile of an earlier commit that is gone now. Where the
			// commands of today run says nothing about it.
			return maybe
		}
		return no
	}

	// The folder holds an expression, such as the value of a build matrix,
	// which stands for any text.
	if workflow.SameName(in.Dir, dir) {
		return yes
	}
	if !isLockfile {
		return no
	}
	// A folder with no lockfile of its own uses the nearest one above it.
	// When the folders the expression can name have their own, they do not.
	for _, lf := range p.Lockfiles {
		if workflow.SameName(in.Dir, path.Dir(lf.Path)) {
			return no
		}
	}
	if fixed, _, _ := strings.Cut(in.Dir, "${{"); dir == "." || strings.HasPrefix(fixed, dir+"/") {
		return maybe
	}
	return no
}

// waitLimit is the longest gap between a version's release and a project
// taking it for which a waiting period of a few days would have helped.
const waitLimit = 7 * 24 * time.Hour

// advice says what would keep the project out of the next attack of this
// kind, from the ways this one reached it.
func (c *checker) advice() {
	say := func(format string, args ...any) {
		c.result.Advice = append(c.result.Advice, fmt.Sprintf(format, args...))
	}

	if c.noLockfile {
		say(`Commit a lockfile and install with "npm ci" (or the same in Yarn or pnpm), so builds install the recorded versions and not whatever is newest that day.`)
	}
	if len(c.loose) > 0 {
		say(`Install with a command that keeps to the lockfile ("npm ci", or "pnpm install --frozen-lockfile"). It stops when package.json and the lockfile disagree, where %q chooses new versions.`, c.loose[0])
	}

	// A waiting period only helps a project that took the version soon
	// after its release. Where the time is not known, that is still the
	// usual way in.
	for _, t := range c.taken {
		gap, known := c.sincePublished(t)
		if known && (gap < 0 || gap > waitLimit) {
			continue
		}
		kind, _ := lockfile.KindOf(t.path)
		text := fmt.Sprintf("Make installs wait a few days before taking a new version: %s.", waitSetting(kind))
		if known {
			text += fmt.Sprintf(" %s took %s %s %s after it was published.", t.path, t.name, t.version, roughly(gap))
		}
		say("%s", text)
		break
	}

	scriptsOn, holder, held := false, "", 0
	for _, job := range c.result.Jobs {
		if job.ScriptsOff == nil {
			continue
		}
		if !*job.ScriptsOff {
			scriptsOn = true
		}
		n := len(job.Secrets)
		if job.AllSecrets {
			n = allSecrets
		}
		if n > held {
			holder, held = job.Job, n
		}
	}
	// A settings file in the project does not reach a command that fetches
	// a package outside it, so this is only said for installs that follow
	// the project's own files.
	if scriptsOn && (len(c.taken) > 0 || c.noLockfile) {
		text := "Switch install scripts off: " + c.scriptsSetting() + "."
		if c.inc.RunsOnInstallOnly() {
			text += " This malware would not have run."
		} else {
			text += " Most malware of this kind starts from one."
		}
		say("%s", text)
	}

	for _, command := range c.fetched {
		say("Give %q an exact version, or add the package to devDependencies so the lockfile records it.", command)
	}
	for _, label := range c.labels {
		name, ref, _ := strings.Cut(label, "@")
		say("Name %s by a full commit ID, not the label %s, which can be moved to other code.", name, ref)
	}
	switch {
	case held == allSecrets:
		say("Keep secrets out of jobs that install packages: job %s is handed every secret the repository can use.", holder)
	case held > 0:
		say("Keep secrets out of jobs that install packages: job %s holds %d.", holder, held)
	}
	if len(c.looseToken) > 0 {
		files := make([]string, len(c.looseToken))
		for i, path := range c.looseToken {
			files[i] = strings.TrimPrefix(path, ".github/workflows/")
		}
		say(`Set "permissions:" in %s, so the built-in token is read-only unless a job needs more.`, strings.Join(files, ", "))
	}
}

// allSecrets stands for the count of a job that is handed every secret.
const allSecrets = 1 << 30

// sincePublished returns how long after its release a lockfile recorded a
// poisoned version, when both times are known.
func (c *checker) sincePublished(t taken) (time.Duration, bool) {
	if t.at.IsZero() {
		return 0, false
	}
	for i := range c.inc.Packages {
		p := &c.inc.Packages[i]
		if p.Name == t.name && p.Has(t.version) && p.Window.Start != nil {
			return t.at.Sub(*p.Window.Start), true
		}
	}
	return 0, false
}

func waitSetting(kind lockfile.Kind) string {
	switch kind {
	case lockfile.PNPM:
		return "minimumReleaseAge in pnpm's settings"
	case lockfile.Yarn:
		return "npmMinimalAgeGate in .yarnrc.yml (Yarn 4)"
	case lockfile.Bun:
		return "minimumReleaseAge in bunfig.toml"
	}
	return "min-release-age in .npmrc"
}

// scriptsSetting names the setting for the install programs the project
// uses.
func (c *checker) scriptsSetting() string {
	yarn, bun, other := false, false, len(c.p.Lockfiles) == 0
	for _, lf := range c.p.Lockfiles {
		switch lf.Kind {
		case lockfile.Yarn:
			yarn = true
		case lockfile.Bun:
			bun = true
		default:
			other = true
		}
	}
	var settings []string
	if other {
		settings = append(settings, "ignore-scripts=true in .npmrc")
	}
	for _, s := range []struct {
		used          bool
		setting, name string
	}{{yarn, "enableScripts: false in .yarnrc.yml", "Yarn"}, {bun, "ignoreScripts = true under [install] in bunfig.toml", "Bun"}} {
		switch {
		case !s.used:
		case yarn && bun || other:
			settings = append(settings, s.setting+" for "+s.name)
		default:
			settings = append(settings, s.setting)
		}
	}
	return strings.Join(settings, ", and ")
}

// roughly puts a length of time in words.
func roughly(d time.Duration) string {
	switch {
	case d < time.Hour:
		return "less than an hour"
	case d < 48*time.Hour:
		return "about " + plural(int(d.Round(time.Hour)/time.Hour), "hour", "hours")
	}
	return fmt.Sprintf("about %d days", int(d.Round(24*time.Hour)/(24*time.Hour)))
}

func appendNew(list []string, item string) []string {
	for _, have := range list {
		if have == item {
			return list
		}
	}
	return append(list, item)
}

// versionInRule finds the exact versions a version rule mentions, as in
// "^1.1.0" or ">=1.0.5 <1.3.0".
var versionInRule = regexp.MustCompile(`\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?`)

// accepts reports whether a version rule accepts a poisoned version of the
// package. A run of poisoned versions cannot be listed, so the rule is tried
// against the two ends of the run and against the versions the rule itself
// mentions, which are where a rule and a run usually meet.
func (c *checker) accepts(name, spec string) (manifest.Answer, string) {
	candidates := c.inc.Samples(name)
	for _, v := range versionInRule.FindAllString(spec, -1) {
		if c.inc.IsBad(name, v) {
			candidates = append(candidates, v)
		}
	}
	return allowsAny(spec, candidates)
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
