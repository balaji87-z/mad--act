package check

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/workflow"
)

// Records is what GitHub's build records say about one project, as far as
// they matter for one incident.
type Records struct {
	// Complete is set when GitHub still holds a build of the project from
	// before the attack began, so the list of builds since then has no gap
	// at its start. GitHub deletes old builds, and without this an empty
	// list proves nothing.
	Complete bool
	// Problem says why the records could not be read, when they could not.
	Problem string
	// Runs are the builds that were read, oldest first.
	Runs []Run
	// Kept counts the builds among them that GitHub no longer holds and
	// that come from the record the tool kept itself.
	Kept int
	// Elsewhere is what systems other than GitHub Actions reported on the
	// commits whose lockfile names a poisoned version: a build on another
	// build system, most often. The tool cannot read what they installed.
	Elsewhere []Elsewhere
}

// Elsewhere is one report by a system other than GitHub Actions.
type Elsewhere struct {
	Commit string
	// Name is the name the system gave its report, such as "ci/circleci:
	// build", and System the system, where GitHub records it.
	Name, System string
	State        string
	At           time.Time
}

// Run is one build.
type Run struct {
	Number int
	URL    string
	// Workflow is the workflow file the build ran, as a path inside the
	// project.
	Workflow string
	Commit   string
	Started  time.Time
	// Files is the project as the build's commit left it, or nil when the
	// commit could not be read.
	Files *project.Project
	Jobs  []RunJob
}

// RunJob is one job of a build, under the name GitHub shows for it.
type RunJob struct {
	Name       string
	Conclusion string
	Started    time.Time
	Ended      time.Time
	Steps      []RunStep
	// Log is nil when the job's log was not asked for.
	Log *Log
}

type RunStep struct {
	Name       string
	Conclusion string
}

// Log is what was looked for in the log of one job.
type Log struct {
	// Gone is set when GitHub no longer holds the log.
	Gone bool
	// Actions is the commit the job downloaded for each build step it
	// used, by "owner/repo@ref" in lower case.
	Actions map[string]string
	// Traces are the traces of malware that the log contains, out of the
	// ones the incidents name.
	Traces map[string]bool
	// Lists are the lists of installed packages that the job printed, as
	// "npm ls --all" does, and Installed is what they name: the versions
	// of each package, by name.
	Lists     []Listing
	Installed map[string][]string
}

// Listing is one list of installed packages in a job's log.
type Listing struct {
	Manager string `json:"manager"` // npm, pnpm or yarn
	// Global is set for a list of the packages installed for the whole
	// machine, and not for the project.
	Global bool `json:"global,omitempty"`
	// Full is set when the list holds every package, also the ones that
	// other packages brought in. Only a full list shows that a package is
	// absent.
	Full bool `json:"full,omitempty"`
	// Partial is set when the command asked for a part of the packages.
	Partial bool `json:"partial,omitempty"`
}

// listed reports whether the job printed a full list of the packages an
// install put in place: the project's own, or the machine's for a global
// install.
func (l *Log) listed(global bool) bool {
	if l == nil {
		return false
	}
	for _, list := range l.Lists {
		if list.Full && list.Global == global {
			return true
		}
	}
	return false
}

func (j *RunJob) ran() bool {
	return j.Conclusion != "skipped" && (len(j.Steps) > 0 || !j.Started.IsZero())
}

// when is the moment the job fetched its packages and build steps, as near
// as the record gives it.
func (j *RunJob) when(run *Run) time.Time {
	if !j.Started.IsZero() {
		return j.Started
	}
	return run.Started
}

// outcome returns how a step of the workflow file ended in a job, under the
// name GitHub shows for the step: "success", "failure", "skipped" and so on,
// or "" when the record has no step of that name.
func (j *RunJob) outcome(shown string) string {
	for _, step := range j.Steps {
		if workflow.SameName(shown, step.Name) {
			if step.Conclusion == "" {
				return "unfinished"
			}
			return step.Conclusion
		}
	}
	return ""
}

type answer int

const (
	no answer = iota
	maybe
	yes
)

// finished reports whether a step of the workflow ran to its end in a job.
// When the record does not name the step, the job's own result stands in.
func (j *RunJob) finished(shown string) answer {
	switch j.outcome(shown) {
	case "success":
		return yes
	case "":
		if j.Conclusion == "success" {
			return yes
		}
		return maybe
	case "skipped":
		return no
	}
	// A step that failed or was cut short may have got as far as running
	// the code it fetched.
	return maybe
}

// installed reports whether the job installed the packages of one file of
// the project as its commit left it: a lockfile, or a package.json that no
// lockfile governs. When the answer is maybe, unsure says whether that is
// because the workflow does not say which folder the install ran in, and
// not because the install did not finish.
func installed(files *project.Project, job *RunJob, wj *workflow.Job, file string) (got answer, unsure bool) {
	return installedWith(files, job, wj, file, false)
}

// installedWith is installed, counting only the commands that do not keep
// to the lockfile when looseOnly is set.
func installedWith(files *project.Project, job *RunJob, wj *workflow.Job, file string, looseOnly bool) (got answer, unsure bool) {
	for _, in := range wj.Installs {
		if in.Outside || (looseOnly && !in.Loose) {
			continue
		}
		from, ended := follows(files, in, file), job.finished(in.Shown)
		if a := min(from, ended); a > got {
			got, unsure = a, a == maybe && ended == yes
		}
	}
	return got, unsure
}

// exposure is one job of one build that ran the poisoned code, or may have.
type exposure struct {
	verdict Verdict
	// before and after go round the number of builds in the finding:
	// before + "2 builds" + after.
	before, after string
	// why is the same in a few words, for the list of jobs.
	why          string
	pkg, version string
	// scripts is set when install scripts decide whether the code ran.
	scripts bool
	// heldBy names the install program that left the package's install
	// script unrun, when it did.
	heldBy string

	run   *Run
	job   *RunJob
	path  string
	wj    *workflow.Job // nil for a job the workflow file does not name
	files *project.Project
}

// ruleHit is a version rule that accepts a poisoned version where no
// lockfile records what was installed.
type ruleHit struct {
	pkg, version, path string
	// spec is the version rule as the file writes it.
	spec string
	// loose is the build command that does not keep to the lockfile, when
	// the project has a lockfile and package.json has moved on from it.
	loose string
}

// fetchHit is a build command that fetches a poisoned package fresh.
type fetchHit struct {
	pkg, path, job string
	install        workflow.Install
}

// records adds what the build records show to what the files say.
func (c *checker) records(rec *Records) {
	fromFiles := c.verdict()
	c.listedClean = map[*Run]bool{}
	c.unrecordedListed, c.unrecordedOpen = map[string]int{}, map[string]int{}
	at := map[*project.Project]*checker{}
	blind := map[string]int{}
	// clean counts the builds that used a suspect label and got clean code.
	clean := map[string]int{}

	for i := range rec.Runs {
		run := &rec.Runs[i]
		var wf *workflow.File
		if run.Files != nil {
			wf = run.Files.Workflow(run.Workflow)
		}
		if run.Files == nil {
			blind["ran on a commit that could not be read"]++
		}
		if wf == nil {
			// Either that, or a workflow GitHub runs by itself, such as the
			// one that publishes a website, which does not install the
			// project's packages. Its logs are still searched.
			c.traces(run, nil)
			continue
		}
		sub := at[run.Files]
		if sub == nil {
			sub = &checker{inc: c.inc, p: run.Files, opts: c.opts}
			sub.files(nil)
			at[run.Files] = sub
		}

		// A reason is counted once for a build, however many of its jobs
		// it holds for.
		why := map[string]bool{}
		named := make([]bool, len(run.Jobs))
		for w := range wf.Jobs {
			wj := &wf.Jobs[w]
			for j := range run.Jobs {
				job := &run.Jobs[j]
				if !wj.Shows(job.Name) {
					continue
				}
				named[j] = true
				if !job.ran() {
					continue
				}
				if wj.Reusable != "" {
					why["handed over to a workflow kept in another file, which the tool does not follow"] = true
					continue
				}
				if use := c.expose(sub, run, job, wf.Path, wj); use != "" {
					clean[use]++
				}
			}
		}
		for j := range run.Jobs {
			if !named[j] && run.Jobs[j].ran() {
				why["had a job that the workflow file at its commit does not name"] = true
			}
		}
		for reason := range why {
			blind[reason]++
		}
		c.traces(run, wf)
	}

	var uses []string
	for use := range clean {
		uses = append(uses, use)
	}
	sort.Strings(uses)
	for _, use := range uses {
		c.note("%s %s during the attack and got a commit that the incident does not name as bad, going by the build log; not counted",
			plural(clean[use], "build ran", "builds ran"), use)
	}
	if len(blind) > 0 {
		var reasons []string
		for reason, n := range blind {
			reasons = append(reasons, fmt.Sprintf("%d %s", n, reason))
		}
		sort.Strings(reasons)
		c.note("some builds could not be checked: %s", strings.Join(reasons, "; "))
	}

	if len(rec.Elsewhere) > 0 {
		c.note("%s", elsewhere(rec.Elsewhere))
	}
	if rec.Kept > 0 {
		c.note("%s read here %s no longer on GitHub; %s from the record this tool kept at the time, which holds how each step ended and not the whole log",
			plural(rec.Kept, "build", "builds"), isAre(rec.Kept), itThey(rec.Kept))
	}
	c.findingsFor(c.exposures)
	c.findingsFor(c.open)
	c.dropAnswered()
	switch {
	case rec.Problem != "":
		// For a project the files clear, the report says this once for
		// the whole scan and not under every project.
		if fromFiles >= Possible {
			c.note("the build records could not be read (%s), so this comes from the files alone", rec.Problem)
		}
	case !rec.Complete && (len(c.exposures) > 0 || fromFiles >= Possible):
		text := "GitHub holds no build of this project from before the attack began. It deletes old builds, after 90 days unless the organisation chose another period."
		if len(c.exposures) > 0 {
			c.note("%s Earlier builds that ran the poisoned code may be missing here.", text)
		} else {
			c.note("%s So the records cannot show whether a build ran the poisoned code, and this comes from the files alone.", text)
		}
	case len(c.exposures) == 0 && len(blind) == 0 && fromFiles >= Possible:
		c.ruledOut()
	}
	if rec.Problem == "" && rec.Complete && len(blind) == 0 {
		c.settledByLists()
		c.settledByBuilds()
	}
}

// settledByBuilds drops the finding that a package.json out of step with
// its lockfile leaves open. With complete records, every build that ran
// during the attack was looked at on its own commit, and one that installed
// on such a commit has its own finding.
func (c *checker) settledByBuilds() {
	kept := c.result.Findings[:0]
	for _, f := range c.result.Findings {
		if f.Verdict != Unknown || !c.driftSaid[f.Text] {
			kept = append(kept, f)
		}
	}
	c.result.Findings = kept
}

// settledByLists drops the finding that a package.json without a lockfile
// leaves open, when every build that installed from it during the attack
// printed a full list of what it had installed. A poisoned version in such
// a list is reported as an exposure, so what is left names none.
func (c *checker) settledByLists() {
	if len(c.exposures) > 0 {
		return
	}
	kept := c.result.Findings[:0]
	for _, f := range c.result.Findings {
		n := c.unrecordedListed[f.File]
		if f.Verdict != Unknown || n == 0 || c.unrecordedOpen[f.File] > 0 || !c.isUnrecorded(f.File) {
			kept = append(kept, f)
			continue
		}
		builds := "the one build that installed from it during the attack printed the list of what it had installed, which names no poisoned version"
		if n > 1 {
			builds = fmt.Sprintf("the %d builds that installed from it during the attack each printed the list of what they had installed, none of which names a poisoned version", n)
		}
		c.note("%s has no lockfile, so the files do not record what its packages bring in; %s", f.File, builds)
	}
	c.result.Findings = kept
}

func (c *checker) isUnrecorded(file string) bool {
	for _, have := range c.unrecorded {
		if have == file {
			return true
		}
	}
	return false
}

// dropAnswered removes the findings from the files that only ask a question
// ("the files cannot show whether a build ran then") once the build records
// have answered it for the same build step.
func (c *checker) dropAnswered() {
	answered := map[string]bool{}
	for i := range c.exposures {
		answered[c.exposures[i].pkg] = true
	}
	kept := c.result.Findings[:0]
	for i, f := range c.result.Findings {
		if c.asks[i] && answered[f.Package] {
			continue
		}
		kept = append(kept, f)
	}
	c.result.Findings = kept
	c.asks = nil
}

// expose records what one job of one build did with the poisoned code. When
// the job's log shows that a suspect label gave it clean code, it returns
// the build step and label.
func (c *checker) expose(sub *checker, run *Run, job *RunJob, path string, wj *workflow.Job) (clean string) {
	when := job.when(run)
	add := func(e exposure) {
		e.run, e.job, e.path, e.wj, e.files = run, job, path, wj, run.Files
		c.exposures = append(c.exposures, e)
	}

	// A lockfile that names the poisoned version, and an install from it.
	// The time does not matter: a cache or a mirror can hand the version
	// out after the public store removed it.
	type version struct{ name, version string }
	got := map[version]answer{}
	unsure := map[version]bool{}
	// held names the install program that leaves the version's install
	// script unrun, and ran is set once a lockfile the job may have
	// installed from is one where nothing does.
	held := map[version]string{}
	ran := map[version]bool{}
	var order []version
	for _, t := range sub.taken {
		v := version{t.name, t.version}
		if _, seen := got[v]; !seen {
			order = append(order, v)
		}
		a, folder := installed(run.Files, job, wj, t.path)
		if a > got[v] {
			got[v], unsure[v] = a, folder
		}
		if a != no {
			if by, ok := run.Files.HoldsScripts(t.path, t.name); ok {
				held[v] = by
			} else {
				ran[v] = true
			}
		}
	}
	for _, v := range order {
		by := held[v]
		if ran[v] {
			by = ""
		}
		switch {
		case got[v] == yes:
			add(exposure{verdict: Confirmed, pkg: v.name, version: v.version, scripts: true, heldBy: by, why: "installed it",
				after: fmt.Sprintf(" installed %s %s", v.name, v.version)})
		case got[v] == maybe && unsure[v]:
			add(exposure{verdict: Possible, pkg: v.name, version: v.version, scripts: true, heldBy: by, why: "may have installed it",
				after: fmt.Sprintf(" installed packages while a lockfile named %s %s; the workflow does not say which folder the install ran in, so which lockfile it used is not known", v.name, v.version)})
		case got[v] == maybe:
			add(exposure{verdict: Possible, pkg: v.name, version: v.version, scripts: true, heldBy: by, why: "may have installed it",
				after: fmt.Sprintf(" started to install %s %s and the record does not show the install finishing", v.name, v.version)})
		}
	}
	// The job's own list of what it had installed. It is the strongest
	// record there is, and the only one for a project without a lockfile.
	inList := map[string]bool{}
	if job.Log != nil {
		for _, name := range c.inc.PackageNames() {
			for _, v := range job.Log.Installed[name] {
				if !c.inc.IsBad(name, v) {
					continue
				}
				inList[name] = true
				if got[version{name, v}] == yes {
					continue
				}
				got[version{name, v}] = yes
				add(exposure{verdict: Confirmed, pkg: name, version: v, scripts: true, why: "installed it",
					after: fmt.Sprintf(" listed %s %s among the installed packages", name, v)})
			}
		}
	}
	// No lockfile, a version rule that allows the poisoned version, and an
	// install while it could be downloaded.
	for _, hit := range sub.rules {
		v := version{hit.pkg, hit.version}
		if _, seen := got[v]; seen || inList[hit.pkg] || !c.inc.PackageWindow(hit.pkg).Holds(when) {
			continue
		}
		if a, _ := installedWith(run.Files, job, wj, hit.path, hit.loose != ""); a == no {
			continue
		}
		if job.Log.listed(false) {
			c.listedClean[run] = true
			continue
		}
		got[v] = maybe
		what := hit.pkg + " " + hit.version
		if hit.version == "" {
			what = "the poisoned " + hit.pkg
		}
		after := fmt.Sprintf(" installed packages without a lockfile while %s could be downloaded", what)
		if hit.loose != "" {
			c.loose = appendNew(c.loose, hit.loose)
			after = fmt.Sprintf(" ran %q while %s could be downloaded, on a commit where %s asked for a version that its lockfile did not hold; the command does not keep to the lockfile then",
				hit.loose, what, hit.path)
		}
		add(exposure{verdict: Possible, pkg: hit.pkg, version: hit.version, scripts: true, why: "may have installed it", after: after})
	}

	// A package.json that had moved on from its lockfile, and an install
	// that does not keep to the lockfile then: nothing records what it
	// chose.
	for _, d := range sub.drifts {
		if a, _ := installedWith(run.Files, job, wj, d.path, true); a == no || !c.inc.Span().Holds(when) {
			continue
		}
		if job.Log.listed(false) {
			continue
		}
		c.open = append(c.open, exposure{verdict: Unknown, run: run, job: job, path: path, wj: wj, files: run.Files,
			after: fmt.Sprintf(" ran %q during the attack, on a commit where %s asked for %s that %s did not hold; the command then chooses versions afresh, and what those brought in is not recorded",
				d.command, d.path, d.what, d.lockfile)})
	}

	// A package.json without a lockfile, whose packages bring in others
	// that nothing records: a full list from the build settles it.
	for _, file := range sub.unrecorded {
		if a, _ := installed(run.Files, job, wj, file); a == no || !c.inc.Span().Holds(when) {
			continue
		}
		if job.Log.listed(false) {
			c.unrecordedListed[file]++
		} else {
			c.unrecordedOpen[file]++
		}
	}

	for _, hit := range sub.fetches {
		if hit.path != path || hit.job != wj.ID || inList[hit.pkg] || !c.inc.PackageWindow(hit.pkg).Holds(when) || job.finished(hit.install.Shown) == no {
			continue
		}
		// A command that runs a package once, such as npx, leaves nothing
		// behind for a list to show.
		if hit.install.Manager != "npx" && job.Log.listed(hit.install.Global) {
			c.listedClean[run] = true
			continue
		}
		add(exposure{verdict: Possible, pkg: hit.pkg, why: "may have fetched it",
			after: fmt.Sprintf(" ran %q, which fetches %s fresh, while the poisoned version could be downloaded", hit.install.Command, hit.pkg)})
	}

	for _, ref := range wj.Actions {
		bad := c.inc.Action(ref.Name)
		if bad == nil || job.outcome(ref.Shown) == "skipped" {
			continue
		}
		switch {
		case ref.Pinned && bad.HasCommit(ref.Ref):
			add(exposure{verdict: Confirmed, pkg: ref.Name, version: ref.Ref, why: "ran the build step",
				after: fmt.Sprintf(" ran %s pinned to the bad commit %s", ref.Name, short(ref.Ref))})
		case !ref.Pinned && bad.TagMoved(ref.Ref) && bad.Window.Holds(when):
			commit := ""
			if job.Log != nil {
				commit = job.Log.Actions[actionKey(ref)]
			}
			use := ref.Name + "@" + ref.Ref
			switch {
			case commit != "" && bad.HasCommit(commit):
				add(exposure{verdict: Confirmed, pkg: ref.Name, version: ref.Ref, why: "ran the build step",
					after: fmt.Sprintf(" ran %s while that label pointed at the bad commit %s, which the build log names", use, short(commit))})
			case commit != "" && len(bad.Commits) > 0:
				clean = use
			case commit != "":
				add(exposure{verdict: Possible, pkg: ref.Name, version: ref.Ref, why: "may have run the build step",
					after: fmt.Sprintf(" ran %s during the attack; the incident names no bad commit to compare the logs with", use)})
			default:
				missing := "was not read"
				if job.Log != nil && job.Log.Gone {
					missing = "is no longer on GitHub"
				}
				add(exposure{verdict: Possible, pkg: ref.Name, version: ref.Ref, why: "may have run the build step",
					after: fmt.Sprintf(" ran %s while that label pointed at bad code; the log that names the code they ran %s", use, missing)})
			}
		}
	}
	return clean
}

// actionKey is how a job's log names a build step it downloaded: the
// repository and the label, without any folder inside the repository.
func actionKey(ref workflow.ActionRef) string {
	parts := strings.SplitN(ref.Name, "/", 3)
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return strings.ToLower(strings.Join(parts, "/")) + "@" + ref.Ref
}

// traces looks in the logs of one build for the traces the incident names.
func (c *checker) traces(run *Run, wf *workflow.File) {
	type trace struct {
		text, kind string
		verdict    Verdict
	}
	var wanted []trace
	for _, domain := range c.inc.Traces.Domains {
		wanted = append(wanted, trace{domain, "a web address this malware contacts", Confirmed})
	}
	for _, text := range c.inc.Traces.Strings {
		wanted = append(wanted, trace{text, "a trace of this malware", Confirmed})
	}
	// A file name is weaker evidence: other programs can use the same one.
	for _, file := range c.inc.Traces.Files {
		wanted = append(wanted, trace{file, "the name of a file this malware leaves", Possible})
	}
	for j := range run.Jobs {
		job := &run.Jobs[j]
		if job.Log == nil {
			continue
		}
		for _, t := range wanted {
			if !job.Log.Traces[t.text] {
				continue
			}
			e := exposure{verdict: t.verdict, why: "left a trace in its log", run: run, job: job, path: run.Workflow, files: run.Files,
				before: fmt.Sprintf("%q, %s, is in the log of ", t.text, t.kind)}
			if wf != nil {
				for w := range wf.Jobs {
					if wf.Jobs[w].Shows(job.Name) {
						e.wj = &wf.Jobs[w]
						break
					}
				}
			}
			c.exposures = append(c.exposures, e)
		}
	}
}

// findingsFor turns exposures into findings, one for each thing that was
// found, however many builds it was found in.
func (c *checker) findingsFor(exposures []exposure) {
	type group struct {
		first, last *exposure
		runs        map[*Run]bool
	}
	groups := map[string]*group{}
	var order []string
	for i := range exposures {
		e := &exposures[i]
		key := e.before + "\x00" + e.after
		g := groups[key]
		if g == nil {
			g = &group{first: e, last: e, runs: map[*Run]bool{}}
			groups[key] = g
			order = append(order, key)
		}
		g.runs[e.run] = true
		// By the time that is printed for each, so that the first never
		// reads as later than the last.
		if when := e.job.when(e.run); when.Before(g.first.job.when(g.first.run)) {
			g.first = e
		} else if when.After(g.last.job.when(g.last.run)) {
			g.last = e
		}
	}
	for _, key := range order {
		g := groups[key]
		e := g.first
		n := len(g.runs)
		text := e.before + plural(n, "build", "builds") + e.after
		links := []string{e.run.URL}
		if n == 1 {
			text += ": " + describeRun(e.run, e.job)
		} else {
			text += fmt.Sprintf(". The first was %s, the last %s", describeRun(e.run, e.job), describeRun(g.last.run, g.last.job))
			links = append(links, g.last.run.URL)
		}
		first, last := e.job.when(e.run).UTC(), g.last.job.when(g.last.run).UTC()
		c.add(Finding{Verdict: e.verdict, Text: text, Package: e.pkg, Version: e.version, Builds: n, Links: links, First: &first, Last: &last})
	}
}

func describeRun(run *Run, job *RunJob) string {
	return fmt.Sprintf("build %d of %s on %s", run.Number, strings.TrimPrefix(run.Workflow, ".github/workflows/"),
		job.when(run).UTC().Format("2006-01-02 at 15:04 UTC"))
}

// ruledOut is called when the files allowed or named the poisoned code and
// complete build records show that no build ran it.
func (c *checker) ruledOut() {
	var kept []Finding
	var was []string
	listed := false
	for _, f := range c.result.Findings {
		switch f.Verdict {
		case Possible:
			was = append(was, f.Text)
			continue
		case Listed:
			listed = true
		}
		kept = append(kept, f)
	}
	c.result.Findings = kept
	const records = "GitHub's build records go back past the start of the attack"
	if len(was) > 0 {
		c.result.RuledOut = true
		text := was[0]
		if len(was) > 1 {
			text += fmt.Sprintf(" (and %d more like it)", len(was)-1)
		}
		shown := " and show no build that could have fetched the poisoned code"
		switch n := len(c.listedClean); {
		case n == 1:
			shown = ", and the one build that installed during the attack printed the list of what it had installed, which does not name the poisoned version"
		case n > 1:
			shown = fmt.Sprintf(", and the %d builds that installed during the attack each printed the list of what they had installed, none of which names the poisoned version", n)
		}
		c.note("going by the files alone this would be POSSIBLE: %s. %s%s, so builds are ruled out.", text, records, shown)
	}
	if listed {
		c.noBuild = true
		text := records + " and show no build that ran the poisoned code, so no build secrets are listed."
		if c.packageHit {
			text += " A lockfile gets a version when someone installs it, so check the computer of whoever committed it."
		}
		c.note("%s", text)
	}
}

// jobsThatRan lists the jobs that the build records show ran the poisoned
// code, or may have, with what each could reach.
func (c *checker) jobsThatRan() {
	type entry struct {
		job    Job
		runs   map[*Run]bool
		whys   []string
		wj     *workflow.Job
		latest time.Time
		// scriptsOn is set once a build of the job had install scripts on.
		scripts, scriptsOn bool
		heldBy             string
	}
	entries := map[[2]string]*entry{}
	var order [][2]string
	unnamed := map[string]bool{}
	for i := range c.exposures {
		e := &c.exposures[i]
		if e.wj == nil {
			unnamed[fmt.Sprintf("job %q of %s", e.job.Name, strings.TrimPrefix(e.path, ".github/workflows/"))] = true
			continue
		}
		key := [2]string{e.path, e.wj.ID}
		en := entries[key]
		if en == nil {
			en = &entry{runs: map[*Run]bool{}, job: Job{Workflow: e.path, Job: e.wj.Label()}}
			entries[key] = en
			order = append(order, key)
		}
		en.runs[e.run] = true
		en.whys = appendNew(en.whys, e.why)
		for _, name := range e.wj.Secrets {
			en.job.Secrets = appendNew(en.job.Secrets, name)
		}
		en.job.AllSecrets = en.job.AllSecrets || e.wj.AllSecrets
		if e.scripts {
			en.scripts = true
			switch {
			case e.wj.ScriptsOff() || len(e.files.ScriptsOffConfig) > 0:
			case e.heldBy != "":
				en.heldBy = e.heldBy
			default:
				en.scriptsOn = true
			}
		}
		// The workflow file can change between builds; the newest build's
		// version of the job describes the token and the environment.
		if when := e.job.when(e.run); en.wj == nil || when.After(en.latest) {
			en.wj, en.latest = e.wj, when
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i][0] < order[j][0] })
	for _, key := range order {
		en := entries[key]
		job := en.job
		sort.Strings(job.Secrets)
		job.Why = fmt.Sprintf("%s in %s", strings.Join(en.whys, ", "), plural(len(en.runs), "build", "builds"))
		job.Token = en.wj.Token.Describe()
		job.CloudKeys = en.wj.Token.CanRequestCloudKeys()
		job.Environment = en.wj.Environment
		if en.scripts {
			off := !en.scriptsOn
			job.ScriptsOff = &off
			if off {
				job.ScriptsHeldBy = en.heldBy
			}
		}
		if !en.wj.Token.Stated || en.wj.Token.All == "write-all" {
			c.looseToken = appendNew(c.looseToken, job.Workflow)
		}
		c.result.Jobs = append(c.result.Jobs, job)
	}
	c.result.JobsRan = true
	if len(unnamed) > 0 {
		var names []string
		for name := range unnamed {
			names = append(names, name)
		}
		sort.Strings(names)
		c.note("the secrets of %s are not listed, because the workflow file at that commit does not name the job", strings.Join(names, ", "))
	}
}

// atRiskUntil is the last moment the secrets in reach were exposed.
func (c *checker) atRiskUntil() *time.Time {
	var last time.Time
	for i := range c.exposures {
		e := &c.exposures[i]
		end := e.job.Ended
		if end.IsZero() {
			end = e.job.when(e.run)
		}
		if end.After(last) {
			last = end
		}
	}
	if !last.IsZero() {
		return &last
	}
	span := c.inc.Span()
	if span.End != nil {
		return span.End
	}
	return span.Start
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func itThey(n int) string {
	if n == 1 {
		return "it comes"
	}
	return "they come"
}

// elsewhere says which other systems reported on the commits whose lockfile
// names the poisoned version.
func elsewhere(reports []Elsewhere) string {
	const shown = 4
	var items []string
	for i, r := range reports {
		if i == shown {
			break
		}
		item := fmt.Sprintf("%q", r.Name)
		if r.System != "" && !strings.Contains(strings.ToLower(r.Name), strings.ToLower(r.System)) {
			item += " of " + r.System
		}
		if r.State != "" {
			item += " (" + r.State + ")"
		}
		item += " on commit " + short(r.Commit)
		if !r.At.IsZero() {
			item += " on " + r.At.UTC().Format("2006-01-02 at 15:04 UTC")
		}
		items = append(items, item)
	}
	text := "systems other than GitHub Actions reported on the commits whose lockfile names the poisoned version, and if one of them is a build, the tool cannot read what it installed: " +
		strings.Join(items, "; ")
	if extra := len(reports) - shown; extra > 0 {
		text += fmt.Sprintf("; and %d more", extra)
	}
	return text
}
