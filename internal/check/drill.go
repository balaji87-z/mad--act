package check

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/workflow"
)

// Pretend is the attack a fire drill pretends: one package that turns out
// to be poisoned, in every version or in the versions named. Nothing about
// it is taken from a real attack.
type Pretend struct {
	Package string `json:"package"`
	// Versions are the versions pretended to be poisoned. Without one, every
	// version is: the one a project has now and the next one it takes.
	Versions []string `json:"versions,omitempty"`
}

// Describe names what is pretended to be poisoned.
func (p Pretend) Describe() string {
	if len(p.Versions) == 0 {
		return "every version of " + p.Package
	}
	return p.Package + " " + strings.Join(p.Versions, ", ")
}

// incident is the pretended attack in the form the check of a real one
// reads. It has no time: a drill asks what the files and builds of today
// would do.
func (p Pretend) incident() *incident.Incident {
	return &incident.Incident{
		ID:     "drill",
		Title:  "fire drill for " + p.Package,
		Target: incident.TargetBuildSecrets,
		Packages: []incident.Package{{Ecosystem: "npm", Name: p.Package, Versions: p.Versions,
			AllVersions: len(p.Versions) == 0}},
	}
}

// State is what a drill found for one project. Higher is worse.
type State int

const (
	// NotExposed: the project's files rule the package out.
	NotExposed State = iota
	// NotRecorded: the files do not record enough to say either way.
	NotRecorded
	// UsesIt: the files name or allow the package, and no build job that
	// the tool can read installs it.
	UsesIt
	// Exposed: a build job would install the package.
	Exposed
)

func (s State) String() string {
	return [...]string{"CLEAR", "UNKNOWN", "USES IT", "EXPOSED"}[s]
}

func (s State) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// When a build would install a version of the package that is released
// today.
const (
	AtNextBuild  = "at the next build"
	WithLockfile = "when the lockfile is updated"
	WithCommand  = "when the command is changed"
)

// Way is one way the package gets into the builds of a project.
type Way struct {
	Text    string `json:"text"`
	File    string `json:"file"`
	Version string `json:"version,omitempty"`
	// NewRelease says when a build that comes in this way would install a
	// version released today: AtNextBuild, WithLockfile or WithCommand.
	NewRelease string `json:"takes_a_new_release"`
}

// DrillJob is a build job that would run the package, with what it could
// reach from inside it.
type DrillJob struct {
	Job
	// Builds counts the builds read in which the job ran an install of the
	// package, and Last is when the last of them ran. They are only filled
	// in when build records were read.
	Builds  int        `json:"builds"`
	Last    *time.Time `json:"last_build,omitempty"`
	LastURL string     `json:"last_build_link,omitempty"`
}

// RecentBuilds is what the build records of the last days show about one
// project in a drill.
type RecentBuilds struct {
	Days int `json:"days"`
	// Read counts the builds that were read, and Held the builds GitHub
	// holds for those days when that is more.
	Read int `json:"read"`
	Held int `json:"held,omitempty"`
	// Installed counts the builds read in which a job ran an install of
	// the package.
	Installed int        `json:"ran_an_install_of_it"`
	Last      *time.Time `json:"last_build,omitempty"`
	LastURL   string     `json:"last_build_link,omitempty"`
	// Unread counts the builds whose commit could not be read.
	Unread int `json:"on_a_commit_that_could_not_be_read,omitempty"`
	// Problem says why the records could not be read, when they could not.
	Problem string `json:"not_read,omitempty"`
}

// Exposure is what a drill found for one project.
type Exposure struct {
	Project string `json:"project"`
	Path    string `json:"path"`
	State   State  `json:"state"`
	Ways    []Way  `json:"ways,omitempty"`
	// Open are the reasons the files do not say whether the project
	// installs the package.
	Open []string   `json:"not_recorded,omitempty"`
	Jobs []DrillJob `json:"jobs,omitempty"`
	// Advice says what would make the exposure smaller.
	Advice []string `json:"advice,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	// Builds is nil when no build records were asked for.
	Builds *RecentBuilds `json:"recent_builds,omitempty"`
	// Stored is what GitHub records about the secrets in reach, StoredRead
	// is set when GitHub was asked and answered, and StoredUnread says why
	// it did not. A project that was read from disk has none of the three.
	Stored       []Stored `json:"stored_secrets,omitempty"`
	StoredRead   bool     `json:"stored_secrets_read,omitempty"`
	StoredUnread string   `json:"stored_secrets_unread,omitempty"`
}

// Recent is the build records a drill reads: the builds of the last days.
type Recent struct {
	Days int
	// Runs are the builds that were read, and Total is how many GitHub
	// holds for those days.
	Runs  []Run
	Total int
	// Problem says why the records could not be read, when they could not.
	Problem string
}

// Drill works out what would happen to one project if the package were
// poisoned today: how the package gets into its builds, which jobs would
// run it and what those jobs hold. It reads the project's files as they
// are now, and nothing of their past. recent may be nil.
func (o Options) Drill(pretend Pretend, p *project.Project, recent *Recent) Exposure {
	return o.drill(pretend, p, recent, nil)
}

// drill is Drill. kept, when it is not nil, holds what the project's files
// say whichever package is pretended, for the drills of the same project
// that follow.
func (o Options) drill(pretend Pretend, p *project.Project, recent *Recent, kept map[string]outOfStep) Exposure {
	c := &checker{inc: pretend.incident(), p: p, opts: Options{Now: o.Now}, result: Result{Project: p.Name, Path: p.Root}, outOfSteps: kept}
	c.files(nil)
	verdict := c.verdict()
	if verdict >= Possible {
		c.jobs()
		c.advice()
	}

	ex := Exposure{Project: p.Name, Path: p.Root, Ways: c.ways(), Advice: c.result.Advice}
	for _, f := range c.result.Findings {
		if f.Verdict == Unknown {
			ex.Open = append(ex.Open, f.Text)
		}
	}
	for _, job := range c.result.Jobs {
		ex.Jobs = append(ex.Jobs, DrillJob{Job: job})
	}
	switch {
	case verdict >= Possible && len(ex.Jobs) > 0:
		ex.State = Exposed
	case verdict >= Possible:
		ex.State = UsesIt
	case verdict == Unknown:
		ex.State = NotRecorded
	}

	// The check of a real attack words one note for a real attack; a drill
	// says the same thing in its own words.
	for _, note := range c.result.Notes {
		if !strings.Contains(note, "poisoned") {
			ex.Notes = append(ex.Notes, note)
		}
	}
	switch n := len(c.aside); {
	case n == 1:
		ex.Notes = append(ex.Notes, fmt.Sprintf("%s is in a folder of test files and names or asks for %s; no build installs from it, so it is not counted",
			c.aside[0], pretend.Package))
	case n > 1:
		ex.Notes = append(ex.Notes, fmt.Sprintf("%d files in folders of test files name or ask for %s; no build installs from them, so they are not counted: %s",
			n, pretend.Package, quoteList(c.aside, 3)))
	}

	if recent != nil && ex.State == Exposed {
		c.recent(recent, &ex)
	}
	return ex
}

// exactVersion is a version rule that names one version and no other.
var exactVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$`)

// ways puts the routes the files show into the words of a drill.
func (c *checker) ways() []Way {
	var ways []Way
	said := map[string]bool{}
	add := func(w Way) {
		if !said[w.Text] {
			said[w.Text] = true
			ways = append(ways, w)
		}
	}

	for _, t := range c.taken {
		text := fmt.Sprintf("%s names %s %s", t.path, t.name, t.version)
		for _, f := range c.result.Findings {
			if f.Verdict == Listed && f.File == t.path && f.Package == t.name && f.Version == t.version {
				text = f.Text
			}
		}
		add(Way{File: t.path, Version: t.version, NewRelease: WithLockfile,
			Text: text + "; an install from it gets that version, and a newer one only once the lockfile is updated"})
	}

	for _, hit := range c.rules {
		accepts := ""
		switch {
		case hit.version != "":
			accepts = ", which accepts " + hit.version + ","
		case !c.inc.AllVersions(hit.pkg):
			accepts = ", a rule the tool cannot work out,"
		}
		text := fmt.Sprintf("%s asks for %s %q%s and has no lockfile, so every build installs the newest version that rule accepts",
			hit.path, hit.pkg, hit.spec, accepts)
		if hit.loose != "" {
			text = fmt.Sprintf("%s asks for %s %q%s where its lockfile holds something else, and %q does not keep to the lockfile when the two disagree, so a build installs the newest version that rule accepts",
				hit.path, hit.pkg, hit.spec, accepts, hit.loose)
		}
		add(Way{File: hit.path, Version: hit.version, NewRelease: AtNextBuild, Text: text})
	}

	for _, hit := range c.fetches {
		label := hit.job
		if wf := c.p.Workflow(hit.path); wf != nil {
			for _, job := range wf.Jobs {
				if job.ID == hit.job {
					label = job.Label()
				}
			}
		}
		w := Way{File: hit.path, NewRelease: AtNextBuild,
			Text: fmt.Sprintf("%s, job %s, runs %q, which fetches %s from the registry in every build, outside the lockfile",
				hit.path, label, hit.install.Command, hit.pkg)}
		for _, pkg := range hit.install.Packages {
			if pkg.Name == hit.pkg && exactVersion.MatchString(pkg.Spec) {
				w.Version, w.NewRelease = strings.TrimPrefix(pkg.Spec, "v"), WithCommand
				w.Text += "; the command names one version, so a newer one comes only when the command is changed"
			}
		}
		add(w)
	}
	return ways
}

// ranInstall reports whether a job of a build ran an install that brings
// the package in, going by the files of the build's commit, which c holds.
// A step that failed or was cut short counts: it may have got as far as
// running the code it fetched.
func (c *checker) ranInstall(job *RunJob, wj *workflow.Job, workflowPath string) answer {
	got := no
	for _, t := range c.taken {
		a, _ := installed(c.p, job, wj, t.path)
		got = max(got, a)
	}
	for _, hit := range c.rules {
		a, _ := installedWith(c.p, job, wj, hit.path, hit.loose != "")
		got = max(got, a)
	}
	for _, hit := range c.fetches {
		if hit.path == workflowPath && hit.job == wj.ID {
			got = max(got, job.finished(hit.install.Shown))
		}
	}
	return got
}

// recent adds what the builds of the last days show: in how many of them
// each job ran an install of the package, and when it last did. Every
// build is read with the files of its own commit, which on a branch or in
// a pull request can differ from the files of today.
func (c *checker) recent(rec *Recent, ex *Exposure) {
	b := &RecentBuilds{Days: rec.Days, Read: len(rec.Runs), Problem: rec.Problem}
	if rec.Total > len(rec.Runs) {
		b.Held = rec.Total
	}
	ex.Builds = b
	if rec.Problem != "" {
		return
	}

	// A job of a build is matched to a job of the list by workflow file
	// and job ID.
	listed := map[[2]string]int{}
	for i, job := range ex.Jobs {
		if wf := c.p.Workflow(job.Workflow); wf != nil {
			for _, wj := range wf.Jobs {
				if wj.Label() == job.Job.Job {
					listed[[2]string{wf.Path, wj.ID}] = i
				}
			}
		}
	}

	at := map[*project.Project]*checker{}
	counted := make([]map[*Run]bool, len(ex.Jobs))
	other := map[string]map[*Run]bool{}
	for i := range rec.Runs {
		run := &rec.Runs[i]
		if run.Files == nil {
			b.Unread++
			continue
		}
		wf := run.Files.Workflow(run.Workflow)
		if wf == nil {
			continue
		}
		sub := at[run.Files]
		if sub == nil {
			sub = &checker{inc: c.inc, p: run.Files, opts: c.opts}
			sub.files(nil)
			at[run.Files] = sub
		}
		var last time.Time
		for w := range wf.Jobs {
			wj := &wf.Jobs[w]
			if wj.Reusable != "" {
				continue
			}
			for j := range run.Jobs {
				job := &run.Jobs[j]
				if !wj.Shows(job.Name) || !job.ran() || sub.ranInstall(job, wj, wf.Path) == no {
					continue
				}
				when := job.when(run).UTC()
				if when.After(last) {
					last = when
				}
				n, ok := listed[[2]string{wf.Path, wj.ID}]
				if !ok {
					name := fmt.Sprintf("job %s of %s", wj.Label(), strings.TrimPrefix(wf.Path, ".github/workflows/"))
					if other[name] == nil {
						other[name] = map[*Run]bool{}
					}
					other[name][run] = true
					continue
				}
				if counted[n] == nil {
					counted[n] = map[*Run]bool{}
				}
				counted[n][run] = true
				if dj := &ex.Jobs[n]; dj.Last == nil || when.After(*dj.Last) {
					dj.Last, dj.LastURL = &when, run.URL
				}
			}
		}
		if last.IsZero() {
			continue
		}
		b.Installed++
		if b.Last == nil || last.After(*b.Last) {
			b.Last, b.LastURL = &last, run.URL
		}
	}
	for i := range ex.Jobs {
		ex.Jobs[i].Builds = len(counted[i])
	}

	if len(other) > 0 {
		var names []string
		runs := map[*Run]bool{}
		for name, in := range other {
			names = append(names, name)
			for run := range in {
				runs[run] = true
			}
		}
		sort.Strings(names)
		ex.Notes = append(ex.Notes, fmt.Sprintf("%s an install of it in a job that the workflow files of today do not list, on a commit whose files differ: %s; what those jobs hold is not listed",
			plural(len(runs), "build ran", "builds ran"), strings.Join(names, ", ")))
	}
	if b.Unread > 0 {
		ex.Notes = append(ex.Notes, fmt.Sprintf("%s on a commit that could not be read, and %s not counted",
			plural(b.Unread, "build ran", "builds ran"), isAre(b.Unread)))
	}
}
