package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/scan"
	"github.com/balaji87-z/mad-act/internal/secrets"
)

// Drill is the result of a fire drill: what would happen if a package were
// poisoned today. Nothing in it says that anything did happen.
type Drill struct {
	Pretend check.Pretend `json:"pretended"`
	AsOf    time.Time     `json:"as_of"`
	// Days is how many days of builds were asked for, and 0 when none were.
	Days int `json:"days_of_builds_read"`
	// Scan is set when the projects were read from GitHub, and not from
	// folders on disk.
	Scan     *scan.Summary    `json:"scan,omitempty"`
	Read     int              `json:"projects_read"`
	Projects []check.Exposure `json:"projects"`
	// Secrets are the secrets in reach of the jobs that would run the
	// package, most powerful first.
	Secrets []DrillSecret `json:"secrets_in_reach,omitempty"`
}

// DrillSecret is one secret name in reach of a job that would run the
// package.
type DrillSecret struct {
	Name string `json:"name"`
	secrets.Kind
	// Holders are the projects whose jobs hold it. A name used by several
	// projects may be one shared secret or several separate ones.
	Holders []Holder `json:"projects"`
	// ScriptsOff is set when every job that holds it installs with install
	// scripts off, which keeps it from malware that starts from an install
	// script and not from malware in the package's own code.
	ScriptsOff bool `json:"only_in_jobs_with_install_scripts_off,omitempty"`
}

// Holder is one project that holds a secret.
type Holder struct {
	Project string `json:"project"`
	// Where the secret is stored, where GitHub was asked: "repository",
	// "organisation" or "environment <name>".
	Where string `json:"where,omitempty"`
	// NotStored is set when GitHub holds no secret of that name for the
	// project now.
	NotStored bool `json:"not_stored_now,omitempty"`
}

// NewDrill puts the projects in order, most powerful secrets first, and
// works out which secrets are in reach.
func NewDrill(pretend check.Pretend, asOf time.Time, days int, projects []check.Exposure) Drill {
	byPower(projects)
	if projects == nil {
		projects = []check.Exposure{}
	}
	return Drill{Pretend: pretend, AsOf: asOf.UTC(), Days: days, Read: len(projects), Projects: projects, Secrets: drillSecrets(projects)}
}

// byPower puts the projects whose jobs hold the most powerful secrets
// first, and after them the ones no build job would install the package in.
func byPower(projects []check.Exposure) {
	sort.SliceStable(projects, func(i, j int) bool {
		a, b := projects[i], projects[j]
		if a.State != b.State {
			return a.State > b.State
		}
		ar, an := power(a)
		br, bn := power(b)
		if ar != br {
			return ar < br
		}
		if an != bn {
			return an > bn
		}
		return a.Project < b.Project
	})
}

// power is the rank of the most powerful secret the jobs of a project
// hold, and how many they hold.
func power(ex check.Exposure) (rank, held int) {
	rank = secrets.RankNotification + 1
	seen := map[string]bool{}
	for _, job := range ex.Jobs {
		for _, name := range inReach(ex, job) {
			if seen[name] {
				continue
			}
			seen[name] = true
			held++
			if r := kindOf(name).Rank; r < rank {
				rank = r
			}
		}
	}
	return rank, held
}

// inReach names the secrets a job holds. For a job that is handed every
// secret, they are the ones GitHub says the repository can use, where it
// was asked.
func inReach(ex check.Exposure, job check.DrillJob) []string {
	if !job.AllSecrets {
		return job.Secrets
	}
	if !ex.StoredRead || len(ex.Stored) == 0 {
		return []string{everySecret}
	}
	var names []string
	for _, st := range ex.Stored {
		if !contains(names, st.Name) {
			names = append(names, st.Name)
		}
	}
	return names
}

func kindOf(name string) secrets.Kind {
	if name == everySecret {
		return secrets.Kind{Rank: 0, Label: "handed to the job in full"}
	}
	return secrets.Classify(name)
}

func drillSecrets(projects []check.Exposure) []DrillSecret {
	byName := map[string]*DrillSecret{}
	var list []*DrillSecret
	for _, ex := range projects {
		if ex.State != check.Exposed {
			continue
		}
		for _, job := range ex.Jobs {
			off := job.ScriptsOff != nil && *job.ScriptsOff
			for _, name := range inReach(ex, job) {
				s := byName[name]
				if s == nil {
					s = &DrillSecret{Name: name, Kind: kindOf(name), ScriptsOff: true}
					byName[name] = s
					list = append(list, s)
				}
				if !off {
					s.ScriptsOff = false
				}
				held := false
				for _, h := range s.Holders {
					held = held || h.Project == ex.Project
				}
				if !held {
					s.Holders = append(s.Holders, holder(ex, name))
				}
			}
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.ScriptsOff != b.ScriptsOff {
			return !a.ScriptsOff
		}
		if a.Rank != b.Rank {
			return a.Rank < b.Rank
		}
		return a.Name < b.Name
	})
	out := make([]DrillSecret, len(list))
	for i, s := range list {
		out[i] = *s
	}
	return out
}

// holder says where a project stores a secret, where GitHub was asked. A
// name can be stored in more than one place; each is named.
func holder(ex check.Exposure, name string) Holder {
	h := Holder{Project: ex.Project}
	if !ex.StoredRead || name == everySecret {
		return h
	}
	var where []string
	for _, st := range ex.Stored {
		if st.Name == name && !contains(where, st.Where) {
			where = append(where, st.Where)
		}
	}
	h.Where, h.NotStored = strings.Join(where, " and "), len(where) == 0
	return h
}

func (h Holder) String() string {
	switch {
	case h.NotStored:
		return h.Project + " (GitHub has no secret of this name for the project now)"
	case h.Where == "" || h.Where == "repository":
		return h.Project
	case strings.HasPrefix(h.Where, "environment ") || strings.Contains(h.Where, " and "):
		return h.Project + " (secret of " + h.Where + ")"
	}
	return h.Project + " (" + h.Where + " secret)"
}

func DrillJSON(w io.Writer, d Drill) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// DrillText prints the drill for people. all also names the clear
// projects, which are otherwise only counted.
func DrillText(w io.Writer, d Drill, all bool) {
	p := &printer{w: w}
	pkg := d.Pretend.Package
	by := map[check.State][]check.Exposure{}
	for _, ex := range d.Projects {
		by[ex.State] = append(by[ex.State], ex)
	}
	exposed := by[check.Exposed]

	p.line("Fire drill: what if %s were poisoned today?", pkg)
	p.wrapped("  ", "  ", fmt.Sprintf("This is an exercise. It is not about a real attack on %s, and nothing below says that a project was hit.", pkg))
	if len(d.Pretend.Versions) == 0 {
		p.wrapped("  ", "  ", fmt.Sprintf("Pretended: every version of %s is poisoned, the one a project has now and the next one it takes, and the malware steals the secrets of the machine that installs it.", pkg))
	} else {
		p.wrapped("  ", "  ", fmt.Sprintf("Pretended: %s %s poisoned, and the malware steals the secrets of the machine that installs it.",
			d.Pretend.Describe(), isAre(len(d.Pretend.Versions))))
	}
	p.line("")
	p.drillRead(d, len(exposed))
	p.line("")

	switch n := len(exposed); {
	case n == 0:
		p.wrapped("  ", "    ", "No project has a build job that would install it.")
	default:
		text := fmt.Sprintf("%s a build job that would install it", countVerb(n, "project has", "projects have"))
		switch held := len(d.Secrets); {
		case held == 0:
			text += ". Those jobs name no secrets."
		default:
			text += fmt.Sprintf(", with %s in reach.", count(held, "secret"))
		}
		p.wrapped("  ", "    ", text)
		if len(d.Pretend.Versions) == 0 {
			soon := 0
			for _, ex := range exposed {
				if takesNewAtOnce(ex) {
					soon++
				}
			}
			switch {
			case soon == n:
				p.wrapped("    ", "    ", fmt.Sprintf("A release that came out today would be installed at the next build of %s.", eachOf(n)))
			case soon == 0:
				p.wrapped("    ", "    ", fmt.Sprintf("A release that came out today would wait for a lockfile to be updated in %s.", eachOf(n)))
			default:
				p.wrapped("    ", "    ", fmt.Sprintf("A release that came out today would be installed at the next build of %d of them, and would wait for a lockfile to be updated in the other %d.", soon, n-soon))
			}
		}
	}
	if n := len(by[check.UsesIt]); n > 0 {
		p.wrapped("  ", "    ", fmt.Sprintf("%s it where the tool found no build job that installs it.", countVerb(n, "project uses", "projects use")))
	}
	rest := []string{}
	if n := len(by[check.NotRecorded]); n > 0 {
		rest = append(rest, fmt.Sprintf("%s not record enough to say", countVerb(n, "project does", "projects do")))
	}
	if n := len(by[check.NotExposed]); n > 0 {
		rest = append(rest, fmt.Sprintf("%s clear", countVerb(n, "project is", "projects are")))
	}
	if len(rest) > 0 {
		p.wrapped("  ", "    ", capital(strings.Join(rest, ", "))+".")
	}

	if len(exposed)+len(by[check.UsesIt]) > 0 {
		p.line("")
		p.line("%s", strings.Repeat("-", 72))
	}
	for _, ex := range exposed {
		p.drillProject(d, ex)
		p.line("")
	}
	p.drillSecrets(d.Secrets)
	for _, ex := range by[check.UsesIt] {
		p.drillProject(d, ex)
		p.line("")
	}

	if list := by[check.NotRecorded]; len(list) > 0 {
		p.wrapped(fmt.Sprintf("%-*s", len(column), check.NotRecorded), column,
			fmt.Sprintf("%s: the files do not record enough to say whether a build would install it", count(len(list), "project")))
		for _, ex := range list {
			p.line("%s%s", column, ex.Project)
			for _, reason := range ex.Open {
				p.wrapped(column+"  ", column+"    ", reason)
			}
			for _, note := range ex.Notes {
				p.wrapped(column+"  Note: ", column+"    ", note)
			}
		}
	}
	if list := by[check.NotExposed]; len(list) > 0 {
		p.line("%-*s%s", len(column), check.NotExposed, count(len(list), "project"))
		if all {
			for _, ex := range list {
				p.line("%s%s", column, ex.Project)
				for _, note := range ex.Notes {
					p.wrapped(column+"  Note: ", column+"    ", note)
				}
			}
		}
	}

	p.line("")
	p.line("What this drill did not cover")
	for _, limit := range drillLimits(d, by) {
		p.bullet(limit)
	}
}

func eachOf(n int) string {
	switch n {
	case 1:
		return "that project"
	case 2:
		return "both"
	}
	return fmt.Sprintf("all %d", n)
}

// takesNewAtOnce reports whether some build of the project would install a
// version released today without anyone changing a file first.
func takesNewAtOnce(ex check.Exposure) bool {
	for _, w := range ex.Ways {
		if w.NewRelease == check.AtNextBuild {
			return true
		}
	}
	return false
}

// drillRead prints what the drill read.
func (p *printer) drillRead(d Drill, exposed int) {
	s := d.Scan
	if s == nil {
		p.wrapped("", "  ", fmt.Sprintf("Read %s from files on disk, as they are now. Builds and stored secrets were not read: they are on GitHub, where \"mad-act drill %s OWNER\" reads them.",
			count(d.Read, "project"), d.Pretend.Package))
		return
	}
	whose := " of " + strings.Join(s.Targets, ", ")
	if strings.Contains(strings.Join(s.Targets, ""), "/") {
		whose = " (" + shorten(s.Targets, 4) + ")"
	}
	text := fmt.Sprintf("Read %s%s on GitHub, each as its main branch is now", count(d.Read, "project"), whose)
	if d.Read == 1 {
		text = fmt.Sprintf("Read 1 project%s on GitHub, as its main branch is now", whose)
	}
	switch {
	case d.Days < 1:
		text += "; builds were not read"
	case exposed == 1 && d.Read == 1:
		text += fmt.Sprintf(", and %s of its last %s", count(s.Builds, "build"), count(d.Days, "day"))
	case exposed == 1:
		text += fmt.Sprintf(", and %s of the last %s from the one with a build job that would install it",
			count(s.Builds, "build"), count(d.Days, "day"))
	case exposed > 1:
		text += fmt.Sprintf(", and %s of the last %s from the %d with a build job that would install it",
			count(s.Builds, "build"), count(d.Days, "day"), exposed)
	}
	p.wrapped("", "  ", fmt.Sprintf("%s, in %s to GitHub.", text, count(s.Requests, "request")))
	var left []string
	if n := len(s.Forks); n > 0 {
		left = append(left, fmt.Sprintf("%s of other people's projects (--forks includes them)", countVerb(n, "copy", "copies")))
	}
	if n := len(s.Empty); n > 0 {
		left = append(left, fmt.Sprintf("%s with no commits", count(n, "project")))
	}
	if len(left) > 0 {
		p.wrapped("  ", "    ", "Left out: "+strings.Join(left, ", ")+".")
	}
	for _, f := range s.Failed {
		p.wrapped("  ", "    ", fmt.Sprintf("COULD NOT BE READ, so not covered by this drill: %s (%s)", f.Project, f.Reason))
	}
}

const buildTime = "2006-01-02 at 15:04 UTC"

func (p *printer) drillProject(d Drill, ex check.Exposure) {
	p.line("%-*s%s", len(column), ex.State, ex.Project)
	for _, w := range ex.Ways {
		p.wrapped(column, column+"  ", w.Text)
	}
	for _, reason := range ex.Open {
		p.wrapped(column, column+"  ", reason)
	}
	last := fmt.Sprintf("the last %s", count(d.Days, "day"))
	if b := ex.Builds; b != nil {
		text := "Builds of " + last + ": "
		switch {
		case b.Problem != "":
			text += "not read (" + b.Problem + ")"
		case b.Read == 0:
			text += "none"
		default:
			read := fmt.Sprintf("%d read", b.Read)
			if b.Held > 0 {
				read = fmt.Sprintf("the newest %d of %d read", b.Read, b.Held)
			}
			switch {
			case b.Installed == 0:
				text += read + ", none ran an install of it"
			default:
				text += fmt.Sprintf("%s, %d ran an install of it, the last on %s", read, b.Installed, b.Last.Format(buildTime))
			}
		}
		p.wrapped(column, column+"  ", text)
		if b.LastURL != "" {
			p.line("%s  %s", column, b.LastURL)
		}
	}
	if len(ex.Jobs) > 0 {
		p.line("%sBuild jobs that would run it:", column)
		for _, job := range ex.Jobs {
			why := job.Why
			if b := ex.Builds; b != nil && b.Problem == "" {
				switch {
				case job.Builds == 0:
					why += "; in no build of " + last
				case job.Builds == b.Read:
					why += fmt.Sprintf("; in %s of those builds", map[bool]string{true: "the one", false: "every one"}[b.Read == 1])
					if b.Read == 1 {
						why = job.Why + "; in that build"
					}
				default:
					why += fmt.Sprintf("; in %d of those builds", job.Builds)
				}
			}
			p.wrapped(column+"  ", column+"    ", fmt.Sprintf("%s, job %s (%s)",
				strings.TrimPrefix(job.Workflow, ".github/workflows/"), job.Job.Job, why))
			indent := column + "    "
			if job.ScriptsOff != nil {
				p.wrapped(indent+"install scripts: ", indent+"  ", drillScripts(job.Job))
			}
			reach := describeSecrets(job.Job)
			if job.AllSecrets && ex.StoredRead && len(ex.Stored) > 0 {
				reach += ": " + strings.Join(inReach(ex, job), ", ")
			}
			p.wrapped(indent+"secrets in reach: ", indent+"  ", reach)
			p.wrapped(indent+"built-in token: ", indent+"  ", job.Token)
		}
	}
	if len(ex.Advice) > 0 {
		p.line("%sTo make this smaller:", column)
		for _, advice := range ex.Advice {
			p.wrapped(column+"  - ", column+"    ", advice)
		}
	}
	for _, note := range ex.Notes {
		p.wrapped(column+"Note: ", column+"  ", note)
	}
}

// drillScripts says what the install scripts of a job would do for the
// pretended malware, which may start from one or not.
func drillScripts(job check.Job) string {
	const helps = "That stops malware that starts from an install script, and not malware in the package's own code"
	switch {
	case !*job.ScriptsOff:
		return "not switched off"
	case job.ScriptsHeldBy != "":
		return fmt.Sprintf("not run: %s runs the install scripts only of the packages a project allows, and this one is not allowed. %s", job.ScriptsHeldBy, helps)
	}
	return "switched off. " + helps
}

func (p *printer) drillSecrets(list []DrillSecret) {
	var open, off []DrillSecret
	nameWidth, kindWidth := 0, 0
	for _, s := range list {
		if s.ScriptsOff {
			off = append(off, s)
			continue
		}
		open = append(open, s)
		nameWidth = max(nameWidth, len(s.Name))
		kindWidth = max(kindWidth, len(s.Label))
	}
	holders := func(s DrillSecret, between string) string {
		names := make([]string, len(s.Holders))
		for i, h := range s.Holders {
			names[i] = h.String()
		}
		return strings.Join(names, between)
	}
	if len(open) > 0 {
		p.line("Secrets that would be in reach, most powerful first:")
		for i, s := range open {
			first := fmt.Sprintf("  %2d. %-*s  %-*s  ", i+1, nameWidth, s.Name, kindWidth, s.Label)
			p.wrapped(first, strings.Repeat(" ", len(first)), holders(s, ", "))
		}
		if len(open) > 1 {
			p.wrapped("  ", "  ", "The order is a guess from each name; the tool cannot see what a secret gives access to.")
		}
	}
	if len(off) > 0 {
		items := make([]string, len(off))
		for i, s := range off {
			items[i] = s.Name + " in " + holders(s, " and ")
		}
		p.wrapped("", "  ", "In reach only of malware in the package's own code, because the jobs that hold them install with install scripts off: "+
			strings.Join(items, ", ")+".")
	}
	if len(list) > 0 {
		p.line("")
	}
}

// drillLimits lists what a drill does not cover.
func drillLimits(d Drill, by map[check.State][]check.Exposure) []string {
	var limits []string
	add := func(text string) { limits = append(limits, text) }
	names := func(list []scan.Failure) string {
		out := make([]string, len(list))
		for i, f := range list {
			out[i] = f.Project
		}
		return shorten(out, 4)
	}
	if s := d.Scan; s != nil {
		for _, f := range s.Failed {
			add(fmt.Sprintf("%s, which could not be read: %s.", f.Project, f.Reason))
		}
		if len(s.NoRecords) > 0 {
			add(fmt.Sprintf("The builds of %s: %s. Their jobs are read from the workflow files alone.", names(s.NoRecords), s.NoRecords[0].Reason))
		}
		if len(s.SecretsUnread) > 0 {
			add(fmt.Sprintf("Where the secrets of %s are stored, and which secrets a job that is handed all of them gets: %s.", names(s.SecretsUnread), s.SecretsUnread[0].Reason))
		}
		add("Branches and pull requests. The files are read as the main branch has them now. A build is read with the files of its own commit.")
		switch {
		case d.Days < 1:
			add("Builds. The jobs are read from the workflow files, which say what a build would do and not how often one runs.")
		default:
			add(fmt.Sprintf("Builds older than %s, more than the newest %d of one project, and every build log. A job that did not run in that time is still listed, from the workflow file.",
				count(d.Days, "day"), scan.DrillBuilds))
		}
	} else {
		add("Builds and stored secrets. The jobs and the names of their secrets are read from the workflow files, which say what a build would do and not how often one runs.")
	}
	if len(by[check.NotRecorded]) > 0 || anyOpen(d) {
		add("Packages that no file names. Where a package.json has no lockfile, only the packages it asks for itself are known, and not the ones those bring in.")
	}
	add("Workflows and build steps kept in another file or repository (reusable workflows, composite steps), and installs inside a Dockerfile.")
	add("Developer laptops, and build systems other than GitHub Actions. A poisoned package runs there too.")
	add("What the malware would do. The drill takes it that the malware reads every secret its job holds, which is what this kind of malware is written to do.")
	return limits
}

func anyOpen(d Drill) bool {
	for _, ex := range d.Projects {
		if len(ex.Open) > 0 {
			return true
		}
	}
	return false
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}
