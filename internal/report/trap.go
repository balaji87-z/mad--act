package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/scan"
	"github.com/balaji87-z/mad-act/internal/secrets"
	"github.com/balaji87-z/mad-act/internal/trap"
)

// TrapPlan is what "mad-act trap new" did and what is left for a person
// to do. It holds no key.
type TrapPlan struct {
	AsOf time.Time `json:"as_of"`
	// Listener is the address the new keys point at.
	Listener string         `json:"listener"`
	Scan     *scan.Summary  `json:"scan,omitempty"`
	Projects []trap.Planned `json:"projects"`
	// State is the option that names the folder the keys are kept in, for
	// the commands the plan gives, or "" for the folder used by default.
	State string `json:"-"`
}

// trapWords says in two sentences what a trap key is.
func trapWords(listener string) string {
	host := "your own listener"
	if u, err := url.Parse(listener); err == nil && u.Host != "" {
		host = "your own listener, " + u.Host
	}
	return fmt.Sprintf("A trap key is a made-up address with a made-up password, stored as a secret of a project and handed to its builds. It opens nothing: the address is %s, which turns every request away and writes it down. No build has a reason to use the key, so a request that carries it means that something read the secrets of a build and tried them.", host)
}

func TrapPlanJSON(w io.Writer, plan TrapPlan) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(plan)
}

// TrapPlanText prints what was made and the steps that are left.
func TrapPlanText(w io.Writer, plan TrapPlan) {
	p := &printer{w: w}
	by := map[trap.Outcome][]trap.Planned{}
	for _, pl := range plan.Projects {
		by[pl.Outcome] = append(by[pl.Outcome], pl)
	}
	made := len(by[trap.Made]) + len(by[trap.Replaced])

	p.line("Trap keys: %s made, as of %s.", count(made, "key"), plan.AsOf.UTC().Format(buildTime))
	p.wrapped("  ", "  ", trapWords(plan.Listener))
	p.wrapped("  ", "  ", "Nothing was stored or changed on GitHub. A key is in a build only after the steps below, which are yours to take.")
	p.line("")
	p.trapRead(plan.Scan, len(plan.Projects), "")
	p.line("")

	// The steps are the same for every project, so they are said once,
	// unless the projects keep their keys under different names.
	name := ""
	for _, outcome := range []trap.Outcome{trap.Made, trap.Replaced} {
		for _, pl := range by[outcome] {
			switch {
			case name == "":
				name = pl.Name
			case name != pl.Name:
				name = "?"
			}
		}
	}
	once := name != "" && name != "?"
	if once {
		p.wrapped("", "  ", "Two steps put a key in the builds of its project:")
		p.wrapped("  1. ", "     ", fmt.Sprintf("Store it as the secret %s, with the command given for the project. The value goes from one command into the other and is not shown.", name))
		p.wrapped("  2. ", "     ", `Hand it to every build. At the top level of each workflow file named for the project, beside "on:" and "jobs:", add these two lines, or the second one to the "env:" block that is there:`)
		p.line("       env:")
		p.line("         %s: ${{ secrets.%s }}", name, name)
		p.line("")
	}
	for _, outcome := range []trap.Outcome{trap.Made, trap.Replaced} {
		for _, pl := range by[outcome] {
			p.planned(plan, pl, once)
			p.line("")
		}
	}
	for _, pl := range by[trap.Taken] {
		p.wrapped(fmt.Sprintf("%-*s", len(column), pl.Outcome), column, fmt.Sprintf("%s: %s. No key was made; --name chooses another name.", pl.Project, pl.Why))
	}
	for _, pl := range by[trap.HasOne] {
		p.wrapped(fmt.Sprintf("%-*s", len(column), pl.Outcome), column, fmt.Sprintf("%s: %s, made on %s. --replace makes a new key.",
			pl.Project, pl.Name, pl.Made.UTC().Format("2006-01-02")))
	}
	if list := by[trap.NoBuild]; len(list) > 0 {
		names := make([]string, len(list))
		for i, pl := range list {
			names[i] = pl.Project
		}
		p.wrapped(fmt.Sprintf("%-*s", len(column), trap.NoBuild), column, fmt.Sprintf("%s no GitHub Actions workflow with a job of its own, so there is no build to put a key in: %s.",
			countVerb(len(list), "project has", "projects have"), strings.Join(names, ", ")))
	}

	p.line("")
	if made > 0 {
		p.wrapped("", "  ", fmt.Sprintf("After the steps, \"mad-act trap check%s\" says whether each key is in the builds, and whether one was used.", plan.State))
		p.wrapped("", "  ", "The keys are kept on this computer and nowhere else. Whoever reads one can use it, and a used key looks like a robbed build, so the commands above never show one.")
	}
}

// planned prints the steps for one project that got a key. said is set
// when the steps were described above, for all projects at once.
func (p *printer) planned(plan TrapPlan, pl trap.Planned, said bool) {
	p.line("%-*s%s", len(column), pl.Outcome, pl.Project)
	if pl.Outcome == trap.Replaced {
		p.wrapped(column, column+"  ", "The key the project had is retired. A request with it still counts, and step 1 puts the new one in its place. Where the workflow files hand the secret to the builds already, step 2 is done.")
	}
	store := fmt.Sprintf("mad-act trap value%s %s | gh secret set %s --repo %s", plan.State, pl.Project, pl.Name, pl.Project)
	if said {
		p.line("%s1. %s", column, store)
		p.line("%s2. The workflow files:", column)
	} else {
		p.wrapped(column+"1. ", column+"   ", fmt.Sprintf("Store the key as the secret %s. The value goes from one command into the other and is not shown:", pl.Name))
		p.line("%s     %s", column, store)
		p.wrapped(column+"2. ", column+"   ", `Hand it to every build. At the top level of each file below, beside "on:" and "jobs:", add these two lines, or the second one to the "env:" block that is there:`)
		p.line("%s     env:", column)
		p.line("%s       %s: ${{ secrets.%s }}", column, pl.Name, pl.Name)
	}
	for _, wf := range pl.Workflows {
		var installs, over []string
		for _, job := range wf.Jobs {
			switch {
			case job.HandsOver != "":
				over = append(over, job.Job)
			case job.Installs:
				installs = append(installs, job.Job)
			}
		}
		text := wf.Path
		switch n := len(installs); {
		case n == 1:
			text += fmt.Sprintf(" (job %s installs packages)", installs[0])
		case n > 1:
			text += fmt.Sprintf(" (jobs %s install packages)", andList(strings.Join(installs, ", ")))
		}
		p.wrapped(column+"   - ", column+"     ", text)
		if len(over) > 0 {
			p.wrapped(column+"     ", column+"     ", fmt.Sprintf("%s over to another workflow, which these lines do not reach.",
				oneOrMany(len(over), "Job "+over[0]+" hands", "Jobs "+andList(strings.Join(over, ", "))+" hand")))
		}
	}
	if pl.Unchecked != "" {
		p.wrapped(column+"Note: ", column+"  ", fmt.Sprintf("whether GitHub already holds a secret named %s could not be checked (%s), and step 1 would overwrite it. \"gh secret list --repo %s\" shows the names.",
			pl.Name, pl.Unchecked, pl.Project))
	}
}

// jobList names jobs as "ci.yml, job test; ci.yml, job deploy", and cuts
// a long list short.
func jobList(jobs []string) string {
	const show = 6
	if len(jobs) > show+1 {
		return strings.Join(jobs[:show], "; ") + fmt.Sprintf("; and %d more", len(jobs)-show)
	}
	return strings.Join(jobs, "; ")
}

// oneOrMany picks the wording for one or for several, without a number.
func oneOrMany(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// trapRead prints what was read on GitHub.
func (p *printer) trapRead(s *scan.Summary, read int, what string) {
	if s == nil {
		return
	}
	whose := " of " + strings.Join(s.Targets, ", ")
	if strings.Contains(strings.Join(s.Targets, ""), "/") {
		whose = " (" + shorten(s.Targets, 4) + ")"
	}
	text := fmt.Sprintf("Read %s%s on GitHub, each as its main branch is now", count(read, "project"), whose)
	if read == 1 {
		text = fmt.Sprintf("Read 1 project%s on GitHub, as its main branch is now", whose)
	}
	p.wrapped("", "  ", fmt.Sprintf("%s, in %s to GitHub.%s", text, count(s.Requests, "request"), what))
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
		p.wrapped("  ", "    ", fmt.Sprintf("COULD NOT BE READ: %s (%s)", f.Project, f.Reason))
	}
}

// TrapCheck is how the trap keys of a team stand: which are in the builds,
// and which were used.
type TrapCheck struct {
	AsOf time.Time     `json:"as_of"`
	Scan *scan.Summary `json:"scan,omitempty"`
	// Keys holds the keys in use and the retired ones that were used, the
	// used ones first.
	Keys []trap.Finding `json:"keys"`
	// Retired counts the retired keys that were not used, which are not
	// listed.
	Retired int `json:"retired_keys_not_used,omitempty"`
	// Record says where the listener's record was read from, and Unread
	// why it was not. Without the record nothing says whether a key was
	// used.
	Record string `json:"record_read_from,omitempty"`
	Unread string `json:"record_not_read,omitempty"`
	// Requests counts the requests in the record, and Strangers the ones
	// among them whose password is the key of nothing here.
	Requests  int `json:"requests_in_the_record"`
	Strangers int `json:"requests_with_no_key_of_these,omitempty"`
	// Full is set when the record says it had no room for a request.
	Full bool `json:"record_was_full,omitempty"`
	// State is the option that names the folder the keys are kept in, for
	// the commands the report gives.
	State string `json:"-"`
}

// NewTrapCheck puts the keys in order: the used ones first, then the ones
// that are not in a build.
func NewTrapCheck(asOf time.Time, findings []trap.Finding) TrapCheck {
	c := TrapCheck{AsOf: asOf.UTC(), Keys: []trap.Finding{}}
	for _, f := range findings {
		if f.Retired != nil && f.State != trap.Used {
			c.Retired++
			continue
		}
		c.Keys = append(c.Keys, f)
	}
	sort.SliceStable(c.Keys, func(i, j int) bool {
		a, b := c.Keys[i], c.Keys[j]
		if a.State != b.State {
			return a.State < b.State
		}
		return a.Project < b.Project
	})
	return c
}

// Used counts the keys that were used.
func (c TrapCheck) Used() int {
	n := 0
	for _, f := range c.Keys {
		if f.State == trap.Used {
			n++
		}
	}
	return n
}

func TrapCheckJSON(w io.Writer, c TrapCheck) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(c)
}

// TrapCheckText prints how the keys stand.
func TrapCheckText(w io.Writer, c TrapCheck) {
	p := &printer{w: w}
	by := map[trap.State]int{}
	for _, f := range c.Keys {
		by[f.State]++
	}

	p.line("Trap keys: %s, as of %s.", count(len(c.Keys), "key"), c.AsOf.UTC().Format(buildTime))
	p.wrapped("  ", "  ", trapWords(""))
	p.line("")
	p.trapRead(c.Scan, c.projects(), "")
	switch {
	case c.Unread != "":
		p.wrapped("", "  ", fmt.Sprintf("THE LISTENER'S RECORD WAS NOT READ: %s. So this check does not say whether a key was used.", c.Unread))
	case c.Requests == 0:
		p.wrapped("", "  ", fmt.Sprintf("Read the listener's record from %s: it holds no request that carried a password shaped like a key's.", c.Record))
	default:
		text := fmt.Sprintf("Read the listener's record from %s: %s that carried a password shaped like a key's", c.Record, count(c.Requests, "request"))
		switch {
		case c.Strangers == c.Requests:
			text += ", none of them a key of these."
		case c.Strangers > 0:
			text += fmt.Sprintf(", %d of them with a password that is no key of these.", c.Strangers)
		default:
			text += "."
		}
		p.wrapped("", "  ", text)
	}
	if c.Full {
		p.wrapped("  ", "    ", fmt.Sprintf("THE RECORD WAS FULL: it holds requests for %d passwords and took no more, so a request with a key may be missing from it. Start the listener with an empty record.", trap.MostKeys))
	}
	p.line("")

	switch n := by[trap.Used]; {
	case len(c.Keys) == 0:
		p.wrapped("  ", "    ", fmt.Sprintf("No trap key has been made. \"mad-act trap new%s OWNER\" makes one for each project.", c.State))
	case n > 0:
		p.wrapped("  ", "    ", fmt.Sprintf("%s USED: a request that carried it reached the listener.", countVerb(n, "key was", "keys were")))
	case c.Unread != "":
		p.wrapped("  ", "    ", "Whether a key was used is not known.")
	default:
		p.wrapped("  ", "    ", "No key was used.")
	}
	var rest []string
	if n := by[trap.Armed]; n > 0 {
		rest = append(rest, fmt.Sprintf("%s armed", countVerb(n, "key is", "keys are")))
	}
	if n := by[trap.NotArmed]; n > 0 {
		rest = append(rest, fmt.Sprintf("%s not in a build, and cannot tell anything", countVerb(n, "key is", "keys are")))
	}
	if n := by[trap.Unknown]; n > 0 {
		rest = append(rest, fmt.Sprintf("for %s it is not known", count(n, "key")))
	}
	if len(rest) > 0 {
		p.wrapped("  ", "    ", capital(strings.Join(rest, ", "))+".")
	}

	if len(c.Keys) > 0 {
		p.line("")
		p.line("%s", strings.Repeat("-", 72))
	}
	for _, f := range c.Keys {
		p.trapKey(c, f)
		if f.State == trap.Used {
			p.line("")
		}
	}
	if c.Retired > 0 {
		p.wrapped("", "  ", fmt.Sprintf("%s retired and not listed: no request carried %s.", countVerb(c.Retired, "older key is", "older keys are"), itThem(c.Retired)))
	}

	p.line("")
	p.line("What this check does not tell")
	for _, limit := range trapLimits(c) {
		p.bullet(limit)
	}
}

// projects counts the projects the keys are for.
func (c TrapCheck) projects() int {
	if c.Scan != nil {
		return c.Scan.Projects
	}
	return 0
}

// trapKey prints how one key stands.
func (p *printer) trapKey(c TrapCheck, f trap.Finding) {
	head := fmt.Sprintf("%s, %s", f.Project, f.Name)
	if f.Retired != nil {
		head += fmt.Sprintf(" (the key made on %s and retired on %s)", f.Made.Format("2006-01-02"), f.Retired.Format("2006-01-02"))
	}
	p.wrapped(fmt.Sprintf("%-*s", len(column), f.State), column+"  ", head)

	if f.State == trap.Used {
		p.used(c, f)
		return
	}
	for _, why := range f.Why {
		p.wrapped(column, column+"  ", capital(why))
	}
	if len(f.Holders) > 0 && f.State != trap.NotArmed {
		text := fmt.Sprintf("Handed to %s", count(len(f.Holders), "build job"))
		if len(f.Stored) > 0 {
			text = fmt.Sprintf("Stored as a secret of the %s since %s, and handed to %s", f.Stored[0].Where, f.Stored[0].Changed.UTC().Format("2006-01-02"),
				count(len(f.Holders), "build job"))
		}
		p.wrapped(column, column+"  ", text+".")
	}
	if len(f.Gaps) > 0 && len(f.Holders) > 0 && f.Retired == nil {
		p.wrapped(column, column+"  ", fmt.Sprintf("Not handed to %s that %s packages: %s.", count(len(f.Gaps), "job"),
			oneOrMany(len(f.Gaps), "installs", "install"), jobList(f.Gaps)))
	}
}

// used prints the requests that carried a key, what was taken with it and
// what to do.
func (p *printer) used(c TrapCheck, f trap.Finding) {
	first, last := f.Hits[0], f.Hits[len(f.Hits)-1]
	text := fmt.Sprintf("1 request carried this key, on %s:", first.At.UTC().Format(buildTime))
	if n := len(f.Hits); n > 1 {
		text = fmt.Sprintf("%d requests carried this key, the first on %s and the last on %s:", n, first.At.UTC().Format(buildTime), last.At.UTC().Format(buildTime))
	}
	p.wrapped(column, column+"  ", text)
	const shown = 5
	for i, hit := range f.Hits {
		if i == shown && len(f.Hits) > shown+1 {
			p.line("%s  and %d more", column, len(f.Hits)-shown)
			break
		}
		line := fmt.Sprintf("%s  %s %s from %s", hit.At.UTC().Format(buildTime), hit.Method, hit.Path, hit.From)
		if hit.Agent != "" {
			line += " (" + hit.Agent + ")"
		}
		p.wrapped(column+"  ", column+"    ", line)
	}
	if len(f.Hits) >= trap.PerKey {
		p.wrapped(column, column+"  ", fmt.Sprintf("The listener keeps the first %d requests with one key. There may have been more.", trap.PerKey))
	}

	switch {
	case len(f.Holders) > 0 && f.Retired != nil:
		p.wrapped(column, column+"  ", fmt.Sprintf("Something read the secrets of a build of this project while it held this key, and tried this one. The jobs that are handed the secret now: %s.", jobList(f.Holders)))
	case len(f.Holders) > 0:
		p.wrapped(column, column+"  ", fmt.Sprintf("Something read the secrets of a build of this project and tried this one. The key is handed to: %s.", jobList(f.Holders)))
	default:
		p.wrapped(column, column+"  ", "No build job on the main branch is handed this key now. If none ever was, it was not taken from a build: whoever used it was shown it, or read the folder the keys are kept in.")
	}
	beside := append([]string(nil), f.Beside...)
	sort.SliceStable(beside, func(i, j int) bool {
		a, b := secrets.Classify(beside[i]), secrets.Classify(beside[j])
		if a.Rank != b.Rank {
			return a.Rank < b.Rank
		}
		return beside[i] < beside[j]
	})
	switch {
	case f.AllSecrets:
		p.wrapped(column, column+"  ", "A job that holds it is handed every secret the repository can use. Whoever took the key took those too.")
	case len(beside) > 0:
		labelled := make([]string, len(beside))
		for i, name := range beside {
			labelled[i] = fmt.Sprintf("%s (%s)", name, secrets.Classify(name).Label)
		}
		p.wrapped(column, column+"  ", fmt.Sprintf("Those jobs also hold, most powerful first: %s. Whoever took the key took those too.", strings.Join(labelled, ", ")))
	case len(f.Holders) > 0:
		p.wrapped(column, column+"  ", "Those jobs name no other secret.")
	}

	p.line("%sWhat to do:", column)
	switch {
	case f.AllSecrets:
		p.wrapped(column+"  - ", column+"    ", fmt.Sprintf("Replace every secret of the project, the most powerful first. \"gh secret list --repo %s\" names them, and \"mad-act guide NAME\" says how to replace one.", f.Project))
	case len(beside) > 0:
		p.wrapped(column+"  - ", column+"    ", fmt.Sprintf("Replace those secrets, in that order. How: mad-act guide %s", strings.Join(beside, " ")))
	}
	p.wrapped(column+"  - ", column+"    ", fmt.Sprintf("Find what read them: the builds of the project before %s, and what they installed and ran. \"mad-act scan %s\" checks them against the attacks that are known.",
		first.At.UTC().Format(buildTime), f.Project))
	p.wrapped(column+"  - ", column+"    ", fmt.Sprintf("Then give the project a new key: mad-act trap new%s --replace %s", c.State, f.Project))
	p.wrapped(column, column+"  ", "It is a false alarm only if someone who was shown the key used it: \"mad-act trap value\" prints it, and the folder the keys are kept in holds it.")
}

// trapLimits lists what a check of the trap keys does not tell.
func trapLimits(c TrapCheck) []string {
	var limits []string
	add := func(text string) { limits = append(limits, text) }
	if s := c.Scan; s != nil {
		for _, f := range s.Failed {
			add(fmt.Sprintf("%s, which could not be read: %s.", f.Project, f.Reason))
		}
	}
	add("A thief who never tries the key. A trap key is an address, and it tells only when somebody, or a thief's tool, sends a request to it. Malware that takes the npm and GitHub tokens of a build and leaves the rest springs no trap.")
	add("Which build was robbed. A request names the project and the moment the key was tried, which can be long after it was taken.")
	add("Requests that came while the listener was not running, or that it had no room to write down.")
	add("Builds whose workflow files differ from the main branch's, and builds of pull requests from copies of a project, which GitHub hands no secrets.")
	add("Workflows kept in another file or repository (reusable workflows), which the lines at the top of a workflow file do not reach.")
	add("Developer laptops, and build systems other than GitHub Actions.")
	return limits
}
