// Command mad-act tells a team whether a poisoned open-source package or
// build step reached their projects, and which build secrets were in reach.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	madact "github.com/balaji87-z/mad-act"
	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/registry"
	"github.com/balaji87-z/mad-act/internal/report"
	"github.com/balaji87-z/mad-act/internal/tree"
)

// version is the release this program was built as, set by the release
// build. A program built any other way reports what Go recorded about its
// source instead.
var version = ""

func versionString() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return "dev"
}

const usage = `mad-act checks projects for poisoned packages and build steps.

Usage:
  mad-act check [options] [folder ...]   check projects on this computer
  mad-act feed [options] [folder ...]    the same, and also pick up new
                                         incidents from the public OSV list
  mad-act scan [options] owner ...       check the projects of a GitHub
                                         organisation or user, with their
                                         build records (see "mad-act scan
                                         --help")
  mad-act tasks [options] owner ...      the same scan, and a task with a
                                         checklist for every project an
                                         incident reached; --open opens
                                         them as issues (see "mad-act tasks
                                         --help")
  mad-act report [options] owner ...     the same scan, and the report on
                                         each incident for managers and
                                         auditors (see "mad-act report
                                         --help")
  mad-act dashboard [options] owner ...  the same scan, and one page of HTML
                                         that shows the open incidents, the
                                         projects reached and how far the
                                         replacing of secrets has got (see
                                         "mad-act dashboard --help")
  mad-act serve [options]                the public checker: a web page on
                                         this computer where a public
                                         project on GitHub is named and
                                         checked (see "mad-act serve --help")
  mad-act drill [options] package owner ...
                                         a fire drill: pretend the package
                                         is poisoned today and show which
                                         projects, builds and secrets would
                                         be exposed (see "mad-act drill
                                         --help")
  mad-act drill --rank [options] owner ...
                                         the same drill for every package
                                         the projects use, and the packages
                                         in order of what each would expose
  mad-act trap new|value|check|listen [options]
                                         trap keys: put a made-up key in the
                                         builds of each project, and tell
                                         when one was used (see "mad-act
                                         trap --help")
  mad-act keyuse [options] --since TIME --until TIME [record ...]
                                         from audit logs that were exported
                                         to files: was an exposed key used
                                         by someone else after an incident
                                         began, and what stands out in the
                                         logs since (see "mad-act keyuse
                                         --help")
  mad-act versions [options] [folder ...]
                                         label every version in use as
                                         poisoned, too fresh or fine (see
                                         "mad-act versions --help")
  mad-act guide [name ...]               how to replace a secret, going by
                                         its name (see "mad-act guide
                                         --help")
  mad-act incidents [options]            list the incidents the tool knows
  mad-act new [options] package@version ...
                                         start an incident file from the
                                         public record (see "mad-act new
                                         --help")
  mad-act validate file ...              check incident files for mistakes
  mad-act version

A folder is one project, or a folder that holds one project per sub-folder.
Without a folder, the current one is checked.

Options for check and feed:
  --incident path   an incident file, or a folder of them (may be repeated);
                    without it, the incidents built into the tool are used
  --no-history      do not read past versions of lockfiles from git
  --rebuild-tree    (check only) for a project without a lockfile, work out
                    from the npm registry which packages it would have
                    installed during the attack; this sends the names of
                    its packages to the registry
  --registry-url url
                    (with --rebuild-tree) ask a mirror instead of
                    registry.npmjs.org
  --all             also list clear projects and incidents
  --guides          add, at the end, the steps for replacing each kind of
                    secret the report lists (see "mad-act guide --help")
  --json            print the results as JSON

Options for feed only:
  --state folder    where to keep the incident files made from the feed and
                    what the last run reported (default: mad-act/feed in the
                    user's cache folder)
  --new             report only what the last run did not: print nothing
                    and exit with status 0 when nothing is new
  --exclude pattern do not send package names that match, such as
                    "@acme/*" (may be repeated)
  --offline         use the incident files saved by earlier runs and
                    contact nobody
  --osv-url url, --registry-url url
                    ask a mirror instead of api.osv.dev and
                    registry.npmjs.org

feed sends the names of the packages the projects use, and nothing else, to
OSV, and asks the npm registry when the bad versions were published.

Exit status: 0 when no project is CONFIRMED, LISTED or POSSIBLE, 1 when one
is, 2 when the check could not run.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "feed":
		return runFeed(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "tasks":
		return runTasks(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "dashboard":
		return runDashboard(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "drill":
		return runDrill(args[1:], stdout, stderr)
	case "trap":
		return runTrap(args[1:], stdout, stderr)
	case "keyuse":
		return runKeyUse(args[1:], stdout, stderr)
	case "versions":
		return runVersions(args[1:], stdout, stderr)
	case "new":
		return runNew(args[1:], stdout, stderr)
	case "guide":
		return runGuide(args[1:], stdout, stderr)
	case "incidents":
		return runIncidents(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "mad-act", versionString())
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "mad-act: unknown command %q\n\n%s", args[0], usage)
	return 2
}

// paths collects repeated --incident options.
type paths []string

func (p *paths) String() string     { return strings.Join(*p, ",") }
func (p *paths) Set(v string) error { *p = append(*p, v); return nil }

// parse reads options wherever they appear among the arguments, so
// "check folder --json" works as well as "check --json folder".
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	return fs
}

func loadIncidents(from paths) ([]*incident.Incident, error) {
	if len(from) == 0 {
		return incident.LoadFS(madact.Incidents, "incidents")
	}
	var incidents []*incident.Incident
	seen := map[string]bool{}
	for _, path := range from {
		loaded, err := incident.LoadPath(path)
		if err != nil {
			return nil, err
		}
		for _, inc := range loaded {
			if seen[inc.ID] {
				return nil, fmt.Errorf("incident %q is given twice", inc.ID)
			}
			seen[inc.ID] = true
			incidents = append(incidents, inc)
		}
	}
	if len(incidents) == 0 {
		return nil, fmt.Errorf("no incident files found in %s", strings.Join(from, ", "))
	}
	return incidents, nil
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("check", stderr)
	var incidentPaths paths
	fs.Var(&incidentPaths, "incident", "")
	noHistory := fs.Bool("no-history", false, "")
	rebuild := fs.Bool("rebuild-tree", false, "")
	registryURL := fs.String("registry-url", "", "")
	all := fs.Bool("all", false, "")
	guides := fs.Bool("guides", false, "")
	asJSON := fs.Bool("json", false, "")
	folders, err := parse(fs, args)
	if err != nil {
		return 2
	}

	incidents, err := loadIncidents(incidentPaths)
	if err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	projects, err := loadProjects(folders, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	var opts check.Options
	if *rebuild {
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		defer cancel()
		opts.Trees = newTrees(ctx, *registryURL, opts.Now)
	}

	run, results := checkAll(incidents, projects, !*noHistory, opts, stderr)
	for _, inc := range incidents {
		run.Incidents = append(run.Incidents, report.NewIncident(inc, results[inc.ID], nil))
	}
	if err := output(stdout, run, report.Options{All: *all, Guides: *guides}, *asJSON); err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	if worst(results) >= check.Possible {
		return 1
	}
	return 0
}

// loadProjects reads every project in the folders as it is on disk. Without
// a folder, the current one is read.
func loadProjects(folders []string, stderr io.Writer) ([]*project.Project, error) {
	if len(folders) == 0 {
		folders = []string{"."}
	}
	roots, err := project.Find(folders)
	if err != nil {
		return nil, err
	}
	var projects []*project.Project
	for _, root := range roots {
		p, err := project.Load(root)
		if err != nil {
			fmt.Fprintf(stderr, "mad-act: skipping %s: %v\n", root, err)
			continue
		}
		projects = append(projects, p)
	}
	if len(projects) == 0 {
		return nil, fmt.Errorf("no project could be read")
	}
	return projects, nil
}

// checkAll checks every project against every incident. The results are
// keyed by incident ID, one per project in the order given.
func checkAll(incidents []*incident.Incident, projects []*project.Project, history bool, opts check.Options, stderr io.Writer) (report.Run, map[string][]check.Result) {
	// Past lockfiles are only worth parsing when they mention a package
	// that some incident names.
	names := map[string]bool{}
	for _, inc := range incidents {
		for _, name := range inc.PackageNames() {
			names[name] = true
		}
	}
	mentions := func(data []byte) bool {
		for name := range names {
			if bytes.Contains(data, []byte(name)) {
				return true
			}
		}
		return false
	}
	named := func(e lockfile.Entry) bool { return names[e.Name] }

	run := report.Run{Projects: len(projects)}
	past := make([][]project.PastLockfile, len(projects))
	for i, p := range projects {
		if !p.IsGit || !history {
			continue
		}
		found, err := p.LockfileHistory(mentions, named)
		if err != nil {
			fmt.Fprintf(stderr, "mad-act: %s: %v\n", p.Name, err)
			continue
		}
		past[i] = found
		run.HistoryRead++
	}

	results := make(map[string][]check.Result, len(incidents))
	for _, inc := range incidents {
		list := make([]check.Result, 0, len(projects))
		for i, p := range projects {
			list = append(list, opts.Project(inc, p, past[i], nil))
		}
		results[inc.ID] = list
	}
	return run, results
}

// newTrees makes what works out the packages of a project without a
// lockfile from the npm registry, or from the mirror named. What the
// registry says is kept for a day in the user's cache folder.
func newTrees(ctx context.Context, registryURL string, now time.Time) *tree.Trees {
	source := registry.New(registryURL)
	resolver := &tree.Resolver{Source: source, Now: now}
	if dir, err := os.UserCacheDir(); err == nil {
		host := "registry"
		if u, err := url.Parse(source.BaseURL); err == nil && u.Host != "" {
			host = strings.NewReplacer(":", "_", "/", "_").Replace(u.Host + u.Path)
		}
		resolver.Cache = filepath.Join(dir, "mad-act", "registry", host)
	}
	return &tree.Trees{Ctx: ctx, Resolver: resolver}
}

func worst(results map[string][]check.Result) check.Verdict {
	worst := check.Clear
	for _, list := range results {
		if w := check.Worst(list); w > worst {
			worst = w
		}
	}
	return worst
}

func output(stdout io.Writer, run report.Run, opts report.Options, asJSON bool) error {
	if asJSON {
		return report.JSON(stdout, run, opts)
	}
	report.Text(stdout, run, opts)
	return nil
}

func runIncidents(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("incidents", stderr)
	var incidentPaths paths
	fs.Var(&incidentPaths, "incident", "")
	if _, err := parse(fs, args); err != nil {
		return 2
	}
	incidents, err := loadIncidents(incidentPaths)
	if err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	for _, inc := range incidents {
		fmt.Fprintf(stdout, "%s\n  %s\n", inc.ID, inc.Title)
		if n := len(inc.PackageNames()); n > 0 {
			fmt.Fprintf(stdout, "  packages: %s\n", strings.Join(inc.PackageNames(), ", "))
		}
		for _, a := range inc.Actions {
			fmt.Fprintf(stdout, "  build step: %s\n", a.Name)
		}
		fmt.Fprintf(stdout, "  source: %s\n", inc.References[0])
	}
	return 0
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "mad-act: validate needs at least one incident file")
		return 2
	}
	status := 0
	for _, path := range args {
		incidents, err := incident.LoadPath(path)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			status = 1
			continue
		}
		for _, inc := range incidents {
			fmt.Fprintf(stdout, "ok  %s\n", inc.ID)
		}
	}
	return status
}
