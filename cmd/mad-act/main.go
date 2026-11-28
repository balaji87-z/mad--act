// Command mad-act tells a team whether a poisoned open-source package or
// build step reached their projects, and which build secrets were in reach.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	madact "github.com/balaji87-z/mad-act"
	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/report"
)

const version = "0.1.0-dev"

const usage = `mad-act checks projects for poisoned packages and build steps.

Usage:
  mad-act check [options] [folder ...]   check projects on this computer
  mad-act incidents [options]            list the incidents the tool knows
  mad-act validate file ...              check incident files for mistakes
  mad-act version

A folder is one project, or a folder that holds one project per sub-folder.
Without a folder, the current one is checked.

Options for check:
  --incident path   an incident file, or a folder of them (may be repeated);
                    without it, the incidents built into the tool are used
  --no-history      do not read past versions of lockfiles from git
  --all             also list clear projects and incidents
  --json            print the results as JSON

Exit status: 0 when no project is LISTED or POSSIBLE, 1 when one is,
2 when the check could not run.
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
	case "incidents":
		return runIncidents(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "mad-act", version)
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
	all := fs.Bool("all", false, "")
	asJSON := fs.Bool("json", false, "")
	folders, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(folders) == 0 {
		folders = []string{"."}
	}

	incidents, err := loadIncidents(incidentPaths)
	if err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	roots, err := project.Find(folders)
	if err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}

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

	type loaded struct {
		project *project.Project
		past    []project.PastLockfile
	}
	var projects []loaded
	run := report.Run{}
	for _, root := range roots {
		p, err := project.Load(root)
		if err != nil {
			fmt.Fprintf(stderr, "mad-act: skipping %s: %v\n", root, err)
			continue
		}
		entry := loaded{project: p}
		if p.IsGit && !*noHistory {
			past, err := p.LockfileHistory(mentions, named)
			if err != nil {
				fmt.Fprintf(stderr, "mad-act: %s: %v\n", p.Name, err)
			} else {
				entry.past = past
				run.HistoryRead++
			}
		}
		projects = append(projects, entry)
	}
	if len(projects) == 0 {
		fmt.Fprintln(stderr, "mad-act: no project could be read")
		return 2
	}
	run.Projects = len(projects)

	worst := check.Clear
	for _, inc := range incidents {
		results := make([]check.Result, 0, len(projects))
		for _, entry := range projects {
			results = append(results, check.Project(inc, entry.project, entry.past))
		}
		report.Sort(results)
		if w := check.Worst(results); w > worst {
			worst = w
		}
		run.Incidents = append(run.Incidents, report.Incident{Incident: inc, Results: results})
	}

	if *asJSON {
		if err := report.JSON(stdout, run); err != nil {
			fmt.Fprintln(stderr, "mad-act:", err)
			return 2
		}
	} else {
		report.Text(stdout, run, report.Options{All: *all})
	}
	if worst >= check.Possible {
		return 1
	}
	return 0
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
