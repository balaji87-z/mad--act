// Command plant builds the planted test organisation of mad-act on GitHub:
// made-up projects with real builds, a made-up package store, and a planted
// attack in which one harmless package version and one harmless build step
// stand for poisoned ones. planted/README.md describes it and holds the
// results.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const usage = `plant builds the planted test organisation of mad-act on GitHub.

Usage, from the top of the mad-act repository:
  go run ./planted/plant --owner NAME setup      create the projects as they were before the attack
  go run ./planted/plant --owner NAME attack     publish the stand-in for a poisoned version, move the
                                                 label of the build step, and let the projects update
  go run ./planted/plant --owner NAME end        remove it, move the label back, repair some projects
  go run ./planted/plant --owner NAME incidents  write the two incident files of this run
  go run ./planted/plant [--prefix P] score scan.json
                                                 compare a "mad-act scan --json" report with what was planted

NAME is a GitHub organisation or user that you may create projects in. It
gets 19 public projects. The steps use the "gh" and "git" programs, signed
in as you, and print every command they run. A step that stopped half-way
can be run again: it carries on from where it stopped.

Options:
  --owner name     the organisation or user to plant in
  --prefix text    put this before the name of every project, such as
                   "planted-", when the owner also holds real projects;
                   give it to every step, and to "score"
  --work folder    where the run keeps its local copies and its record
                   (default: .planted)
  --out folder     where "incidents" and "score" write (default:
                   planted/results)
`

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func main() {
	os.Exit(runPlant(os.Args[1:]))
}

func runPlant(args []string) int {
	fs := flag.NewFlagSet("plant", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	owner := fs.String("owner", "", "")
	prefix := fs.String("prefix", "", "")
	work := fs.String("work", ".planted", "")
	out := fs.String("out", filepath.Join("planted", "results"), "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "plant:", err)
		return 1
	}
	if fs.NArg() == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	step := fs.Arg(0)

	switch step {
	case "registry":
		// Used by planted/relock.sh: the package store as plain files.
		if fs.NArg() != 4 {
			fmt.Fprintln(os.Stderr, "usage: plant registry folder address before|during|after")
			return 2
		}
		now := time.Now()
		if err := writeRegistry(fs.Arg(1), filepath.Join("planted", "tarballs"), fs.Arg(2), Phase(fs.Arg(3)), Times{Poisoned: now, Removed: now}); err != nil {
			return fail(err)
		}
		return 0

	case "score":
		if fs.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "usage: plant score scan.json")
			return 2
		}
		data, err := os.ReadFile(fs.Arg(1))
		if err != nil {
			return fail(err)
		}
		rows, err := score(data, *prefix)
		if err != nil {
			return fail(err)
		}
		record, err := json.MarshalIndent(struct {
			Tally Tally `json:"tally"`
			Rows  []Row `json:"cases"`
		}{tally(rows), rows}, "", "  ")
		if err != nil {
			return fail(err)
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(filepath.Join(*out, "results.json"), append(record, '\n'), 0o644); err != nil {
			return fail(err)
		}
		fmt.Print(markdown(rows))
		return 0
	}

	if *owner == "" {
		fmt.Fprintln(os.Stderr, "plant: --owner is needed: the GitHub organisation or user to plant in")
		return 2
	}
	p := &planter{hub: hub{owner: *owner, prefix: *prefix, work: *work}, source: "planted"}
	if err := p.load(); err != nil {
		return fail(err)
	}
	var err error
	switch step {
	case "setup":
		err = p.setup()
	case "attack":
		err = p.attack()
	case "end":
		err = p.end()
	case "incidents":
		if err = writeIncidents(p.state, filepath.Join(*out, "incidents")); err == nil {
			var record []byte
			if record, err = json.MarshalIndent(p.state, "", "  "); err == nil {
				err = os.WriteFile(filepath.Join(*out, "run.json"), append(record, '\n'), 0o644)
			}
		}
	default:
		fmt.Fprintf(os.Stderr, "plant: unknown step %q\n\n%s", step, usage)
		return 2
	}
	if saveErr := p.save(); err == nil {
		err = saveErr
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
