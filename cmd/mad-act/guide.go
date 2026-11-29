package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/balaji87-z/mad-act/internal/report"
)

const guideUsage = `mad-act guide says how to replace a secret.

Usage:
  mad-act guide [--json] [name ...]

For each name of a secret it prints four steps: cancel the old value where
it was issued, make a new one, store it in GitHub, and look for use of the
old one. Without a name it lists the guides there are.

The tool sees only the name of a secret, never its value, so which guide a
secret gets is a guess from its name: NPM_TOKEN gets the steps for an npm
access token, AWS_SECRET_ACCESS_KEY the steps for an AWS access key, and a
name it cannot read the general steps. The tasks print the same guides for
the secrets of each project, and so do the reports of check, feed and scan
when run with --guides.

guide reads nothing and contacts nobody.

Options:
  --json   print the guides as JSON
`

func runGuide(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("guide", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, guideUsage) }
	asJSON := fs.Bool("json", false, "")
	names, err := parse(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	if *asJSON {
		if err := report.GuidesJSON(stdout, names); err != nil {
			fmt.Fprintln(stderr, "mad-act:", err)
			return 2
		}
		return 0
	}
	report.GuidesText(stdout, names)
	return 0
}
