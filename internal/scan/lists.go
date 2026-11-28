package scan

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/balaji87-z/mad-act/internal/check"
)

// A build can print what it installed: "npm ls --all", "pnpm ls --depth
// Infinity" or "yarn list" after the install. That list is the one record
// of the versions a build really had, and it is there for projects without
// a lockfile too. The reader below finds such lists in a job's log.

var (
	// stamped is the time GitHub puts before every line of a log.
	stamped = regexp.MustCompile(`^\x{FEFF}?\d{4}-\d\d-\d\dT[\d:.]+Z `)

	// A line of a list as npm and Yarn draw it: the branch, then
	// name@version. A line of Yarn that names a rule ("ms@^2.1.1") is not a
	// version and does not match.
	atEntry = regexp.MustCompile(`^[│ ]*[├└][─┬ ]+((?:@[\w.-]+/)?[\w.-]+)@v?(\d+\.\d+\.\d+[\w.+-]*)( .*)?$`)
	// The same as pnpm draws it: name, a space, version. The packages the
	// project asks for itself have no branch before them.
	spaceEntry = regexp.MustCompile(`^(?:[│ ]*[├└][─┬ ]+)?((?:@[\w.-]+/)?[\w.-]+) v?(\d+\.\d+\.\d+[\w.+-]*)( .*)?$`)
)

// listCommand reports whether a line of a build script prints the packages
// that are installed, and describes the list it prints.
func listCommand(line string) (check.Listing, bool) {
	words := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
	for i := 0; i < len(words); i++ {
		manager := words[i]
		if manager != "npm" && manager != "pnpm" && manager != "yarn" {
			continue
		}
		// The words of this one command, up to whatever joins it to the next.
		end := i + 1
		for end < len(words) && !strings.ContainsAny(words[end], ";&|") && words[end] != "#" {
			end++
		}
		args := words[i+1 : end]
		list := check.Listing{Manager: manager, Full: manager == "yarn"}
		found, positional := false, 0
		for n := 0; n < len(args); n++ {
			arg := args[n]
			switch {
			case arg == "ls" || arg == "list":
				found = true
			case arg == "global" && manager == "yarn", arg == "-g", arg == "--global", arg == "--location=global":
				list.Global = true
			case arg == "--all" || arg == "-a":
				if manager == "npm" {
					list.Full = true
				}
			case arg == "--depth" && n+1 < len(args):
				n++
				list.Full = strings.EqualFold(args[n], "infinity")
			case strings.HasPrefix(arg, "--depth="):
				list.Full = strings.EqualFold(strings.TrimPrefix(arg, "--depth="), "infinity")
			case arg == "--json" || arg == "--parseable" || arg == "-p" || arg == "--long" || arg == "-l":
				// Another layout than the drawn tree, which is not read.
				return check.Listing{}, false
			case strings.HasPrefix(arg, "--omit") || strings.HasPrefix(arg, "--prod") || strings.HasPrefix(arg, "--only") ||
				arg == "--dev" || arg == "-P" || arg == "-D" || strings.HasPrefix(arg, "--pattern") || strings.HasPrefix(arg, "--filter"):
				list.Partial = true
			case strings.HasPrefix(arg, "-"):
			case found:
				// "npm ls name" lists one package only.
				positional++
			}
		}
		if !found {
			continue
		}
		if positional > 0 || list.Partial {
			list.Partial, list.Full = true, false
		}
		// The global packages are all at the top, so any list of them is
		// the whole of them.
		if list.Global && !list.Partial {
			list.Full = true
		}
		return list, true
	}
	return check.Listing{}, false
}

// listReader is handed a job's log line by line and collects the lists of
// installed packages in it.
type listReader struct {
	log *check.Log
	// header is set while the lines of a step's script are being shown,
	// before its output.
	header bool
	// list is the list the step in hand prints, when it prints one.
	list *check.Listing
}

var (
	groupRun   = []byte("##[group]Run ")
	endGroup   = []byte("##[endgroup]")
	scriptLine = []byte("\x1b[36;1m")
	postJob    = []byte("Post job cleanup.")
	anyGroup   = []byte("##[group]")
)

func (r *listReader) line(line []byte) {
	// Most lines of a log are the output of steps that print no list.
	if r.list == nil && !r.header && !bytes.Contains(line, anyGroup) {
		return
	}
	line = bytes.TrimRight(stamped.ReplaceAll(line, nil), "\r\n")
	switch {
	case bytes.HasPrefix(line, groupRun):
		r.finish()
		r.header = true
		r.command(string(line[len(groupRun):]))
		return
	case r.header && bytes.HasPrefix(line, scriptLine):
		r.command(strings.TrimSuffix(string(line[len(scriptLine):]), "\x1b[0m"))
		return
	case r.header && bytes.HasPrefix(line, endGroup):
		r.header = false
		return
	case bytes.HasPrefix(line, postJob) || bytes.HasPrefix(line, anyGroup):
		r.finish()
		return
	}
	if r.header || r.list == nil || bytes.Contains(line, []byte("UNMET ")) {
		return
	}
	entry := atEntry
	if r.list.Manager == "pnpm" {
		entry = spaceEntry
	}
	m := entry.FindSubmatch(line)
	if m == nil {
		return
	}
	name, version := string(m[1]), string(m[2])
	if r.log.Installed == nil {
		r.log.Installed = map[string][]string{}
	}
	for _, have := range r.log.Installed[name] {
		if have == version {
			return
		}
	}
	r.log.Installed[name] = append(r.log.Installed[name], version)
}

// command looks at one line of the script of the step in hand.
func (r *listReader) command(script string) {
	if r.list != nil {
		return
	}
	if list, ok := listCommand(script); ok {
		r.list = &list
	}
}

// finish ends the step in hand.
func (r *listReader) finish() {
	if r.list != nil {
		r.log.Lists = append(r.log.Lists, *r.list)
	}
	r.list, r.header = nil, false
}
