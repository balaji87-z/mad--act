// Package lockfile reads the four lockfile formats used by projects that
// install npm packages, and lists the exact package versions each one names.
package lockfile

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Entry is one package version named by a lockfile.
type Entry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Where is the place inside the lockfile that names the package, for
	// formats that record it.
	Where string `json:"where,omitempty"`
}

type Kind string

const (
	NPM  Kind = "npm"
	Yarn Kind = "yarn"
	PNPM Kind = "pnpm"
	Bun  Kind = "bun"
)

// Names are the lockfile names Parse understands.
var Names = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}

// Unread are lockfiles the tool does not read: the binary lockfile that Bun
// wrote before it changed to text. A project that only has one of these is
// treated as having no lockfile.
var Unread = []string{"bun.lockb"}

func KindOf(filename string) (Kind, bool) {
	switch path.Base(filepath.ToSlash(filename)) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return NPM, true
	case "yarn.lock":
		return Yarn, true
	case "pnpm-lock.yaml":
		return PNPM, true
	case "bun.lock":
		return Bun, true
	}
	return "", false
}

func IsUnread(filename string) bool {
	base := path.Base(filepath.ToSlash(filename))
	for _, name := range Unread {
		if base == name {
			return true
		}
	}
	return false
}

// Parse lists the package versions named by a lockfile. The format is chosen
// by the file name.
func Parse(filename string, data []byte) ([]Entry, error) {
	kind, ok := KindOf(filename)
	if !ok {
		return nil, fmt.Errorf("%s is not a lockfile the tool can read", filename)
	}
	var entries []Entry
	var err error
	switch kind {
	case NPM:
		entries, err = parseNPM(data)
	case Yarn:
		entries, err = parseYarn(data)
	case PNPM:
		entries, err = parsePNPM(data)
	case Bun:
		entries, err = parseBun(data)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filename, err)
	}
	return tidy(entries), nil
}

// tidy removes duplicates and sorts, so results do not depend on map order.
func tidy(entries []Entry) []Entry {
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Where < b.Where
	})
	out := entries[:0]
	for i, e := range entries {
		if i > 0 && e == entries[i-1] {
			continue
		}
		out = append(out, e)
	}
	return out
}

// splitSpec splits "name@rest" at the first "@" that is not the leading one
// of a scoped name, so "@scope/pkg@^1.0.0" gives "@scope/pkg" and "^1.0.0".
func splitSpec(s string) (name, rest string) {
	if s == "" {
		return "", ""
	}
	i := strings.Index(s[1:], "@")
	if i < 0 {
		return s, ""
	}
	return s[:i+1], s[i+2:]
}

// unalias follows an alias such as "npm:real-name@1.2.3" to the package that
// is really installed.
func unalias(name, version string) (string, string) {
	if rest, ok := strings.CutPrefix(version, "npm:"); ok {
		if real, v := splitSpec(rest); real != "" {
			return real, v
		}
	}
	return name, version
}
