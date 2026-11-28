package workflow

import (
	"regexp"
	"strings"
)

// A lone "&" only separates commands when it stands on its own; inside
// "2>&1" it is part of a redirection.
var commandSeparators = regexp.MustCompile(`&&|\|\||[;|]|\s&(\s|$)`)

// wrappers are words that may come before a command without changing what
// it is.
var wrappers = map[string]bool{
	"sudo": true, "time": true, "exec": true, "command": true, "env": true,
	"if": true, "!": true, "then": true, "else": true, "do": true, "corepack": true,
}

// flagsWithValue are options whose value is the next word, so that word is
// not mistaken for a package name.
var flagsWithValue = map[string]bool{
	"--prefix": true, "--registry": true, "--cache": true, "-w": true, "--workspace": true,
	"--omit": true, "--include": true, "--loglevel": true, "--tag": true, "--userconfig": true,
	"--globalconfig": true, "-C": true, "--dir": true, "--cwd": true, "--filter": true, "-F": true,
	"--mode": true, "--network-timeout": true, "--store-dir": true,
}

// FindInstalls lists the commands in a shell script that download packages
// with npm, npx, Yarn, pnpm or Bun.
func FindInstalls(script string) []Install {
	var installs []Install
	script = strings.ReplaceAll(script, "\\\n", " ")
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, command := range commandSeparators.Split(line, -1) {
			if install, ok := parseInstall(strings.TrimSpace(command)); ok {
				installs = append(installs, install)
			}
		}
	}
	return installs
}

func parseInstall(command string) (Install, bool) {
	var words []string
	for _, w := range strings.Fields(command) {
		w = strings.TrimPrefix(w, "$(")
		w = strings.Trim(w, "\"'`()")
		if w != "" {
			words = append(words, w)
		}
	}

	start := -1
	for i, w := range words {
		if isManager(w) {
			start = i
			break
		}
		isAssignment := strings.Contains(w, "=") && !strings.HasPrefix(w, "-")
		if !wrappers[w] && !isAssignment {
			return Install{}, false
		}
	}
	if start < 0 {
		return Install{}, false
	}

	manager, args := words[start], words[start+1:]
	install := Install{Manager: manager, Command: shorten(command)}
	for _, a := range args {
		if a == "--ignore-scripts" || a == "--ignore-scripts=true" || a == "--mode=skip-build" || a == "skip-build" {
			install.ScriptsOff = true
		}
	}
	global := false
	for _, a := range args {
		if a == "-g" || a == "--global" || a == "--location=global" {
			global = true
		}
	}

	sub, rest := firstPositional(args)
	switch manager {
	case "npx", "pnpx", "bunx":
		install.Manager = "npx"
		return runOnce(install, args)

	case "npm":
		switch sub {
		case "ci", "clean-install", "install-clean", "ic", "cit", "clean-install-test":
			return install, true
		case "install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "it", "install-test":
			return named(install, rest, global), true
		case "exec", "x":
			install.Manager = "npx"
			return runOnce(install, rest)
		}

	case "yarn":
		switch sub {
		case "", "install":
			return install, true
		case "add":
			return named(install, rest, global), true
		case "global":
			if next, after := firstPositional(rest); next == "add" {
				return named(install, after, true), true
			}
		case "dlx":
			install.Manager = "npx"
			return runOnce(install, rest)
		}

	case "pnpm":
		switch sub {
		case "install", "i":
			return install, true
		case "add":
			return named(install, rest, global), true
		case "dlx":
			install.Manager = "npx"
			return runOnce(install, rest)
		}

	case "bun":
		switch sub {
		case "install", "i":
			return install, true
		case "add":
			return named(install, rest, global), true
		case "x":
			install.Manager = "npx"
			return runOnce(install, rest)
		}
	}
	return Install{}, false
}

func isManager(word string) bool {
	switch word {
	case "npm", "npx", "yarn", "pnpm", "pnpx", "bun", "bunx":
		return true
	}
	return false
}

// named handles "install <packages>": packages named on the command line are
// fetched fresh, whatever the lockfile says.
func named(install Install, args []string, global bool) Install {
	for _, word := range positionals(args) {
		// A path or archive on disk is not fetched from the registry.
		if strings.HasPrefix(word, ".") || strings.HasPrefix(word, "/") || strings.HasSuffix(word, ".tgz") {
			continue
		}
		install.Packages = append(install.Packages, parsePackageSpec(word))
	}
	install.Outside = global || len(install.Packages) > 0
	return install
}

// runOnce handles npx and its relatives, which download a package and run it
// unless the project already has it installed.
func runOnce(install Install, args []string) (Install, bool) {
	var pkg string
	for i, a := range args {
		if (a == "-p" || a == "--package") && i+1 < len(args) {
			pkg = args[i+1]
			break
		}
		if value, ok := strings.CutPrefix(a, "--package="); ok {
			pkg = value
			break
		}
	}
	if pkg == "" {
		if words := positionals(args); len(words) > 0 {
			pkg = words[0]
		}
	}
	if pkg == "" {
		return Install{}, false
	}
	install.Outside = true
	install.Packages = []PackageSpec{parsePackageSpec(pkg)}
	return install, true
}

// firstPositional returns the first word that is not an option, and the
// words after it.
func firstPositional(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if flagsWithValue[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a, args[i+1:]
	}
	return "", nil
}

var redirection = regexp.MustCompile(`^[0-9]*[<>]`)

func positionals(args []string) []string {
	var words []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if flagsWithValue[a] || a == "-p" || a == "--package" {
			i++
			continue
		}
		if redirection.MatchString(a) {
			break
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		words = append(words, a)
	}
	return words
}

func parsePackageSpec(word string) PackageSpec {
	if word == "" {
		return PackageSpec{}
	}
	i := strings.Index(word[1:], "@")
	if i < 0 {
		return PackageSpec{Name: word}
	}
	return PackageSpec{Name: word[:i+1], Spec: word[i+2:]}
}

func shorten(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 100 {
		return s[:97] + "..."
	}
	return s
}
