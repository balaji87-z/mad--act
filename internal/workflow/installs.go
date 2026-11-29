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
// with npm, npx, Yarn, pnpm or Bun. The script starts in dir, a folder of
// the repository ("." for the top, "" when it is not known), and each
// command is given the folder it runs in.
func FindInstalls(script, dir string) []Install {
	var installs []Install
	script = strings.ReplaceAll(script, "\\\n", " ")
	// An expression is one word, whatever spaces it is written with.
	script = expression.ReplaceAllStringFunc(script, squeeze)
	var stack []string
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// A change of folder inside brackets ends with the brackets.
		outer, bracketed := dir, strings.HasPrefix(line, "(")
		for _, command := range commandSeparators.Split(line, -1) {
			words := strings.Fields(strings.Trim(strings.TrimSpace(command), "()"))
			if len(words) > 0 {
				switch words[0] {
				case "cd":
					dir = enter(dir, words[1:])
					continue
				case "pushd":
					stack = append(stack, dir)
					dir = enter(dir, words[1:])
					continue
				case "popd":
					dir = ""
					if n := len(stack); n > 0 {
						dir, stack = stack[n-1], stack[:n-1]
					}
					continue
				}
			}
			if install, ok := parseInstall(strings.TrimSpace(command)); ok {
				install.Dir = installDir(dir, install.Dir)
				installs = append(installs, install)
			}
		}
		if bracketed {
			dir = outer
		}
	}
	return installs
}

// enter returns the folder a "cd" leaves the script in, or "" when the
// command does not say: no folder, a shell variable, or a way out of the
// repository.
func enter(dir string, args []string) string {
	if len(args) != 1 {
		return ""
	}
	return Folder(dir, strings.Trim(args[0], "\"'"))
}

// Folder joins a folder of the repository and a path written in a
// workflow, which is relative to it. It returns "" when either is not
// known, or when the result cannot be told from the text: a shell variable,
// the home folder, or a path that leaves the repository.
func Folder(dir, to string) string {
	to = expression.ReplaceAllStringFunc(strings.TrimSpace(to), squeeze)
	for _, top := range []string{"${{github.workspace}}", "$GITHUB_WORKSPACE", "${GITHUB_WORKSPACE}"} {
		if rest, ok := strings.CutPrefix(to, top); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
			dir, to = ".", strings.TrimPrefix(rest, "/")
		}
	}
	if to == "" {
		return dir
	}
	plain := expression.ReplaceAllString(to, "")
	if dir == "" || strings.HasPrefix(to, "/") || strings.HasPrefix(to, "-") || strings.ContainsAny(plain, "$~`*") {
		return ""
	}
	// path.Clean would mangle an expression that holds a slash or dots, so
	// the path is cleaned piece by piece.
	parts := strings.Split(dir, "/")
	if dir == "." {
		parts = nil
	}
	for _, piece := range splitPath(to) {
		switch piece {
		case "", ".":
		case "..":
			if len(parts) == 0 {
				return ""
			}
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, piece)
		}
	}
	if len(parts) == 0 {
		return "."
	}
	return strings.Join(parts, "/")
}

// squeeze takes the spaces out of an expression, so that it is one word.
func squeeze(e string) string { return strings.Join(strings.Fields(e), "") }

// splitPath splits a path at its slashes, leaving expressions whole.
func splitPath(p string) []string {
	var pieces []string
	var piece strings.Builder
	for len(p) > 0 {
		if loc := expression.FindStringIndex(p); loc != nil && loc[0] == 0 {
			piece.WriteString(p[:loc[1]])
			p = p[loc[1]:]
			continue
		}
		if p[0] == '/' {
			pieces = append(pieces, piece.String())
			piece.Reset()
		} else {
			piece.WriteByte(p[0])
		}
		p = p[1:]
	}
	return append(pieces, piece.String())
}

// installDir applies the option of an install command that names another
// folder ("--prefix web") to the folder the command runs in.
func installDir(dir, option string) string {
	if option == "" {
		return dir
	}
	return Folder(dir, option)
}

// folderOptions are the options that make an install command work in
// another folder.
var folderOptions = map[string]bool{"--prefix": true, "-C": true, "--dir": true, "--cwd": true}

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
	for i, a := range args {
		if a == "--ignore-scripts" || a == "--ignore-scripts=true" || a == "--mode=skip-build" || a == "skip-build" {
			install.ScriptsOff = true
		}
		// Until FindInstalls joins it to the folder the command runs in,
		// Dir holds the folder an option names.
		if name, value, ok := strings.Cut(a, "="); ok && folderOptions[name] {
			install.Dir = value
		} else if folderOptions[a] && i+1 < len(args) {
			install.Dir = args[i+1]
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
			install = named(install, rest, global)
			install.Loose = !install.Outside
			return install, true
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
			// On a build machine pnpm keeps to the lockfile unless told
			// not to.
			for _, a := range args {
				if a == "--no-frozen-lockfile" || a == "--frozen-lockfile=false" || a == "--fix-lockfile" {
					install.Loose = true
				}
			}
			return install, true
		case "add":
			return named(install, rest, global), true
		case "dlx":
			install.Manager = "npx"
			return runOnce(install, rest)
		}

	case "bun":
		switch sub {
		case "ci":
			return install, true
		case "install", "i":
			// Bun keeps to the lockfile only when told to.
			install.Loose = true
			for _, a := range args {
				if a == "--frozen-lockfile" || a == "--frozen-lockfile=true" || a == "--production" || a == "-p" {
					install.Loose = false
				}
			}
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
	install.Global = global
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
