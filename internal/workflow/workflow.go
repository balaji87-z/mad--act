// Package workflow reads GitHub Actions workflow files and reports, for each
// job, what malware running inside that job could reach: the secrets the job
// is handed, what its built-in token may do, which packages it installs and
// how, and which ready-made build steps it runs.
package workflow

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type File struct {
	Path string `json:"path"`
	Name string `json:"name,omitempty"`
	Jobs []Job  `json:"jobs"`
}

type Job struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// Secrets are the names of the stored secrets the job refers to,
	// including ones set for the whole workflow. The built-in token is
	// reported separately in Token.
	Secrets []string `json:"secrets"`
	// AllSecrets is set when the job is handed every secret the repository
	// has, through "secrets: inherit" or toJSON(secrets).
	AllSecrets bool        `json:"all_secrets,omitempty"`
	Token      Token       `json:"token"`
	Installs   []Install   `json:"installs,omitempty"`
	Actions    []ActionRef `json:"actions,omitempty"`
	// Reusable is the workflow this job hands over to, when it has no steps
	// of its own. The tool does not follow it.
	Reusable string `json:"reusable,omitempty"`
	// Environment is the deployment environment the job names, whose
	// secrets it is handed on top of the repository's.
	Environment string `json:"environment,omitempty"`
}

// Token describes the permissions of the token GitHub gives every job.
type Token struct {
	// Stated is false when neither the job nor the workflow sets
	// permissions, so the repository's default applies.
	Stated bool     `json:"stated"`
	All    string   `json:"all,omitempty"` // "read-all" or "write-all"
	Write  []string `json:"write,omitempty"`
	Read   []string `json:"read,omitempty"`
}

// Install is one command in a job that downloads packages.
type Install struct {
	Manager string `json:"manager"` // npm, npx, yarn, pnpm or bun
	Command string `json:"command"`
	Step    string `json:"step,omitempty"`
	// ScriptsOff is set when the command, or the environment it runs in,
	// switches install scripts off.
	ScriptsOff bool `json:"scripts_off"`
	// Outside is set when the command fetches packages without consulting
	// the project's lockfile: a named package, a global install, or a
	// run-once command such as npx.
	Outside bool `json:"outside"`
	// Loose is set when the command works out versions afresh where
	// package.json and the lockfile disagree ("npm install"), where a
	// command such as "npm ci" stops.
	Loose bool `json:"loose,omitempty"`
	// Global is set for an install for the whole machine ("npm install
	// -g"), which a list of the project's packages does not show.
	Global   bool          `json:"global,omitempty"`
	Packages []PackageSpec `json:"packages,omitempty"`
	// Shown is the name GitHub gives the step in a build record.
	Shown string `json:"-"`
	// Dir is the folder of the repository the command runs in: "." for the
	// top, "" when the tool could not work it out. It can hold expressions,
	// as in "labs/${{matrix.lab}}".
	Dir string `json:"dir,omitempty"`
}

type PackageSpec struct {
	Name string `json:"name"`
	Spec string `json:"spec,omitempty"`
}

// ActionRef is a ready-made build step a job runs: "uses: owner/repo@ref".
type ActionRef struct {
	Name string `json:"name"`
	Ref  string `json:"ref"`
	// Pinned is set when Ref is a full commit ID, which cannot be moved to
	// other code the way a label can.
	Pinned bool   `json:"pinned"`
	Step   string `json:"step,omitempty"`
	// Shown is the name GitHub gives the step in a build record.
	Shown string `json:"-"`
}

var (
	secretDot     = regexp.MustCompile(`(?i)\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)`)
	secretIndex   = regexp.MustCompile(`(?i)\bsecrets\[\s*['"]([^'"]+)['"]\s*\]`)
	secretsAsJSON = regexp.MustCompile(`(?i)toJSON\(\s*secrets\s*\)`)
	fullCommit    = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

const builtInToken = "GITHUB_TOKEN"

// Parse reads one workflow file.
func Parse(path string, data []byte) (*File, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: not a workflow file", path)
	}

	file := &File{Path: path, Name: scalar(get(root, "name"))}
	workflowEnv := get(root, "env")
	workflowPerms := get(root, "permissions")
	workflowDir := Folder(".", runsIn(root))

	jobs := get(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return file, nil
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		node := resolve(jobs.Content[i+1])
		if node.Kind != yaml.MappingNode {
			continue
		}
		job := Job{ID: jobs.Content[i].Value, Name: scalar(get(node, "name"))}

		var texts []string
		collect(node, &texts)
		collect(workflowEnv, &texts)
		job.Secrets, job.AllSecrets = secretsIn(texts)
		if scalar(get(node, "secrets")) == "inherit" {
			job.AllSecrets = true
		}

		perms := get(node, "permissions")
		if perms == nil {
			perms = workflowPerms
		}
		job.Token = parseToken(perms)

		if uses := scalar(get(node, "uses")); uses != "" {
			job.Reusable = uses
		}
		// "environment: name" or "environment: {name: ..., url: ...}".
		if env := resolve(get(node, "environment")); env != nil {
			if job.Environment = scalar(env); env.Kind == yaml.MappingNode {
				job.Environment = scalar(get(env, "name"))
			}
		}

		jobDir := workflowDir
		if to := runsIn(node); to != "" {
			jobDir = Folder(".", to)
		}
		scriptsOff := envSwitchesScriptsOff(workflowEnv) || envSwitchesScriptsOff(get(node, "env"))
		steps := get(node, "steps")
		if steps != nil && steps.Kind == yaml.SequenceNode {
			for n, step := range steps.Content {
				step = resolve(step)
				if step.Kind != yaml.MappingNode {
					continue
				}
				name := scalar(get(step, "name"))
				label := name
				if label == "" {
					label = fmt.Sprintf("step %d", n+1)
				}
				if uses := scalar(get(step, "uses")); uses != "" {
					if ref, ok := parseUses(uses); ok {
						ref.Step = label
						ref.Shown = shownAs(name, uses)
						job.Actions = append(job.Actions, ref)
					}
				}
				if run := scalar(get(step, "run")); run != "" {
					off := scriptsOff || envSwitchesScriptsOff(get(step, "env"))
					dir := jobDir
					if to := scalar(get(step, "working-directory")); to != "" {
						dir = Folder(".", to)
					}
					for _, install := range FindInstalls(run, dir) {
						install.Step = label
						install.Shown = shownAs(name, run)
						install.ScriptsOff = install.ScriptsOff || off
						job.Installs = append(job.Installs, install)
					}
				}
			}
		}
		file.Jobs = append(file.Jobs, job)
	}
	return file, nil
}

// Label is the job's display name: "id" or "id (name)".
func (j Job) Label() string {
	if j.Name != "" && j.Name != j.ID {
		return fmt.Sprintf("%s (%s)", j.ID, j.Name)
	}
	return j.ID
}

// runsIn returns the folder that "defaults: run: working-directory" sets
// for a workflow or a job, or "".
func runsIn(node *yaml.Node) string {
	return scalar(get(get(get(node, "defaults"), "run"), "working-directory"))
}

// shownAs is the name GitHub gives a step in a build record: the step's own
// name, or "Run" and the first line of what it runs.
func shownAs(name, runs string) string {
	if name != "" {
		return name
	}
	first, _, _ := strings.Cut(strings.TrimSpace(runs), "\n")
	return "Run " + strings.TrimSpace(first)
}

// Shows reports whether a job in a build record, under the name GitHub
// shows for it, is a run of this job. GitHub shows the job's name, or its ID
// when it has none, and adds the matrix values or the name of a job in a
// reusable workflow after it: "test (20, ubuntu)", "release / publish".
func (j Job) Shows(shown string) bool {
	written := j.Name
	if written == "" {
		written = j.ID
	}
	if SameName(written, shown) {
		return true
	}
	for _, mark := range []string{" (", " / "} {
		for at := 0; ; {
			i := strings.Index(shown[at:], mark)
			if i < 0 {
				break
			}
			at += i
			if SameName(written, shown[:at]) {
				return true
			}
			at += len(mark)
		}
	}
	return false
}

var expression = regexp.MustCompile(`\$\{\{.*?\}\}`)

// SameName reports whether a name as GitHub shows it in a build record can
// come from a name as a workflow file writes it. A written name may hold
// expressions such as "${{ matrix.node }}", which stand for any text.
func SameName(written, shown string) bool {
	written, shown = strings.TrimSpace(written), strings.TrimSpace(shown)
	if !strings.Contains(written, "${{") {
		return written == shown
	}
	parts := expression.Split(written, -1)
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	pattern, err := regexp.Compile("^" + strings.Join(parts, ".*") + "$")
	return err == nil && pattern.MatchString(shown)
}

// InstallsPackages reports whether any step of the job downloads packages.
func (j Job) InstallsPackages() bool { return len(j.Installs) > 0 }

// ScriptsOff reports whether every install command in the job that follows
// the lockfile has install scripts switched off.
func (j Job) ScriptsOff() bool {
	found := false
	for _, in := range j.Installs {
		if in.Outside {
			continue
		}
		if !in.ScriptsOff {
			return false
		}
		found = true
	}
	return found
}

// tokenAbilities turns permission names into plain words. Anything not
// listed is shown under its GitHub name.
var tokenAbilities = map[string]string{
	"contents":        "change code",
	"packages":        "publish packages",
	"actions":         "change and cancel builds",
	"pull-requests":   "change pull requests",
	"issues":          "change issues",
	"deployments":     "create deployments",
	"id-token":        "request short-lived cloud keys",
	"pages":           "publish the project's website",
	"security-events": "change security alerts",
	"statuses":        "change commit statuses",
	"checks":          "change check results",
	"attestations":    "sign build attestations",
}

// Describe says in plain words what the job's built-in token could do.
func (t Token) Describe() string {
	switch {
	case !t.Stated:
		return "not set in the workflow, so the repository's default applies (read-only, or read and write)"
	case t.All == "write-all":
		return "could change code and everything else in the repository (write-all)"
	case len(t.Write) == 0 && (t.All == "read-all" || len(t.Read) > 0):
		return "read only"
	case len(t.Write) == 0:
		return "no access"
	}
	abilities := make([]string, 0, len(t.Write))
	for _, scope := range t.Write {
		if words, ok := tokenAbilities[scope]; ok {
			abilities = append(abilities, words)
		} else {
			abilities = append(abilities, "write "+scope)
		}
	}
	return "could " + strings.Join(abilities, ", ")
}

// CanRequestCloudKeys reports whether the job may ask a cloud provider for
// short-lived keys (OpenID Connect), which leaves no stored secret to list.
func (t Token) CanRequestCloudKeys() bool {
	if t.All == "write-all" {
		return true
	}
	for _, scope := range t.Write {
		if scope == "id-token" {
			return true
		}
	}
	return false
}

func parseToken(node *yaml.Node) Token {
	node = resolve(node)
	if node == nil {
		return Token{}
	}
	token := Token{Stated: true}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Value == "read-all" || node.Value == "write-all" {
			token.All = node.Value
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			scope, level := node.Content[i].Value, node.Content[i+1].Value
			switch level {
			case "write":
				token.Write = append(token.Write, scope)
			case "read":
				token.Read = append(token.Read, scope)
			}
		}
		sort.Strings(token.Write)
		sort.Strings(token.Read)
	}
	return token
}

func secretsIn(texts []string) (names []string, all bool) {
	seen := map[string]bool{}
	for _, text := range texts {
		if secretsAsJSON.MatchString(text) {
			all = true
		}
		for _, pattern := range []*regexp.Regexp{secretDot, secretIndex} {
			for _, m := range pattern.FindAllStringSubmatch(text, -1) {
				// GitHub treats secret names without regard to case.
				name := strings.ToUpper(m[1])
				if name != builtInToken && !seen[name] {
					seen[name] = true
					names = append(names, name)
				}
			}
		}
	}
	sort.Strings(names)
	return names, all
}

// envSwitchesScriptsOff looks in an "env:" block for the settings that stop
// npm, pnpm and Yarn from running install scripts.
func envSwitchesScriptsOff(env *yaml.Node) bool {
	env = resolve(env)
	if env == nil || env.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(env.Content); i += 2 {
		key := strings.ToLower(env.Content[i].Value)
		value := strings.ToLower(strings.TrimSpace(env.Content[i+1].Value))
		switch key {
		case "npm_config_ignore_scripts":
			if value == "true" || value == "1" {
				return true
			}
		case "yarn_enable_scripts":
			if value == "false" || value == "0" {
				return true
			}
		}
	}
	return false
}

// parseUses reads "owner/repo@ref" or "owner/repo/path@ref". Steps kept in
// the project itself ("./path") and container images ("docker://") are not
// build steps fetched from another repository.
func parseUses(uses string) (ActionRef, bool) {
	uses = strings.TrimSpace(uses)
	if strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") {
		return ActionRef{}, false
	}
	name, ref, ok := strings.Cut(uses, "@")
	if !ok || !strings.Contains(name, "/") {
		return ActionRef{}, false
	}
	return ActionRef{Name: name, Ref: ref, Pinned: fullCommit.MatchString(ref)}, true
}

// get returns the value of a key in a mapping, or nil.
func get(node *yaml.Node, key string) *yaml.Node {
	node = resolve(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func scalar(node *yaml.Node) string {
	node = resolve(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

// resolve follows a YAML alias to the node it points at.
func resolve(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

// collect gathers every piece of text under a node, keys and values alike.
func collect(node *yaml.Node, out *[]string) {
	node = resolve(node)
	if node == nil {
		return
	}
	if node.Kind == yaml.ScalarNode {
		*out = append(*out, node.Value)
		return
	}
	for _, child := range node.Content {
		collect(child, out)
	}
}
