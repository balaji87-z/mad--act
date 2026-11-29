package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/balaji87-z/mad-act/internal/secrets"
)

// The steps for replacing a secret are printed once for each kind of
// secret, and not once for each secret: an organisation with twenty AWS
// keys in reach reads the AWS steps one time.

// guideOrder is what every list of guides opens with.
const guideOrder = "Cancel the old value where it was issued, make a new one, store the new one in GitHub under the same name, " +
	"and look for use of the old one. Cancel first: whoever copied the old value can use it until then, and a build that " +
	"stops in the meantime costs less."

const guideGuess = "What each secret is for is a guess from its name."

// guided is one guide and the secrets it is for.
type guided struct {
	secrets.Guide
	Names []string
}

// guidesFor groups the secrets that have to be replaced by their guide, in
// the order of the list. project, when set, keeps only the secrets in
// reach of that project's jobs.
func guidesFor(lists [][]Secret, project string) []guided {
	var out []guided
	at := map[string]int{}
	for _, list := range lists {
		for _, s := range list {
			if s.Guide == nil || (project != "" && !s.heldBy(project)) {
				continue
			}
			n, seen := at[s.Guide.ID]
			if !seen {
				n = len(out)
				at[s.Guide.ID] = n
				out = append(out, guided{Guide: *s.Guide})
			}
			if !contains(out[n].Names, s.Name) {
				out[n].Names = append(out[n].Names, s.Name)
			}
		}
	}
	return out
}

// heldBy reports whether a job of the project holds the secret. The
// project may be listed with " (possible)" after its name.
func (s Secret) heldBy(project string) bool {
	return contains(s.Projects, project) || contains(s.Projects, project+" (possible)")
}

// store is what GitHub records about the secret for one project, or nil
// when GitHub was not asked.
func (s Secret) store(project string) *Store {
	for n, name := range s.Projects {
		if n < len(s.Stores) && (name == project || name == project+" (possible)") {
			return &s.Stores[n]
		}
	}
	return nil
}

// howTo says, under a list of secrets to replace, where the steps for
// replacing them are.
func howTo(exposed []Secret, guides bool) string {
	if guides {
		return "How to replace each one is at the end of this report."
	}
	command := "mad-act guide"
	for _, s := range exposed {
		if s.Name != everySecret {
			command += " " + s.Name
		}
	}
	if command == "mad-act guide" {
		// Only "every secret the repository can use": no name to look up.
		return "How to replace them: list the secrets in the project's Settings, under Secrets and variables, Actions. \"mad-act guide NAME ...\" then prints the steps for each, and --guides adds the general steps to this report."
	}
	if len(exposed) == 1 {
		return fmt.Sprintf("How to replace it: \"%s\" prints the steps, and --guides adds them to this report.", command)
	}
	return fmt.Sprintf("How to replace each one: \"%s\" prints the steps, and --guides adds them to this report.", command)
}

// plain turns the marks around a command into quotes, for a report that is
// not Markdown.
func plain(text string) string { return strings.ReplaceAll(text, "`", `"`) }

// guides prints, at the end of a report, the steps for every kind of
// secret the report listed.
func (p *printer) guides(run Run) {
	var lists [][]Secret
	for _, in := range run.Incidents {
		lists = append(lists, in.Secrets)
	}
	list := guidesFor(lists, "")
	if len(list) == 0 {
		return
	}
	p.line("")
	p.line("%s", strings.Repeat("-", 72))
	p.wrapped("", "  ", "HOW TO REPLACE the secrets listed above. "+guideOrder)
	p.wrapped("  ", "  ", plain(secrets.Store))
	p.wrapped("  ", "  ", "GitHub records the storing and nothing else, so a secret shown as replaced may still have an old value that works. "+guideGuess)
	for _, g := range list {
		p.line("")
		p.wrapped(column, column+"  ", g.title(strings.Join(g.Names, ", ")))
		for _, step := range g.steps() {
			p.wrapped(column+"  "+step[0]+": ", column+"    ", plain(step[1]))
		}
	}
}

// title names the secrets and the guide they get.
func (g guided) title(names string) string {
	if names == everySecret {
		return capital(g.What)
	}
	return names + ": " + g.What
}

// steps lists the parts of a guide that are filled in, each with its name.
func (g guided) steps() [][2]string {
	steps := [][2]string{{"Cancel", g.Cancel}, {"New", g.New}, {"Look", g.Look}}
	if g.Better != "" {
		steps = append(steps, [2]string{"Better", g.Better})
	}
	if g.Source != "" {
		steps = append(steps, [2]string{"Source", g.Source})
	}
	return steps
}

// storeCommand is the command that stores a new value for a secret of a
// project, or "" when there is none to give. There is none for an
// organisation secret: "gh secret set --org" also sets which projects may
// use the secret, to the private ones unless told otherwise, so it would
// take the secret away from projects that have it now.
func storeCommand(name, repo string, st *Store) string {
	if name == everySecret || (st != nil && st.Where == "organisation") {
		return ""
	}
	switch {
	case repo == "":
		return "gh secret set " + name
	case st != nil && strings.HasPrefix(st.Where, "environment "):
		env := strings.TrimPrefix(st.Where, "environment ")
		if strings.ContainsAny(env, " \t") {
			env = `"` + env + `"`
		}
		return fmt.Sprintf("gh secret set %s --repo %s --env %s", name, repo, env)
	}
	return fmt.Sprintf("gh secret set %s --repo %s", name, repo)
}

// taskGuides writes the guides for the secrets of one project into its
// task, with the command that stores each new value.
func taskGuides(say func(string, ...any), in Incident, project, repo string) {
	list := guidesFor([][]Secret{in.Secrets}, project)
	if len(list) == 0 {
		return
	}
	say("")
	say("## How to replace the secrets")
	say("")
	say("%s %s", guideOrder, guideGuess)
	for _, g := range list {
		say("")
		say("**%s**", g.title(quoted(g.Names)))
		say("")
		say("1. Cancel: %s", g.Cancel)
		say("2. New: %s", g.New)
		say("3. Store: %s", storeStep(in, g.Names, project, repo))
		say("4. Look: %s", g.Look)
		if g.Better != "" {
			say("")
			say("Better: %s", g.Better)
		}
		if g.Source != "" {
			say("")
			say("Source: %s", g.Source)
		}
	}
}

// storeStep says how to store the new values of the named secrets of one
// project.
func storeStep(in Incident, names []string, project, repo string) string {
	var commands, shared, gone []string
	for _, name := range names {
		var st *Store
		for _, s := range in.Secrets {
			if s.Name == name {
				st = s.store(project)
			}
		}
		if st != nil && st.State == stateNotStored {
			gone = append(gone, name)
			continue
		}
		if st != nil && st.Where == "organisation" {
			shared = append(shared, name)
			continue
		}
		if command := storeCommand(name, repo, st); command != "" {
			commands = append(commands, "`"+command+"`")
		}
	}
	var text string
	switch {
	case len(commands) > 0:
		text = strings.Join(commands, ", ") + " asks for the new value and stores it; so does the secret's page under Settings, Secrets and variables, Actions."
	case len(gone) == 0 && len(shared) == 0:
		text = "Each under its own name, under Settings, Secrets and variables, Actions (`gh secret set NAME`)."
	}
	if len(shared) > 0 {
		text = strings.TrimSpace(text + fmt.Sprintf(" %s: give it the new value on the organisation's page under Settings, Secrets and variables, Actions. `gh secret set --org` would also set afresh which projects may use it.",
			quoted(shared)+map[bool]string{true: " is an organisation secret", false: " are organisation secrets"}[len(shared) == 1]))
	}
	if len(gone) > 0 {
		text = strings.TrimSpace(text + fmt.Sprintf(" GitHub has no %s for the project now, so there is nothing to store unless a build still needs it. The old value is still to be cancelled.",
			quoted(gone)))
	}
	return text
}

// quoted joins names, each marked as code.
func quoted(names []string) string {
	marked := make([]string, len(names))
	for i, name := range names {
		marked[i] = "`" + name + "`"
		if name == everySecret {
			marked[i] = name
		}
	}
	return strings.Join(marked, ", ")
}

// NamedGuide is the guide a secret gets from its name alone.
type NamedGuide struct {
	Name string `json:"name"`
	secrets.Kind
	Guide secrets.Guide `json:"how_to_replace"`
}

// GuidesByName looks up the guide for each name.
func GuidesByName(names []string) []NamedGuide {
	list := make([]NamedGuide, len(names))
	for i, name := range names {
		list[i] = NamedGuide{Name: name, Kind: secrets.Classify(name), Guide: secrets.GuideFor(name)}
	}
	return list
}

// GuidesText prints the steps for replacing each named secret, or, without
// a name, the list of the guides there are.
func GuidesText(w io.Writer, names []string) {
	p := &printer{w: w}
	if len(names) == 0 {
		p.wrapped("", "", "The tool has a guide for each of these kinds of secret. \"mad-act guide NAME ...\" prints the steps for a secret of that name.")
		p.line("")
		all := secrets.Guides()
		longest := 0
		for _, g := range all {
			longest = max(longest, len(g.ID))
		}
		for _, g := range all {
			p.line("  %-*s  %s", longest, g.ID, g.What)
		}
		return
	}
	p.wrapped("", "", guideOrder+" "+guideGuess)
	for _, named := range GuidesByName(names) {
		g := named.Guide
		p.line("")
		p.wrapped("", "  ", fmt.Sprintf("%s: %s", named.Name, g.What))
		p.wrapped("  1. Cancel: ", "     ", plain(g.Cancel))
		p.wrapped("  2. New: ", "     ", plain(g.New))
		p.wrapped("  3. Store: ", "     ", plain(strings.ReplaceAll(secrets.Store, "gh secret set NAME", "gh secret set "+named.Name)))
		p.wrapped("  4. Look: ", "     ", plain(g.Look))
		if g.Better != "" {
			p.wrapped("  Better: ", "     ", plain(g.Better))
		}
		if g.Source != "" {
			p.line("  Source: %s", g.Source)
		}
	}
}

// GuidesJSON prints the same as JSON: the named secrets with their guides,
// or every guide.
func GuidesJSON(w io.Writer, names []string) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if len(names) == 0 {
		return enc.Encode(secrets.Guides())
	}
	return enc.Encode(GuidesByName(names))
}
