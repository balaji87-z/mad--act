package draft

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/balaji87-z/mad-act/internal/incident"
)

// width is where a comment line is wrapped.
const width = 78

// YAML writes the file: the incident in the format "mad-act validate" reads,
// with comments that say where each part came from and what is missing. The
// result is read back before it is returned, so a file that this command
// writes is always one the other commands accept.
func (d *Draft) YAML() ([]byte, error) {
	inc := d.Incident
	root := mapping()
	root.HeadComment = comment(d.header, 0)

	add(root, "id", text(inc.ID))
	add(root, "title", text(inc.Title))
	if inc.Summary != "" {
		summary := text(inc.Summary)
		summary.Style = yaml.FoldedStyle
		key := add(root, "summary", summary)
		key.HeadComment = comment([]string{"Copied from " + d.summaryFrom + ". Rewrite it in your own words."}, 0)
	}
	add(root, "target", text(inc.Target))

	if len(inc.Packages) > 0 {
		packages := &yaml.Node{Kind: yaml.SequenceNode}
		for _, p := range inc.Packages {
			item := mapping()
			item.HeadComment = comment(d.about[p.Name], 2)
			add(item, "ecosystem", text(p.Ecosystem))
			add(item, "name", name(p.Name))
			if len(p.Versions) > 0 {
				add(item, "versions", quoted(p.Versions))
			}
			if p.AllVersions {
				add(item, "all_versions", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
			}
			if len(p.Ranges) > 0 {
				ranges := &yaml.Node{Kind: yaml.SequenceNode}
				for _, r := range p.Ranges {
					one := mapping()
					one.Style = yaml.FlowStyle
					for _, end := range [][2]string{{"from", r.From}, {"before", r.Before}, {"through", r.Through}} {
						if end[1] != "" {
							add(one, end[0], quote(end[1]))
						}
					}
					ranges.Content = append(ranges.Content, one)
				}
				add(item, "ranges", ranges)
			}
			if w := window(p.Window); w != nil {
				add(item, "window", w)
			}
			if p.StartsFrom != "" {
				add(item, "starts_from", text(p.StartsFrom))
			}
			packages.Content = append(packages.Content, item)
		}
		add(root, "packages", packages)
	}

	if len(inc.Actions) > 0 {
		actions := &yaml.Node{Kind: yaml.SequenceNode}
		for _, a := range inc.Actions {
			item := mapping()
			item.HeadComment = comment(d.about[a.Name], 2)
			add(item, "name", text(a.Name))
			if len(a.Commits) > 0 {
				add(item, "commits", quoted(a.Commits))
			}
			if len(a.Tags) > 0 {
				add(item, "tags", quoted(a.Tags))
			}
			if a.AllTags {
				add(item, "all_tags", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
			}
			if w := window(a.Window); w != nil {
				add(item, "window", w)
			}
			actions.Content = append(actions.Content, item)
		}
		add(root, "actions", actions)
	}

	if t := inc.Traces; len(t.Files)+len(t.Domains)+len(t.Strings) > 0 {
		traces := mapping()
		for _, kind := range []struct {
			name  string
			items []string
		}{{"files", t.Files}, {"domains", t.Domains}, {"strings", t.Strings}} {
			if len(kind.items) > 0 {
				add(traces, kind.name, quoted(kind.items))
			}
		}
		add(root, "traces", traces)
	}

	references := &yaml.Node{Kind: yaml.SequenceNode}
	for _, ref := range inc.References {
		references.Content = append(references.Content, text(ref))
	}
	add(root, "references", references)

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	data := buf.Bytes()
	if _, err := incident.Parse(data); err != nil {
		return nil, fmt.Errorf("the file that was written does not read back: %w", err)
	}
	if wrapped := wrapSummary(data, inc.Summary); wrapped != nil {
		data = wrapped
	}
	return data, nil
}

// wrapSummary breaks the summary over several lines. The encoder writes a
// folded block on one long line, and a folded block reads the same when it
// is broken between words. The result is read back, and given up (nil) if
// the summary does not come out as it went in.
func wrapSummary(data []byte, summary string) []byte {
	const indent = "  "
	line := []byte("summary: >-\n" + indent + summary + "\n")
	if summary == "" || strings.Contains(summary, "  ") || !bytes.Contains(data, line) {
		return nil
	}
	var wrapped []string
	current := ""
	for _, word := range strings.Split(summary, " ") {
		switch {
		case current == "":
			current = word
		case len(indent)+len(current)+1+len(word) > width:
			wrapped = append(wrapped, indent+current)
			current = word
		default:
			current += " " + word
		}
	}
	wrapped = append(wrapped, indent+current)
	out := bytes.Replace(data, line, []byte("summary: >-\n"+strings.Join(wrapped, "\n")+"\n"), 1)
	if back, err := incident.Parse(out); err != nil || back.Summary != summary {
		return nil
	}
	return out
}

func mapping() *yaml.Node { return &yaml.Node{Kind: yaml.MappingNode} }

// add appends one field to a mapping and returns the node of its name.
func add(m *yaml.Node, name string, value *yaml.Node) *yaml.Node {
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}
	m.Content = append(m.Content, key, value)
	return key
}

// text is a string the encoder may write plain or quoted, as it needs.
func text(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}

// name is a package name. A scoped one needs quotes, and gets the double
// quotes the hand-written files use.
func name(s string) *yaml.Node {
	if strings.HasPrefix(s, "@") {
		return quote(s)
	}
	return text(s)
}

func quote(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.DoubleQuotedStyle}
}

// quoted is a list on one line, each item in double quotes, as the
// hand-written incident files have it.
func quoted(items []string) *yaml.Node {
	list := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
	for _, item := range items {
		list.Content = append(list.Content, quote(item))
	}
	return list
}

func window(w incident.Window) *yaml.Node {
	if w.Start == nil && w.End == nil {
		return nil
	}
	// Block style: on one line the encoder would put each time in quotes.
	node := mapping()
	for _, end := range []struct {
		name string
		at   *time.Time
	}{{"start", w.Start}, {"end", w.End}} {
		if end.at != nil {
			add(node, end.name, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!timestamp", Value: end.at.UTC().Format(time.RFC3339)})
		}
	}
	return node
}

// comment wraps lines of text into a comment. Each line is made safe first:
// part of the text comes from public services, and a line break in it would
// otherwise end the comment and start a field. inset is how far the encoder
// will indent the comment.
func comment(lines []string, inset int) string {
	var out []string
	for _, line := range lines {
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
		words := strings.Fields(short(line, 2000))
		if len(words) == 0 {
			out = append(out, "#")
			continue
		}
		// A list item continues under its text, not under its dash.
		hang := indent
		if words[0] == "-" {
			hang += "  "
		}
		current := indent + words[0]
		for _, word := range words[1:] {
			if inset+2+len(current)+1+len(word) > width {
				out = append(out, "# "+current)
				current = hang + word
				continue
			}
			current += " " + word
		}
		out = append(out, "# "+current)
	}
	return strings.Join(out, "\n")
}
