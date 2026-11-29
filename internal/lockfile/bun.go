package lockfile

import (
	"encoding/json"
	"sort"
)

// bunLock is the part of Bun's text lockfile (bun.lock) the tool reads.
// Every package is a list whose first item is "name@version"; the third,
// where there is one, holds what the package says about itself.
type bunLock struct {
	Packages map[string][]json.RawMessage `json:"packages"`
}

func readBun(data []byte) (*bunLock, error) {
	var lock bunLock
	if err := json.Unmarshal(plainJSON(data), &lock); err != nil {
		return nil, err
	}
	return &lock, nil
}

// parseBun reads bun.lock. A package that does not come from the registry
// (a workspace, a folder, a git address) has no version number and is left
// out, as in the other formats.
func parseBun(data []byte) ([]Entry, error) {
	lock, err := readBun(data)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	for where, items := range lock.Packages {
		var spec string
		if len(items) == 0 || json.Unmarshal(items[0], &spec) != nil {
			continue
		}
		name, version := splitSpec(spec)
		if name == "" || version == "" || version[0] < '0' || version[0] > '9' {
			continue
		}
		entries = append(entries, Entry{Name: name, Version: version, Where: where})
	}
	return entries, nil
}

// bunCommands lists the command names the packages of a bun.lock provide.
func bunCommands(data []byte) []string {
	lock, err := readBun(data)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, items := range lock.Packages {
		if len(items) < 3 {
			continue
		}
		var about struct {
			Bin map[string]string `json:"bin"`
		}
		if json.Unmarshal(items[2], &about) != nil {
			continue
		}
		for name := range about.Bin {
			seen[name] = true
		}
	}
	commands := make([]string, 0, len(seen))
	for name := range seen {
		commands = append(commands, name)
	}
	sort.Strings(commands)
	return commands
}

// plainJSON turns the JSON that Bun writes, which may end a list with a
// comma and may hold comments, into JSON that any reader takes.
func plainJSON(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			switch c {
			case '\\':
				if i+1 < len(data) {
					i++
					out = append(out, data[i])
				}
			case '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
			out = append(out, c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			i--
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			i++
		case c == ',':
			// A comma is dropped when only space, and comments, stand
			// between it and the bracket that closes the list.
			j := i + 1
			for j < len(data) {
				if data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r' {
					j++
					continue
				}
				if data[j] == '/' && j+1 < len(data) && data[j+1] == '/' {
					for j < len(data) && data[j] != '\n' {
						j++
					}
					continue
				}
				break
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}
