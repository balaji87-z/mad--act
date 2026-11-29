package lockfile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

// Commands lists the command names that the packages in a lockfile provide,
// such as "tsc" from the typescript package. A build that runs "npx tsc" uses
// the installed copy when one provides that command, and only downloads a
// package named "tsc" when none does.
//
// Only package-lock.json (versions 2 and 3), the Yarn 2+ yarn.lock and
// bun.lock record this. For other lockfiles the result is empty.
func Commands(filename string, data []byte) []string {
	kind, ok := KindOf(filename)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	switch kind {
	case Bun:
		return bunCommands(data)
	case NPM:
		var lock struct {
			Packages map[string]struct {
				Bin map[string]string `json:"bin"`
			} `json:"packages"`
		}
		if json.Unmarshal(data, &lock) != nil {
			return nil
		}
		for _, p := range lock.Packages {
			for name := range p.Bin {
				seen[name] = true
			}
		}
	case Yarn:
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		inBin := false
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case line == "  bin:":
				inBin = true
			case inBin && strings.HasPrefix(line, "    "):
				if name, _, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
					seen[strings.Trim(name, `"'`)] = true
				}
			default:
				inBin = false
			}
		}
	}
	commands := make([]string, 0, len(seen))
	for name := range seen {
		commands = append(commands, name)
	}
	sort.Strings(commands)
	return commands
}
