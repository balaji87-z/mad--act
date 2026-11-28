package lockfile

import (
	"encoding/json"
	"strings"
)

type npmDep struct {
	Version      string            `json:"version"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

// parseNPM reads package-lock.json and npm-shrinkwrap.json. Lockfile versions
// 2 and 3 list every installed package under "packages"; version 1 nests them
// under "dependencies".
func parseNPM(data []byte) ([]Entry, error) {
	var lock struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmDep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	var entries []Entry
	if len(lock.Packages) > 0 {
		const marker = "node_modules/"
		for key, p := range lock.Packages {
			i := strings.LastIndex(key, marker)
			// Keys outside node_modules are the project itself and its
			// workspaces; links point at those.
			if i < 0 || p.Link || p.Version == "" {
				continue
			}
			name := p.Name
			if name == "" {
				name = key[i+len(marker):]
			}
			entries = append(entries, Entry{Name: name, Version: p.Version, Where: key})
		}
		return entries, nil
	}

	var walk func(deps map[string]npmDep, trail string)
	walk = func(deps map[string]npmDep, trail string) {
		for name, dep := range deps {
			where := name
			if trail != "" {
				where = trail + " > " + name
			}
			if dep.Version != "" {
				real, version := unalias(name, dep.Version)
				entries = append(entries, Entry{Name: real, Version: version, Where: where})
			}
			walk(dep.Dependencies, where)
		}
	}
	walk(lock.Dependencies, "")
	return entries, nil
}
