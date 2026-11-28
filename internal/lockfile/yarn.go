package lockfile

import (
	"bufio"
	"bytes"
	"strings"
)

// parseYarn reads yarn.lock in both of its formats: the classic one written
// by Yarn 1 and the YAML one written by Yarn 2 and later. Both are a list of
// blocks, each starting with an unindented header line and holding a version.
func parseYarn(data []byte) ([]Entry, error) {
	var (
		entries    []Entry
		specs      []string
		version    string
		resolution string
	)
	flush := func() {
		defer func() { specs, version, resolution = nil, "", "" }()
		if version == "" {
			return
		}
		if resolution != "" {
			// Yarn 2+: "name@npm:1.2.3". Other protocols (workspace, patch,
			// git) do not come from the npm registry.
			if i := strings.LastIndex(resolution, "@npm:"); i > 0 {
				entries = append(entries, Entry{Name: resolution[:i], Version: resolution[i+len("@npm:"):]})
			}
			return
		}
		seen := map[string]bool{}
		for _, spec := range specs {
			name, rule := splitSpec(spec)
			name, _ = unalias(name, rule)
			if name != "" && !seen[name] {
				seen[name] = true
				entries = append(entries, Entry{Name: name, Version: version})
			}
		}
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			header := strings.TrimSuffix(trimmed, ":")
			if header == "__metadata" {
				continue
			}
			for _, spec := range strings.Split(header, ",") {
				spec = strings.Trim(strings.TrimSpace(spec), `"'`)
				if spec != "" {
					specs = append(specs, spec)
				}
			}
			continue
		}
		if specs == nil {
			continue
		}
		// Only the block's own fields, which are indented by two spaces;
		// deeper lines list its dependencies.
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		key, value := yarnField(trimmed)
		switch key {
		case "version":
			version = value
		case "resolution":
			resolution = value
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	flush()
	return entries, nil
}

// yarnField splits `version "1.2.3"` (Yarn 1) or `version: 1.2.3` (Yarn 2+).
func yarnField(line string) (key, value string) {
	i := strings.IndexAny(line, " :")
	if i < 0 {
		return line, ""
	}
	key = line[:i]
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[i:]), ":"))
	return key, strings.Trim(value, `"'`)
}
