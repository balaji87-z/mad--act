package lockfile

import (
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// parsePNPM reads pnpm-lock.yaml. The package version is part of each key
// under "packages" (and "snapshots" from lockfile version 9), and the way it
// is written changed between lockfile versions:
//
//	version 5:  /name/1.2.3  or  /@scope/name/1.2.3_peer@4.5.6
//	version 6:  /name@1.2.3  or  /@scope/name@1.2.3(peer@4.5.6)
//	version 9:  name@1.2.3   or  '@scope/name@1.2.3(peer@4.5.6)'
func parsePNPM(data []byte) ([]Entry, error) {
	var lock struct {
		LockfileVersion yaml.Node            `yaml:"lockfileVersion"`
		Packages        map[string]yaml.Node `yaml:"packages"`
		Snapshots       map[string]yaml.Node `yaml:"snapshots"`
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	major := 9
	if digits, _, _ := strings.Cut(lock.LockfileVersion.Value, "."); digits != "" {
		if n, err := strconv.Atoi(digits); err == nil {
			major = n
		}
	}

	var entries []Entry
	add := func(key string) {
		var name, version string
		if major < 6 {
			name, version = pnpmSlashKey(key)
		} else {
			key = strings.TrimPrefix(key, "/")
			if i := strings.Index(key, "("); i >= 0 {
				key = key[:i]
			}
			name, version = splitSpec(key)
		}
		if name != "" && version != "" {
			entries = append(entries, Entry{Name: name, Version: version})
		}
	}
	for key := range lock.Packages {
		add(key)
	}
	for key := range lock.Snapshots {
		add(key)
	}
	return entries, nil
}

func pnpmSlashKey(key string) (name, version string) {
	parts := strings.Split(strings.TrimPrefix(key, "/"), "/")
	// Very old lockfiles put the registry host first: registry.npmjs.org/name/1.2.3.
	if len(parts) >= 3 && !strings.HasPrefix(parts[0], "@") && strings.Contains(parts[0], ".") {
		parts = parts[1:]
	}
	switch {
	case len(parts) >= 3 && strings.HasPrefix(parts[0], "@"):
		name, version = parts[0]+"/"+parts[1], parts[2]
	case len(parts) >= 2 && !strings.HasPrefix(parts[0], "@"):
		name, version = parts[0], parts[1]
	default:
		return "", ""
	}
	if i := strings.IndexAny(version, "_("); i >= 0 {
		version = version[:i]
	}
	return name, version
}
