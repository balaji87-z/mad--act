package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// The planted organisation has a package store of its own: a folder of
// plain files that npm, Yarn and pnpm accept as a registry. Its packages are
// made up and do nothing, so the "poisoned" version can be installed for
// real, by real builds, without anything harmful running.

// Phase is a moment in the planted attack.
type Phase string

const (
	Before Phase = "before" // the poisoned version does not exist yet
	During Phase = "during" // it is the newest version
	After  Phase = "after"  // it has been removed, and a repaired version published
)

const (
	poisonedPackage = "fast-cache-planted"
	poisonedVersion = "6.0.0"
	repairedVersion = "6.0.1"
)

// release is one version of a made-up package. Published is its made-up
// publish time; the poisoned and repaired versions are published when the
// planted attack begins and ends, so theirs is left empty here.
type release struct {
	Name, Version, Published string
}

var releases = []release{
	{poisonedPackage, "4.5.4", "2024-08-19T08:00:00Z"},
	{poisonedPackage, "5.2.0", "2025-03-02T08:00:00Z"},
	{poisonedPackage, poisonedVersion, ""},
	{poisonedPackage, repairedVersion, ""},
	{"web-kit-planted", "2.3.0", "2025-06-10T08:00:00Z"},
	{"tiny-queue-planted", "2.4.0", "2025-09-01T07:00:00Z"},
	{"markdown-thing-planted", "3.0.0", "2025-04-01T06:00:00Z"},
	{"flaky-native-planted", "1.0.0", "2025-01-15T09:00:00Z"},
}

// Times are the moments of the planted attack that the registry records.
type Times struct {
	// Poisoned is when the poisoned version was published.
	Poisoned time.Time
	// Removed is when it was removed and the repaired version published.
	Removed time.Time
}

func tarballName(name, version string) string { return name + "-" + version + ".tgz" }

// writeRegistry writes the package store as it is in one phase: one file per
// package, named after it, that lists its versions the way the npm registry
// does, and the packed versions under "-/". base is the address the folder
// will be served from.
func writeRegistry(dir, tarballs, base string, phase Phase, times Times) error {
	if err := os.RemoveAll(filepath.Join(dir, "-")); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "-"), 0o755); err != nil {
		return err
	}

	type document struct {
		Name     string                    `json:"name"`
		DistTags map[string]string         `json:"dist-tags"`
		Versions map[string]map[string]any `json:"versions"`
		Time     map[string]string         `json:"time"`
	}
	documents := map[string]*document{}
	var names []string

	for _, r := range releases {
		published := r.Published
		installable := true
		switch {
		case r.Version == poisonedVersion && r.Name == poisonedPackage:
			if phase == Before {
				continue
			}
			published = times.Poisoned.UTC().Format(time.RFC3339)
			// Like npm, the store keeps the publish time of a version it
			// has removed, and nothing else of it.
			installable = phase == During
		case r.Version == repairedVersion && r.Name == poisonedPackage:
			if phase != After {
				continue
			}
			published = times.Removed.UTC().Format(time.RFC3339)
		}

		doc := documents[r.Name]
		if doc == nil {
			doc = &document{Name: r.Name, DistTags: map[string]string{}, Versions: map[string]map[string]any{}, Time: map[string]string{}}
			documents[r.Name] = doc
			names = append(names, r.Name)
		}
		doc.Time[r.Version] = published
		if _, ok := doc.Time["created"]; !ok {
			doc.Time["created"] = published
		}
		doc.Time["modified"] = published
		if !installable {
			continue
		}

		file := tarballName(r.Name, r.Version)
		data, err := os.ReadFile(filepath.Join(tarballs, file))
		if err != nil {
			return err
		}
		manifest, err := packedManifest(data)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		if manifest["name"] != r.Name || manifest["version"] != r.Version {
			return fmt.Errorf("%s holds %v %v", file, manifest["name"], manifest["version"])
		}
		sha := sha1.Sum(data)
		sum := sha512.Sum512(data)
		manifest["_id"] = r.Name + "@" + r.Version
		manifest["dist"] = map[string]string{
			"tarball":   base + "/-/" + file,
			"shasum":    hex.EncodeToString(sha[:]),
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		}
		if scripts, ok := manifest["scripts"].(map[string]any); ok {
			for _, hook := range []string{"preinstall", "install", "postinstall"} {
				if _, has := scripts[hook]; has {
					manifest["hasInstallScript"] = true
				}
			}
		}
		doc.Versions[r.Version] = manifest
		// The releases are listed oldest first, so the last one that can be
		// installed is the newest.
		doc.DistTags["latest"] = r.Version
		if err := os.WriteFile(filepath.Join(dir, "-", file), data, 0o644); err != nil {
			return err
		}
	}

	sort.Strings(names)
	for _, name := range names {
		data, err := json.MarshalIndent(documents[name], "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// packedManifest reads package.json out of a packed package.
func packedManifest(tgz []byte) (map[string]any, error) {
	zr, err := gzip.NewReader(bytesReader(tgz))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(zr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("no package.json inside")
		}
		if err != nil {
			return nil, err
		}
		if header.Name != "package/package.json" {
			continue
		}
		var manifest map[string]any
		if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
			return nil, err
		}
		return manifest, nil
	}
}
