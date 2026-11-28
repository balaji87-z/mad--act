package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
)

const source = "https://github.com/balaji87-z/mad-act/blob/main/planted/README.md"

// stamp writes a moment the way incident files hold it.
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// packageEnd is the last moment a build could still be handed the poisoned
// version: the file server goes on serving a removed file for a while.
func packageEnd(ended time.Time) time.Time {
	return ended.Add(cacheTime).Truncate(time.Minute).Add(time.Minute)
}

// incidentFiles returns the two incident files of the planted attack, by
// file name, with the times and commit of this run.
func incidentFiles(s *State) (map[string]string, error) {
	if s.Began == nil || s.Ended == nil || s.BadCommit == "" {
		return nil, errors.New("the planted attack has not begun and ended yet")
	}
	step := s.Owner + "/" + s.Prefix + stepRepo
	files := map[string]string{
		packageIncident + ".yaml": fmt.Sprintf(`# The planted attack of the mad-act test organisation. It is not a real
# attack: fast-cache-planted is a made-up package in a made-up package store,
# and its version 6.0.0 only prints two lines when it is installed.
id: %s
title: "Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version"
summary: >-
  A made-up package of the planted test organisation %s. Version 6.0.0 was
  published to the organisation's own package store, with an install script,
  to stand for a poisoned version, and removed again a few minutes later.
target: build-secrets
reported: %s
packages:
  - ecosystem: npm
    name: %s
    versions: ["%s"]
    window:
      start: %s
      end: %s
    starts_from: install-script
traces:
  domains: ["example-exfil.invalid"]
references:
  - %s
`, packageIncident, s.Owner, stamp(*s.Ended), poisonedPackage, poisonedVersion, stamp(*s.Began), stamp(packageEnd(*s.Ended)), source),

		stepIncident + ".yaml": fmt.Sprintf(`# The planted attack of the mad-act test organisation. It is not a real
# attack: release-step is a made-up build step, and the hijacked copy only
# prints a line.
id: %s
title: "Planted test, not a real attack: the label v2 of %s was moved to a hijacked copy"
summary: >-
  A made-up build step of the planted test organisation %s. Its label v2 was
  moved to a commit that stands for a hijacked copy, a new label v2.4.0 was
  added there, and both were undone a few minutes later.
target: build-secrets
reported: %s
actions:
  - name: %s
    commits: ["%s"]
    tags: ["v2", "v2.4.0"]
    window:
      start: %s
      end: %s
references:
  - %s
`, stepIncident, step, s.Owner, stamp(*s.Ended), step, s.BadCommit, stamp(*s.Began), stamp(*s.Ended), source),
	}
	for name, text := range files {
		if _, err := incident.Parse([]byte(text)); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return files, nil
}

func writeIncidents(s *State, dir string) error {
	files, err := incidentFiles(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}
