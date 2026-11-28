// Package testrepo builds small git checkouts for tests, with commits made
// at stated times.
package testrepo

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type Repo struct {
	t    testing.TB
	Root string
}

// New starts an empty checkout in root, on a branch called main. The test
// is skipped when git is not installed.
func New(t testing.TB, root string) *Repo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &Repo{t: t, Root: root}
	r.Git("", "init", "-q", "-b", "main")
	return r
}

// Git runs a git command in the checkout. A commit it makes is dated when,
// such as "2026-01-12T10:00:00Z".
func (r *Repo) Git(when string, args ...string) {
	r.t.Helper()
	r.GitDated(when, when, args...)
}

// GitDated is Git with separate times for the author and the committer, as
// a rebased commit has.
func (r *Repo) GitDated(authored, committed string, args ...string) {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.Root, "-c", "user.name=test", "-c", "user.email=test@example.com",
		"-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = os.Environ()
	if authored != "" {
		cmd.Env = append(cmd.Env, "GIT_AUTHOR_DATE="+authored, "GIT_COMMITTER_DATE="+committed)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// Write puts a file in the checkout without committing it.
func (r *Repo) Write(name, content string) {
	r.t.Helper()
	full := filepath.Join(r.Root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// Commit commits every change in the checkout, dated when.
func (r *Repo) Commit(when, message string) {
	r.t.Helper()
	r.Git(when, "add", "-A")
	r.Git(when, "commit", "-q", "-m", message)
}

// NPMLock writes an npm lockfile that names the given versions, by package
// name. Each package is on a line of its own, so two branches that change
// different packages merge without a conflict.
func NPMLock(versions map[string]string) string {
	type entry struct {
		Version string `json:"version"`
	}
	packages := map[string]any{"": map[string]string{"name": "app"}}
	for name, version := range versions {
		packages["node_modules/"+name] = entry{version}
	}
	data, err := json.MarshalIndent(map[string]any{"lockfileVersion": 3, "packages": packages}, "", "  ")
	if err != nil {
		panic(err)
	}
	return string(data) + "\n"
}
