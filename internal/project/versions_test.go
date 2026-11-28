package project

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/testrepo"
)

func at(t *testing.T, stamp string) time.Time {
	t.Helper()
	when, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		t.Fatal(err)
	}
	return when
}

func TestVersionHistory(t *testing.T) {
	repo := testrepo.New(t, t.TempDir())
	repo.Write("package.json", `{"name": "app"}`)
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "1.0.0", "tiny-queue": "1.0.0"}))
	repo.Write("tools/yarn.lock", "date-bits@^1.0.0:\n  version \"1.0.0\"\n")
	// Installed packages are not the project's own files, even when someone
	// committed them.
	repo.Write("node_modules/web-kit/package-lock.json", testrepo.NPMLock(map[string]string{"inner": "9.9.9"}))
	repo.Commit("2026-03-01T10:00:00Z", "start")

	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "1.1.0", "tiny-queue": "1.0.0"}))
	repo.Commit("2026-03-05T10:00:00Z", "update web-kit")

	// A branch that was never merged counts too: its lockfile was installed
	// by whoever worked on it, and by its builds.
	repo.Git("", "checkout", "-q", "-b", "experiment")
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "1.1.0", "tiny-queue": "2.0.0"}))
	repo.Commit("2026-03-06T10:00:00Z", "try tiny-queue 2")
	repo.Git("", "checkout", "-q", "main")

	// A rebased commit keeps the time it was written as its author time.
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "1.2.0", "tiny-queue": "1.0.0"}))
	repo.Git("", "add", "-A")
	repo.GitDated("2026-03-08T10:00:00Z", "2026-03-12T10:00:00Z", "commit", "-q", "-m", "update web-kit again")

	// A lockfile written while merging exists in no commit but the merge.
	repo.Git("", "checkout", "-q", "-b", "side", "HEAD~1")
	repo.Write("notes.txt", "unrelated")
	repo.Commit("2026-03-13T10:00:00Z", "notes")
	repo.Git("", "checkout", "-q", "main")
	repo.Git("2026-03-14T10:00:00Z", "merge", "-q", "--no-ff", "--no-commit", "side")
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "1.2.0", "tiny-queue": "1.0.0", "merge-only": "3.0.0"}))
	repo.Commit("2026-03-14T10:00:00Z", "merge side")

	p, err := Load(repo.Root)
	if err != nil {
		t.Fatal(err)
	}
	h, err := p.VersionHistory()
	if err != nil {
		t.Fatal(err)
	}
	if h.Shallow {
		t.Fatal("a full checkout was reported as shallow")
	}

	for key, want := range map[VersionKey]string{
		{"package-lock.json", "web-kit", "1.0.0"}:    "2026-03-01T10:00:00Z",
		{"package-lock.json", "web-kit", "1.1.0"}:    "2026-03-05T10:00:00Z",
		{"package-lock.json", "tiny-queue", "2.0.0"}: "2026-03-06T10:00:00Z",
		{"package-lock.json", "web-kit", "1.2.0"}:    "2026-03-08T10:00:00Z",
		{"package-lock.json", "merge-only", "3.0.0"}: "2026-03-14T10:00:00Z",
		{"tools/yarn.lock", "date-bits", "1.0.0"}:    "2026-03-01T10:00:00Z",
	} {
		got, ok := h.First[key]
		if !ok || !got.Equal(at(t, want)) {
			t.Errorf("%v first named at %v (found: %v), want %s", key, got, ok, want)
		}
	}
	if len(h.First) != 7 {
		t.Errorf("history holds %d versions, want 7: %v", len(h.First), h.First)
	}
	for path, want := range map[string]string{"package-lock.json": "2026-03-01T10:00:00Z", "tools/yarn.lock": "2026-03-01T10:00:00Z"} {
		if got := h.Started[path]; !got.Equal(at(t, want)) {
			t.Errorf("%s started at %v, want %s", path, got, want)
		}
	}
	if len(h.Started) != 2 {
		t.Errorf("lockfiles in history = %v, want the project's own two", h.Started)
	}
}

// Build machines usually fetch only the newest commit. Its date says
// nothing about when the versions in it were taken.
func TestVersionHistoryOfAShallowCheckout(t *testing.T) {
	base := t.TempDir()
	repo := testrepo.New(t, filepath.Join(base, "full"))
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "1.0.0"}))
	repo.Commit("2026-03-01T10:00:00Z", "start")
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "1.1.0"}))
	repo.Commit("2026-03-05T10:00:00Z", "update")

	shallow := filepath.Join(base, "shallow")
	repo.Git("", "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(repo.Root), shallow)

	p, err := Load(shallow)
	if err != nil {
		t.Fatal(err)
	}
	h, err := p.VersionHistory()
	if err != nil {
		t.Fatal(err)
	}
	if !h.Shallow || len(h.First) != 0 {
		t.Errorf("shallow = %v with %d versions, want a shallow checkout with none", h.Shallow, len(h.First))
	}
}

func TestVersionHistoryNeedsAGitCheckout(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"name": "app"}`)
	p, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := p.VersionHistory(); h != nil || err != nil {
		t.Errorf("history = %v, %v, want none", h, err)
	}
}
