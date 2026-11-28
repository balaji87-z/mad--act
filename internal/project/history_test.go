package project

import (
	"testing"

	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/testrepo"
)

// A lockfile written while merging exists in no commit but the merge. If
// it named a poisoned version and the next commit fixed it, the merge commit
// is the only record that the project ever used it.
func TestLockfileHistoryReadsMergeCommits(t *testing.T) {
	repo := testrepo.New(t, t.TempDir())
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"fast-cache": "5.2.0"}))
	repo.Commit("2026-01-10T10:00:00Z", "start")

	repo.Git("", "checkout", "-q", "-b", "side")
	repo.Write("notes.txt", "unrelated")
	repo.Commit("2026-01-11T10:00:00Z", "notes")
	repo.Git("", "checkout", "-q", "main")
	repo.Write("readme.txt", "also unrelated")
	repo.Commit("2026-01-11T11:00:00Z", "readme")

	repo.Git("2026-01-12T10:00:00Z", "merge", "-q", "--no-ff", "--no-commit", "side")
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"fast-cache": "6.0.0"}))
	repo.Commit("2026-01-12T10:00:00Z", "merge side")

	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"fast-cache": "6.0.1"}))
	repo.Commit("2026-01-13T10:00:00Z", "move to the fixed version")

	p, err := Load(repo.Root)
	if err != nil {
		t.Fatal(err)
	}
	past, err := p.LockfileHistory(
		func([]byte) bool { return true },
		func(e lockfile.Entry) bool { return e.Name == "fast-cache" })
	if err != nil {
		t.Fatal(err)
	}

	versions := map[string]int{}
	for _, old := range past {
		for _, e := range old.Entries {
			versions[e.Version]++
		}
	}
	// Each version was written by one commit, and the merge is counted once
	// although git lists it against both parents.
	for _, version := range []string{"5.2.0", "6.0.0", "6.0.1"} {
		if versions[version] != 1 {
			t.Errorf("fast-cache %s was read from %d commits, want 1 (all: %v)", version, versions[version], versions)
		}
	}
}
