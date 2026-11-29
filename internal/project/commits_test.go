package project

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/lockfile"
	"github.com/balaji87-z/mad-act/internal/testrepo"
)

func commitID(t *testing.T, repo *testrepo.Repo, name string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repo.Root, "rev-parse", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// A project read out of a commit must be the project that Load reads from
// the same files on disk.
func TestCommitIsReadLikeAFolder(t *testing.T) {
	org := filepath.Join("..", "..", "testdata", "org")
	names, err := os.ReadDir(org)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range names {
		name := entry.Name()
		t.Run(name, func(t *testing.T) {
			repo := testrepo.New(t, filepath.Join(t.TempDir(), name))
			if err := os.CopyFS(repo.Root, os.DirFS(filepath.Join(org, name))); err != nil {
				t.Fatal(err)
			}
			// Installed packages and hidden folders are not the project's
			// own files, on disk or in a commit.
			repo.Write("node_modules/dep/package.json", `{"dependencies": {"fast-cache": "6.0.0"}}`)
			repo.Write(".cache/package-lock.json", "not a lockfile")
			repo.Commit("2026-01-12T10:00:00Z", "Add the project")

			onDisk, err := Load(repo.Root)
			if err != nil {
				t.Fatal(err)
			}
			inCommit, err := NewCommits(repo.Root, name).At(commitID(t, repo, "HEAD"))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(onDisk, inCommit) {
				t.Errorf("read from disk:\n%+v\nread from the commit:\n%+v", onDisk, inCommit)
			}
		})
	}
}

// The commit is read from git's store, not from the folder: the files on
// disk may be of another commit, or not there at all.
func TestCommitIsReadWithoutCheckingOut(t *testing.T) {
	repo := testrepo.New(t, filepath.Join(t.TempDir(), "app"))
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"fast-cache": "6.0.0"}))
	repo.Write(".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - run: npm ci\n")
	repo.Commit("2026-01-12T10:00:00Z", "Take the new version")
	bad := commitID(t, repo, "HEAD")
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"fast-cache": "5.2.0"}))
	repo.Git("", "rm", "-q", "-r", ".github")
	repo.Commit("2026-01-12T15:00:00Z", "Go back")
	good := commitID(t, repo, "HEAD")

	// Another folder that holds the same commits and no files.
	bare := filepath.Join(t.TempDir(), "fetched")
	if out, err := exec.Command("git", "init", "-q", bare).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := exec.Command("git", "-C", bare, "fetch", "-q", repo.Root, "+refs/heads/*:refs/remotes/origin/*").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	commits := NewCommits(bare, "app")
	then, err := commits.At(bad)
	if err != nil {
		t.Fatal(err)
	}
	if len(then.Lockfiles) != 1 || then.Lockfiles[0].Entries[0].Version != "6.0.0" || then.Workflow(".github/workflows/ci.yml") == nil {
		t.Errorf("at the first commit: %+v", then)
	}
	now, err := commits.At("refs/remotes/origin/main")
	if err != nil {
		t.Fatal(err)
	}
	if now.Lockfiles[0].Entries[0].Version != "5.2.0" || len(now.Workflows) != 0 {
		t.Errorf("at the newest commit: %+v", now)
	}
	if again, _ := commits.At(good); again != now {
		t.Error("the same commit under two names should be read once")
	}

	// The history search works on such a folder too.
	past, err := now.LockfileHistory(func([]byte) bool { return true }, func(e lockfile.Entry) bool { return e.Name == "fast-cache" })
	if err != nil || len(past) != 2 {
		t.Errorf("history = %+v, %v", past, err)
	}

	if _, err := commits.At("0123456789012345678901234567890123456789"); !errors.Is(err, ErrNoCommit) {
		t.Errorf("a commit that is not there: %v", err)
	}
	if _, err := commits.At("--help"); !errors.Is(err, ErrNoCommit) {
		t.Errorf("a name that is not a commit: %v", err)
	}
}

// Holding lists the commit that wrote a lockfile and every commit after it
// that still has it, on any branch, and stops where the file changes.
func TestHoldingListsTheCommitsThatStillHaveALockfile(t *testing.T) {
	repo := testrepo.New(t, filepath.Join(t.TempDir(), "shop"))
	lock := func(version string) string { return testrepo.NPMLock(map[string]string{"fast-cache": version}) }
	commit := func(when, message string) string {
		repo.Commit(when, message)
		return commitID(t, repo, "HEAD")
	}
	repo.Write("package-lock.json", lock("5.2.0"))
	commit("2026-01-10T10:00:00Z", "Start")
	repo.Write("package-lock.json", lock("6.0.0"))
	wrote := commit("2026-01-12T10:00:00Z", "Update fast-cache")
	repo.Write("README.md", "A shop.\n")
	kept := commit("2026-01-12T11:00:00Z", "Describe the project")

	// A branch made while the poisoned version was in the lockfile.
	repo.Git("", "checkout", "-q", "-b", "feature")
	repo.Write("feature.txt", "new\n")
	branch := commit("2026-01-12T12:00:00Z", "Add a feature")
	repo.Git("", "checkout", "-q", "-")

	repo.Write("package-lock.json", lock("5.2.0"))
	commit("2026-01-12T15:00:00Z", "Go back to fast-cache 5.2.0")
	repo.Write("README.md", "A shop, again.\n")
	commit("2026-01-13T10:00:00Z", "Describe it better")

	p, err := Load(repo.Root)
	if err != nil {
		t.Fatal(err)
	}
	past, err := p.LockfileHistory(func([]byte) bool { return true },
		func(e lockfile.Entry) bool { return e.Name == "fast-cache" && e.Version == "6.0.0" })
	if err != nil || len(past) != 1 {
		t.Fatalf("past = %+v, err = %v", past, err)
	}
	commits := NewCommits(repo.Root, "shop")
	got, ok, err := commits.Holding(past, 10)
	if err != nil || !ok {
		t.Fatalf("ok = %v, err = %v", ok, err)
	}
	want := []string{wrote, kept, branch}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Holding = %v, want %v", got, want)
	}
	if _, ok, _ := commits.Holding(past, 2); ok {
		t.Error("three commits were said to be no more than two")
	}
	if got, ok, err := commits.Holding(nil, 10); len(got) != 0 || !ok || err != nil {
		t.Errorf("no lockfiles: %v, %v, %v", got, ok, err)
	}
}
