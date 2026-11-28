package project

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/lockfile"
)

// VersionHistory says when each lockfile of a checkout first named each
// package version, as far as its git history shows.
type VersionHistory struct {
	// Shallow is set for a checkout that holds only its newest commits, as
	// build machines usually make. Its history cannot say when a version was
	// taken, so nothing else is filled in.
	Shallow bool
	// Started is the time of the first commit of each lockfile, by path. The
	// versions in that commit were chosen before the history begins.
	Started map[string]time.Time
	// First is the time of the earliest commit, on any branch, in which a
	// lockfile named a version.
	First map[VersionKey]time.Time
}

type VersionKey struct {
	Path, Name, Version string
}

// VersionHistory reads every version of every lockfile from git, keeping
// only the first time each package version appears. It returns nil for a
// project that is not a git checkout.
func (p *Project) VersionHistory() (*VersionHistory, error) {
	if !p.IsGit {
		return nil, nil
	}
	h := &VersionHistory{Started: map[string]time.Time{}, First: map[VersionKey]time.Time{}}

	out, err := exec.Command("git", "-C", p.Root, "rev-parse", "--is-shallow-repository").Output()
	if err != nil {
		return nil, fmt.Errorf("reading git history: %w", gitError(err))
	}
	if strings.TrimSpace(string(out)) == "true" {
		h.Shallow = true
		return h, nil
	}

	// -m shows a merge against each of its parents, so a lockfile written
	// while resolving a merge is not missed.
	args := []string{"-C", p.Root, "-c", "core.quotePath=false", "log", "--all", "-m", "--raw", "--no-abbrev",
		"--no-renames", "--relative", "--format=commit %aI %cI", "--"}
	for _, name := range lockfile.Names {
		args = append(args, ":(glob)**/"+name)
	}
	out, err = exec.Command("git", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("reading git history: %w", gitError(err))
	}

	// The same file content usually appears in many commits. Each content
	// is read once, with the earliest time it was committed.
	type content struct{ blob, path string }
	earliest := map[content]time.Time{}
	var order []content
	var when time.Time
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "commit "); ok {
			when = commitTime(rest)
			continue
		}
		meta, file, ok := strings.Cut(line, "\t")
		if !ok || !strings.HasPrefix(meta, ":") || when.IsZero() {
			continue
		}
		// ":oldmode newmode oldblob newblob status"; only ordinary files
		// count, and a deleted file has no new content.
		fields := strings.Fields(meta)
		if len(fields) != 5 || !strings.HasPrefix(fields[1], "100") || !ownFile(file) {
			continue
		}
		if started, seen := h.Started[file]; !seen || when.Before(started) {
			h.Started[file] = when
		}
		c := content{fields[3], file}
		if first, seen := earliest[c]; !seen {
			order = append(order, c)
			earliest[c] = when
		} else if when.Before(first) {
			earliest[c] = when
		}
	}
	if len(order) == 0 {
		return h, nil
	}

	blobs := make([]string, len(order))
	for i, c := range order {
		blobs[i] = c.blob
	}
	err = readBlobs(p.Root, blobs, func(i int, data []byte) {
		c := order[i]
		entries, err := lockfile.Parse(c.path, data)
		if err != nil {
			return
		}
		at := earliest[c]
		for _, e := range entries {
			k := VersionKey{c.path, e.Name, e.Version}
			if first, seen := h.First[k]; !seen || at.Before(first) {
				h.First[k] = at
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("reading git history: %w", gitError(err))
	}
	return h, nil
}

// commitTime reads "author-time committer-time" and returns the earlier of
// the two. Rebasing and cherry-picking move the committer time forward, and
// the question here is when the lockfile was written.
func commitTime(stamps string) time.Time {
	var earliest time.Time
	for _, stamp := range strings.Fields(stamps) {
		t, err := time.Parse(time.RFC3339, stamp)
		if err != nil {
			continue
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	return earliest.UTC()
}

// ownFile reports whether a path is one Load would read: not inside
// node_modules or a hidden folder.
func ownFile(file string) bool {
	parts := strings.Split(file, "/")
	for _, dir := range parts[:len(parts)-1] {
		if dir == "node_modules" || strings.HasPrefix(dir, ".") {
			return false
		}
	}
	return true
}

// readBlobs hands the content of each git object to visit, in the order
// given.
func readBlobs(root string, ids []string, visit func(i int, data []byte)) error {
	cmd := exec.Command("git", "-C", root, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, id := range ids {
			fmt.Fprintln(w, id)
		}
		w.Flush()
		stdin.Close()
	}()

	reader := bufio.NewReaderSize(stdout, 1<<20)
	var readErr error
	for i := range ids {
		header, err := reader.ReadString('\n')
		if err != nil {
			readErr = fmt.Errorf("git stopped after %d of %d files", i, len(ids))
			break
		}
		fields := strings.Fields(header)
		// An object git no longer has is answered with "... missing".
		if len(fields) != 3 {
			continue
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil {
			readErr = fmt.Errorf("unexpected answer from git: %q", strings.TrimSpace(header))
			break
		}
		data := make([]byte, size+1) // the content is followed by a newline
		if _, err := io.ReadFull(reader, data); err != nil {
			readErr = fmt.Errorf("git stopped after %d of %d files", i, len(ids))
			break
		}
		if fields[1] == "blob" {
			visit(i, data[:size])
		}
	}
	io.Copy(io.Discard, reader)
	if err := cmd.Wait(); err != nil {
		return err
	}
	return readErr
}
