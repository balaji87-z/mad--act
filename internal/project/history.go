package project

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/lockfile"
)

// PastLockfile is a lockfile as one commit left it.
type PastLockfile struct {
	Commit  string
	Date    time.Time
	Path    string
	Entries []lockfile.Entry
}

// LockfileHistory reads every version of every lockfile that any commit on
// any branch of the checkout has written. Git keeps these for ever, so this
// reaches further back than build records do.
//
// Lockfiles are large and most versions are irrelevant, so keep is asked
// first with the raw file, and only the versions it accepts are parsed. Each
// result holds only the entries that wanted accepts.
func (p *Project) LockfileHistory(keep func(data []byte) bool, wanted func(lockfile.Entry) bool) ([]PastLockfile, error) {
	if !p.IsGit {
		return nil, nil
	}

	// -m lists the files of a merge commit too, against each of its parents.
	// Without it git lists none, and a lockfile written while merging, which
	// exists in no other commit, would never be read.
	args := []string{"-C", p.Root, "log", "--all", "-m", "--relative", "--name-only", "--format=%x00%H%x09%cI", "--"}
	for _, name := range lockfile.Names {
		args = append(args, ":(glob)**/"+name)
	}
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("reading git history: %w", gitError(err))
	}

	type change struct {
		commit string
		date   time.Time
		path   string
	}
	var changes []change
	listed := map[[2]string]bool{}
	for _, record := range strings.Split(string(out), "\x00") {
		lines := strings.Split(strings.TrimSpace(record), "\n")
		commit, stamp, ok := strings.Cut(lines[0], "\t")
		if !ok {
			continue
		}
		date, err := time.Parse(time.RFC3339, stamp)
		if err != nil {
			continue
		}
		for _, file := range lines[1:] {
			// A merge commit is listed once for each parent.
			if file = strings.TrimSpace(file); file != "" && !listed[[2]string{commit, file}] {
				listed[[2]string{commit, file}] = true
				changes = append(changes, change{commit, date, file})
			}
		}
	}
	if len(changes) == 0 {
		return nil, nil
	}

	cmd := exec.Command("git", "-C", p.Root, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, c := range changes {
			fmt.Fprintf(w, "%s:./%s\n", c.commit, c.path)
		}
		w.Flush()
		stdin.Close()
	}()

	var past []PastLockfile
	// The same file content often appears in several commits (on different
	// branches, or after a revert), so parsed results are reused.
	parsed := map[string][]lockfile.Entry{}
	reader := bufio.NewReaderSize(stdout, 1<<20)
	for _, c := range changes {
		header, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		fields := strings.Fields(header)
		// A commit that deleted the lockfile is answered with "... missing".
		if len(fields) != 3 || fields[1] != "blob" {
			continue
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil {
			break
		}
		data := make([]byte, size+1) // the content is followed by a newline
		if _, err := io.ReadFull(reader, data); err != nil {
			break
		}
		data = data[:size]

		blob := fields[0]
		entries, done := parsed[blob]
		if !done {
			if keep(data) {
				if all, err := lockfile.Parse(c.path, data); err == nil {
					for _, e := range all {
						if wanted(e) {
							entries = append(entries, e)
						}
					}
				}
			}
			parsed[blob] = entries
		}
		if len(entries) > 0 {
			past = append(past, PastLockfile{Commit: c.commit, Date: c.date, Path: c.path, Entries: entries})
		}
	}
	io.Copy(io.Discard, reader)
	if err := cmd.Wait(); err != nil {
		return past, fmt.Errorf("reading git history: %w", gitError(err))
	}
	return past, nil
}

func gitError(err error) error {
	if exit, ok := err.(*exec.ExitError); ok && len(exit.Stderr) > 0 {
		return fmt.Errorf("%s", bytes.TrimSpace(exit.Stderr))
	}
	return err
}
