package project

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// ErrNoCommit is returned for a commit the checkout does not hold.
var ErrNoCommit = errors.New("the checkout does not hold the commit")

// Commits reads a project as it was at any commit of a git checkout, from
// git's own store. Nothing is checked out, so the checkout may be one that
// was fetched and never unpacked.
type Commits struct {
	root, name string

	mu sync.Mutex
	// The same lockfile content appears in most commits of a project, so it
	// is parsed once, by the ID git gives the content.
	lockfiles map[string]parsedLockfile
	projects  map[string]*Project
}

// NewCommits reads commits of the git checkout in root. name is the name
// given to every project read from it.
func NewCommits(root, name string) *Commits {
	return &Commits{root: root, name: name, lockfiles: map[string]parsedLockfile{}, projects: map[string]*Project{}}
}

// Resolve returns the full ID of a commit, given by ID or by a name such as
// "refs/remotes/origin/main".
func (c *Commits) Resolve(commit string) (string, error) {
	out, err := exec.Command("git", "-C", c.root, "rev-parse", "--verify", "--quiet", "--end-of-options", commit+"^{commit}").Output()
	if err != nil {
		return "", ErrNoCommit
	}
	return strings.TrimSpace(string(out)), nil
}

// At returns the project as the commit left it. The result is shared, and
// must not be changed.
func (c *Commits) At(commit string) (*Project, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p, ok := c.projects[commit]; ok {
		return p, nil
	}
	id, err := c.Resolve(commit)
	if err != nil {
		return nil, err
	}
	p, err := c.read(id)
	if err != nil {
		return nil, err
	}
	c.projects[commit], c.projects[id] = p, p
	return p, nil
}

func (c *Commits) read(commit string) (*Project, error) {
	out, err := exec.Command("git", "-C", c.root, "ls-tree", "-r", "-z", "--full-tree", commit).Output()
	if err != nil {
		return nil, fmt.Errorf("listing the files of commit %s: %w", commit, gitError(err))
	}
	type file struct{ blob, path string }
	var files []file
	for _, record := range strings.Split(string(out), "\x00") {
		// "<mode> <type> <id>\t<path>"
		meta, rel, ok := strings.Cut(record, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 || fields[1] != "blob" || !strings.HasPrefix(fields[0], "100") {
			continue // a link, or another repository kept inside this one
		}
		if isWorkflow(rel) || (kindOf(baseName(rel)) != otherFile && !inSkippedFolder(rel)) {
			files = append(files, file{fields[2], rel})
		}
	}

	p := &Project{Name: c.name, Root: c.root, IsGit: true}
	if len(files) == 0 {
		return p, nil
	}

	cmd := exec.Command("git", "-C", c.root, "cat-file", "--batch")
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
	// Content that is already parsed is not asked for again.
	var wanted []file
	for _, f := range files {
		if _, done := c.lockfiles[f.blob]; !done || kindOf(baseName(f.path)) != lockfileFile {
			wanted = append(wanted, f)
		}
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, f := range wanted {
			fmt.Fprintln(w, f.blob)
		}
		w.Flush()
		stdin.Close()
	}()
	content := map[string][]byte{}
	reader := bufio.NewReaderSize(stdout, 1<<20)
	var readErr error
	for range wanted {
		header, err := reader.ReadString('\n')
		if err != nil {
			readErr = err
			break
		}
		fields := strings.Fields(header)
		if len(fields) != 3 {
			readErr = fmt.Errorf("unexpected answer from git: %q", strings.TrimSpace(header))
			break
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil {
			readErr = err
			break
		}
		data := make([]byte, size+1) // the content is followed by a newline
		if _, err := io.ReadFull(reader, data); err != nil {
			readErr = err
			break
		}
		content[fields[0]] = data[:size]
	}
	io.Copy(io.Discard, reader)
	if err := cmd.Wait(); err != nil && readErr == nil {
		readErr = gitError(err)
	}
	if readErr != nil {
		return nil, fmt.Errorf("reading the files of commit %s: %w", commit, readErr)
	}

	for _, f := range files {
		read := func() ([]byte, error) { return content[f.blob], nil }
		if isWorkflow(f.path) {
			p.addWorkflow(f.path, content[f.blob], nil)
			continue
		}
		p.add(f.path, read, func(data []byte) parsedLockfile {
			parsed, done := c.lockfiles[f.blob]
			if !done {
				parsed = parseLockfile(baseName(f.path), data)
				c.lockfiles[f.blob] = parsed
			}
			return parsed
		})
	}
	return p, nil
}

func baseName(rel string) string {
	return rel[strings.LastIndex(rel, "/")+1:]
}

// inSkippedFolder reports whether a file is under a folder that Load does
// not enter: installed packages, and hidden folders.
func inSkippedFolder(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, folder := range parts[:len(parts)-1] {
		if folder == "node_modules" || strings.HasPrefix(folder, ".") {
			return true
		}
	}
	return false
}
