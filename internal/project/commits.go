package project

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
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

// Holding lists the commits, on any branch or pull request, that hold one
// of the given lockfiles exactly as it was written: the commit that wrote
// it and every commit after it until the file changed again. ok is false
// when that is more than limit commits, or more than the search will go
// through.
func (c *Commits) Holding(past []PastLockfile, limit int) (commits []string, ok bool, err error) {
	if len(past) == 0 {
		return nil, true, nil
	}
	// The content each lockfile had, by path.
	var asks []place
	for _, pl := range past {
		asks = append(asks, place{pl.Commit, pl.Path})
	}
	blobs, err := c.blobsAt(asks)
	if err != nil {
		return nil, false, err
	}
	bad := map[string]map[string]bool{}
	seeds := map[string]bool{}
	for i, a := range asks {
		if blobs[i] == "" {
			continue
		}
		if bad[a.path] == nil {
			bad[a.path] = map[string]bool{}
		}
		bad[a.path][blobs[i]] = true
		seeds[a.commit] = true
	}
	if len(seeds) > holdingSeeds {
		return nil, false, nil
	}

	// A commit holds the content only if it comes after one that wrote it.
	after := map[string]bool{}
	for seed := range seeds {
		after[seed] = true
		out, err := exec.Command("git", "-C", c.root, "rev-list", "--ancestry-path", "--all", "^"+seed).Output()
		if err != nil {
			return nil, false, fmt.Errorf("listing the commits after %s: %w", seed, gitError(err))
		}
		for _, commit := range strings.Fields(string(out)) {
			after[commit] = true
		}
		if len(after) > holdingSearch {
			return nil, false, nil
		}
	}
	asks = asks[:0]
	for commit := range after {
		for path := range bad {
			asks = append(asks, place{commit, path})
		}
	}
	sort.Slice(asks, func(i, j int) bool {
		if asks[i].commit != asks[j].commit {
			return asks[i].commit < asks[j].commit
		}
		return asks[i].path < asks[j].path
	})
	blobs, err = c.blobsAt(asks)
	if err != nil {
		return nil, false, err
	}
	for i, a := range asks {
		if bad[a.path][blobs[i]] && (len(commits) == 0 || commits[len(commits)-1] != a.commit) {
			commits = append(commits, a.commit)
		}
	}
	return commits, len(commits) <= limit, nil
}

// place is a path in the tree of a commit.
type place struct{ commit, path string }

const (
	// holdingSeeds and holdingSearch bound the work of Holding.
	holdingSeeds  = 60
	holdingSearch = 50000
)

// blobsAt returns the ID of the content at each path of each commit, or ""
// where the commit has no such file.
func (c *Commits) blobsAt(asks []place) ([]string, error) {
	cmd := exec.Command("git", "-C", c.root, "cat-file", "--batch-check")
	var in bytes.Buffer
	for _, a := range asks {
		fmt.Fprintf(&in, "%s:%s\n", a.commit, a.path)
	}
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("reading git history: %w", gitError(err))
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != len(asks) {
		return nil, fmt.Errorf("reading git history: asked about %d files and got %d answers", len(asks), len(lines))
	}
	blobs := make([]string, len(asks))
	for i, line := range lines {
		// "<id> blob <size>", or "<name> missing".
		if fields := strings.Fields(line); len(fields) == 3 && fields[1] == "blob" {
			blobs[i] = fields[0]
		}
	}
	return blobs, nil
}
