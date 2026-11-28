// Package history keeps the tool's own record of the builds it has seen:
// for each build the time, the commit, the jobs with how their steps ended
// and the names of the secrets they were handed, the commit each build
// step ran, and the list of installed packages where the build printed one.
// GitHub deletes builds and logs after 90 days unless told otherwise. This
// record does not, so an attack that comes to light later can still be
// answered from it.
package history

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
)

// Store is a folder of records, one file per repository.
type Store struct {
	Dir string

	mu sync.Mutex
}

// Build is the record of one build.
type Build struct {
	ID       int64     `json:"id"`
	Number   int       `json:"number"`
	Workflow string    `json:"workflow"`
	Commit   string    `json:"commit"`
	Event    string    `json:"event,omitempty"`
	Created  time.Time `json:"created"`
	URL      string    `json:"url"`
	// Finished is false for a build that was still running when it was
	// recorded, which a later scan records again.
	Finished bool  `json:"finished"`
	Jobs     []Job `json:"jobs"`
}

// Job is one job of a build.
type Job struct {
	Name       string     `json:"name"`
	Conclusion string     `json:"conclusion"`
	Started    *time.Time `json:"started,omitempty"`
	Ended      *time.Time `json:"ended,omitempty"`
	Steps      []Step     `json:"steps,omitempty"`
	// Secrets are the names of the secrets the workflow file handed the
	// job, as the file was at the build's commit. Known is false when
	// that file could not be read.
	Secrets    []string `json:"secrets,omitempty"`
	AllSecrets bool     `json:"all_secrets,omitempty"`
	Known      bool     `json:"workflow_read"`
	// Log says what became of the job's log: "read", "gone" (GitHub no
	// longer held it) or "" (not asked for).
	Log string `json:"log,omitempty"`
	// Actions is the commit the job downloaded for each build step it used,
	// by "owner/repo@ref".
	Actions map[string]string `json:"build_steps,omitempty"`
	// Lists describes the lists of installed packages the job printed, and
	// Installed names the file that holds what they list.
	Lists     []check.Listing `json:"lists,omitempty"`
	Installed string          `json:"installed,omitempty"`
}

type Step struct {
	Name       string `json:"name"`
	Conclusion string `json:"conclusion"`
}

// Repo is the record of one repository, oldest build first.
type Repo struct {
	Builds []Build
	byID   map[int64]int
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func (s *Store) file(host, repo string) string {
	parts := []string{s.Dir, "builds", unsafe.ReplaceAllString(host, "_")}
	for _, part := range strings.Split(repo, "/") {
		part = unsafe.ReplaceAllString(part, "_")
		if strings.Trim(part, ".") == "" {
			part = "_"
		}
		parts = append(parts, part)
	}
	return filepath.Join(parts...) + ".jsonl"
}

// Load reads the record of a repository. One that has none yet is empty.
func (s *Store) Load(host, repo string) (*Repo, error) {
	r := &Repo{byID: map[int64]int{}}
	f, err := os.Open(s.file(host, repo))
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(make([]byte, 1<<20), 64<<20)
	for n := 1; lines.Scan(); n++ {
		if len(strings.TrimSpace(lines.Text())) == 0 {
			continue
		}
		var b Build
		if err := json.Unmarshal(lines.Bytes(), &b); err != nil {
			return nil, fmt.Errorf("%s, line %d: %w", s.file(host, repo), n, err)
		}
		r.add(b)
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(r.Builds, func(i, j int) bool { return r.Builds[i].Created.Before(r.Builds[j].Created) })
	for i, b := range r.Builds {
		r.byID[b.ID] = i
	}
	return r, nil
}

// add puts a build into the record. A later line for the same build takes
// the place of the earlier one.
func (r *Repo) add(b Build) {
	if i, ok := r.byID[b.ID]; ok {
		r.Builds[i] = b
		return
	}
	r.byID[b.ID] = len(r.Builds)
	r.Builds = append(r.Builds, b)
}

// Has reports whether the record holds a build, finished.
func (r *Repo) Has(id int64) bool {
	i, ok := r.byID[id]
	return ok && r.Builds[i].Finished
}

// Between returns the builds created from one moment to another.
func (r *Repo) Between(from, to time.Time) []Build {
	var out []Build
	for _, b := range r.Builds {
		if !b.Created.Before(from) && !b.Created.After(to) {
			out = append(out, b)
		}
	}
	return out
}

// Before counts the builds created before a moment.
func (r *Repo) Before(t time.Time) int {
	n := 0
	for _, b := range r.Builds {
		if b.Created.Before(t) {
			n++
		}
	}
	return n
}

// Newest is the time of the newest finished build, or the zero time.
func (r *Repo) Newest() time.Time {
	var newest time.Time
	for _, b := range r.Builds {
		if b.Finished && b.Created.After(newest) {
			newest = b.Created
		}
	}
	return newest
}

// Add writes a build at the end of a repository's record.
func (s *Store) Add(host, repo string, r *Repo, b Build) error {
	line, err := json.Marshal(b)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := s.file(host, repo)
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	r.add(b)
	return nil
}

// SaveList keeps a list of installed packages and returns the name it is
// kept under. Most builds of a project install the same packages, so a
// list is kept once however many builds printed it.
func (s *Store) SaveList(installed map[string][]string) (string, error) {
	var lines []string
	for name, versions := range installed {
		for _, v := range versions {
			lines = append(lines, name+" "+v)
		}
	}
	if len(lines) == 0 {
		return "", nil
	}
	sort.Strings(lines)
	text := strings.Join(lines, "\n") + "\n"
	sum := sha256.Sum256([]byte(text))
	id := hex.EncodeToString(sum[:12])
	s.mu.Lock()
	defer s.mu.Unlock()
	name := s.listFile(id)
	if _, err := os.Stat(name); err == nil {
		return id, nil
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return "", err
	}
	return id, os.WriteFile(name, []byte(text), 0o644)
}

func (s *Store) listFile(id string) string {
	return filepath.Join(s.Dir, "builds", "lists", unsafe.ReplaceAllString(id, "_")+".txt")
}

// List reads a list of installed packages back.
func (s *Store) List(id string) (map[string][]string, error) {
	data, err := os.ReadFile(s.listFile(id))
	if err != nil {
		return nil, err
	}
	installed := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if name, version, ok := strings.Cut(line, " "); ok {
			installed[name] = append(installed[name], version)
		}
	}
	return installed, nil
}
