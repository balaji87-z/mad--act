package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
)

// fetch brings the repository's commits into the cache folder and returns
// where they are. Every branch and every pull request is fetched; nothing
// is checked out, so no file of the repository is ever written to disk as a
// file, and none of its code can run.
func (r *repoScan) fetch(ctx context.Context) (string, error) {
	source := r.source()
	if !fetchable(source) {
		return "", fmt.Errorf("GitHub gave an address for %s that cannot be fetched: %q", r.repo.FullName, source)
	}
	owner, name, _ := strings.Cut(r.repo.FullName, "/")
	dir := filepath.Join(r.opts.Cache, safe(r.host()), safe(owner), safe(name))
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		if err := r.git(ctx, dir, "init", "-q"); err != nil {
			return "", r.describe("preparing a folder for", err)
		}
	}
	err := r.git(ctx, dir, "fetch", "-q", "--prune", "--no-tags", source,
		"+refs/heads/*:refs/remotes/origin/*", "+refs/pull/*/head:refs/remotes/pull/*")
	if err != nil {
		return "", r.describe("fetching", err)
	}
	return dir, nil
}

// fetchCommit asks for one commit by its ID, and keeps it under a name of
// its own so that the history search finds it too.
func (r *repoScan) fetchCommit(ctx context.Context, commit string) error {
	if !fullCommit.MatchString(commit) {
		return errors.New("not a commit ID")
	}
	return r.git(ctx, r.dir, "fetch", "-q", "--no-tags", r.source(), "+"+commit+":refs/mad-act/"+commit)
}

var fullCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// fetchable reports whether an address is one git may be handed: a web
// address, or a folder on this computer. Anything else could be read by git
// as an option or as a command to run.
func fetchable(source string) bool {
	for _, scheme := range []string{"https://", "http://", "file://"} {
		if strings.HasPrefix(source, scheme) {
			return true
		}
	}
	return filepath.IsAbs(source) && !strings.HasPrefix(source, "-")
}

// source is where the repository is fetched from. For github.com the
// address is built from the name, so that nothing in an answer from the API
// decides which server the token is sent to.
func (r *repoScan) source() string {
	if r.opts.Client.BaseURL == github.DefaultURL {
		return "https://github.com/" + r.repo.FullName + ".git"
	}
	return r.repo.CloneURL
}

func (r *repoScan) host() string {
	if u, err := url.Parse(r.source()); err == nil && u.Host != "" {
		return u.Host
	}
	return "local"
}

func (r *repoScan) git(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	// git never asks a question: a scan has nobody to answer it.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never")
	if token := r.opts.Client.Token; token != "" {
		if u, err := url.Parse(r.source()); err == nil && u.Scheme == "https" && r.tokenBelongsAt(u.Host) {
			// The token goes in through the environment, where other users
			// of the computer cannot see it, and only for this one server.
			basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
			cmd.Env = append(cmd.Env, "GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=http.https://"+u.Host+"/.extraheader",
				"GIT_CONFIG_VALUE_0=Authorization: Basic "+basic)
		}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if text := strings.TrimSpace(stderr.String()); text != "" {
			lines := strings.Split(text, "\n")
			return errors.New(lines[len(lines)-1])
		}
		return err
	}
	return nil
}

// tokenBelongsAt reports whether a server is the one the token was made
// for: github.com, or the server the API is on.
func (r *repoScan) tokenBelongsAt(host string) bool {
	if r.opts.Client.BaseURL == github.DefaultURL {
		return host == "github.com"
	}
	api, err := url.Parse(r.opts.Client.BaseURL)
	return err == nil && api.Host == host
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// safe makes a name from GitHub usable as a folder name.
func safe(name string) string {
	name = unsafe.ReplaceAllString(name, "_")
	if strings.Trim(name, ".") == "" {
		return "_"
	}
	return name
}

// longestLog is where the reading of one log stops. A log is seldom more
// than a few megabytes.
const longestLog = 256 << 20

var downloaded = regexp.MustCompile(`Download action repository '([^'@\s]+)@([^'\s]+)' \(SHA:([0-9a-fA-F]{40})\)`)

// log reads the log of one job once, looking for the traces every incident
// names and for the lines in which the job says which commit it downloaded
// for each build step.
// With limited set, a project that has had more logs read than the limit
// gets no more.
func (r *repoScan) log(ctx context.Context, job int64, limited bool) (*check.Log, error) {
	r.mu.Lock()
	log, ok := r.logs[job]
	if !ok && limited && r.logsStarted >= logLimit {
		r.logsSkipped++
		r.mu.Unlock()
		return nil, nil
	}
	// GitHub deletes logs by age and the newest are asked for first, so
	// when it holds none of those the older ones are gone too.
	if !ok && r.logsGone >= goneEnough && r.logsRead == 0 {
		log = &check.Log{Gone: true}
		r.logsGone++
		r.logs[job] = log
		r.mu.Unlock()
		return log, nil
	}
	if !ok {
		r.logsStarted++
	}
	r.mu.Unlock()
	if ok {
		return log, nil
	}

	body, err := r.opts.Client.JobLog(ctx, r.repo.FullName, job)
	if errors.Is(err, github.ErrLogGone) {
		log := &check.Log{Gone: true}
		r.mu.Lock()
		r.logsGone++
		r.logs[job] = log
		r.mu.Unlock()
		return log, nil
	}
	if err != nil {
		return nil, err
	}
	defer body.Close()

	log = &check.Log{Actions: map[string]string{}, Traces: map[string]bool{}}
	lists := &listReader{log: log}
	reader := bufio.NewReaderSize(io.LimitReader(body, longestLog), 1<<20)
	for {
		// A line longer than the buffer comes in pieces, which is good
		// enough: the texts looked for are short.
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 {
			for _, text := range r.wanted {
				if bytes.Contains(line, text) {
					log.Traces[string(text)] = true
				}
			}
			if bytes.Contains(line, []byte("Download action repository")) {
				if m := downloaded.FindSubmatch(line); m != nil {
					log.Actions[strings.ToLower(string(m[1]))+"@"+string(m[2])] = strings.ToLower(string(m[3]))
				}
			}
			lists.line(line)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the log of job %d of %s: %w", job, r.repo.FullName, err)
		}
	}
	lists.finish()
	r.mu.Lock()
	r.logsRead++
	r.logs[job] = log
	r.mu.Unlock()
	return log, nil
}
