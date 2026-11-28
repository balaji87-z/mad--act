package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Everything that changes GitHub goes through the two functions below, with
// the "gh" and "git" programs the person running this is already signed in
// with. Each call is printed first.

func run(dir, name string, args ...string) (string, error) {
	fmt.Fprintf(os.Stderr, "  $ %s %s\n", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %v\n%s%s", name, strings.Join(args, " "), err, out.String(), errs.String())
	}
	return strings.TrimSpace(out.String()), nil
}

// git runs git as the made-up author of the planted projects, signing in
// with the "gh" program.
func git(dir string, args ...string) (string, error) {
	base := []string{
		"-c", "user.name=mad-act planted organisation",
		"-c", "user.email=planted@example.invalid",
		"-c", "commit.gpgsign=false",
		"-c", "tag.gpgsign=false",
		"-c", "credential.helper=",
		"-c", "credential.helper=!gh auth git-credential",
	}
	return run(dir, "git", append(base, args...)...)
}

type hub struct {
	owner string
	// prefix is put before the name of every project on GitHub, so that
	// the planted projects can be told from an owner's real ones.
	prefix string
	work   string
}

func (h hub) clone(repo string) string { return filepath.Join(h.work, "repos", repo) }

// full is the name of a planted project on GitHub: owner/project.
func (h hub) full(repo string) string { return h.owner + "/" + h.prefix + repo }

func (h hub) exists(repo string) bool {
	_, err := run("", "gh", "api", "repos/"+h.full(repo), "--silent")
	return err == nil
}

// create makes an empty public project and a local folder to push it from.
func (h hub) create(repo, description string) error {
	if !h.exists(repo) {
		if _, err := run("", "gh", "repo", "create", h.full(repo), "--public", "--description", description, "--disable-wiki"); err != nil {
			return err
		}
	}
	dir := h.clone(repo)
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if _, err := git(dir, "init", "-q", "-b", "main"); err != nil {
		return err
	}
	_, err := git(dir, "remote", "add", "origin", "https://github.com/"+h.full(repo)+".git")
	return err
}

// commit records every change in the local folder and returns the commit
// ID. It returns "" when nothing changed.
func (h hub) commit(repo, message string) (string, error) {
	dir := h.clone(repo)
	if _, err := git(dir, "add", "-A"); err != nil {
		return "", err
	}
	if status, err := git(dir, "status", "--porcelain"); err != nil {
		return "", err
	} else if status == "" {
		return "", nil
	}
	if _, err := git(dir, "commit", "-q", "-m", message); err != nil {
		return "", err
	}
	return git(dir, "rev-parse", "HEAD")
}

func (h hub) push(repo string, refs ...string) error {
	_, err := git(h.clone(repo), append([]string{"push", "-q", "origin"}, refs...)...)
	return err
}

func (h hub) setSecret(repo, name, value string) error {
	_, err := run("", "gh", "secret", "set", name, "--repo", h.full(repo), "--body", value)
	return err
}

// dispatch starts a workflow by hand. GitHub needs a moment after a push
// before it knows the workflow, so a refusal is tried again.
func (h hub) dispatch(repo, workflow string) error {
	var err error
	for try := 0; try < 8; try++ {
		if _, err = run("", "gh", "workflow", "run", workflow, "--repo", h.full(repo), "--ref", "main"); err == nil {
			return nil
		}
		time.Sleep(10 * time.Second)
	}
	return err
}

type buildRun struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Event      string `json:"event"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	HeadSHA    string `json:"head_sha"`
	CreatedAt  string `json:"created_at"`
	URL        string `json:"html_url"`
}

func (h hub) runs(repo string) ([]buildRun, error) {
	out, err := run("", "gh", "api", "repos/"+h.full(repo)+"/actions/runs?per_page=100")
	if err != nil {
		return nil, err
	}
	var page struct {
		Runs []buildRun `json:"workflow_runs"`
	}
	if err := json.Unmarshal([]byte(out), &page); err != nil {
		return nil, err
	}
	return page.Runs, nil
}

// waitForBuilds waits until every project has at least the wanted number
// of builds and none of them is still running.
func (h hub) waitForBuilds(want map[string]int, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		var waiting []string
		for repo, n := range want {
			runs, err := h.runs(repo)
			if err != nil {
				return err
			}
			done := 0
			for _, r := range runs {
				if r.Status == "completed" {
					done++
				}
			}
			if done < n || done < len(runs) {
				waiting = append(waiting, fmt.Sprintf("%s (%d of %d)", repo, done, max(n, len(runs))))
			}
		}
		if len(waiting) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("builds did not finish in %s: %s", limit, strings.Join(waiting, ", "))
		}
		fmt.Fprintf(os.Stderr, "  waiting for builds: %s\n", strings.Join(waiting, ", "))
		time.Sleep(20 * time.Second)
	}
}

// cacheTime is how long GitHub's file server may go on handing out the old
// copy of a file after a push.
const cacheTime = 5*time.Minute + 30*time.Second

// waitServed waits until the file server hands out a file as it was pushed
// at the given moment: the wanted text is in it (or the file is gone, for
// an empty text), three times in a row, and the cache time has passed.
func waitServed(address, text string, pushed time.Time) error {
	deadline := pushed.Add(20 * time.Minute)
	good := 0
	for {
		ok, err := served(address, text)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %v\n", err)
		}
		if ok {
			good++
		} else {
			good = 0
		}
		if good >= 3 && time.Since(pushed) >= cacheTime {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is still not served as pushed", address)
		}
		fmt.Fprintf(os.Stderr, "  waiting for %s (pushed %s ago)\n", address, time.Since(pushed).Round(time.Second))
		time.Sleep(20 * time.Second)
	}
}

func served(address, text string) (bool, error) {
	resp, err := http.Get(address)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false, err
	}
	if text == "" {
		return resp.StatusCode == http.StatusNotFound, nil
	}
	return resp.StatusCode == http.StatusOK && strings.Contains(string(body), text), nil
}
