// Package github reads what the GitHub API holds about an organisation's
// projects: the list of repositories, the builds that ran and their logs,
// and the names and dates of the stored secrets. Every request is a read.
package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	DefaultURL = "https://api.github.com"

	attempts = 3

	// searchLimit is the most builds GitHub returns for one search by date.
	searchLimit = 1000
)

type Client struct {
	// BaseURL is the address of the API, without a trailing slash. For
	// GitHub Enterprise Server it ends in /api/v3.
	BaseURL string
	// Token is sent with every request. Without one GitHub answers for
	// public repositories only, and allows 60 requests an hour.
	Token string
	HTTP  *http.Client
	// RetryWait is the pause before a second try; the third waits twice as
	// long. Zero means two seconds.
	RetryWait time.Duration
	// MaxWait is the longest the client waits for a rate limit to lift
	// before it gives up. Zero means 90 seconds.
	MaxWait time.Duration

	requests atomic.Int64
}

func New(baseURL, token string) *Client {
	if baseURL == "" {
		baseURL = DefaultURL
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{Timeout: 5 * time.Minute}}
}

// Requests is how many requests the client has sent.
func (c *Client) Requests() int { return int(c.requests.Load()) }

// Error is an answer from GitHub that is not a success.
type Error struct {
	Status  int
	Message string
	// What was being asked for, in words.
	What string
}

func (e *Error) Error() string {
	text := fmt.Sprintf("%s: GitHub answered %d", e.What, e.Status)
	if e.Message != "" {
		text += " (" + e.Message + ")"
	}
	return text
}

// RateLimited is returned when GitHub refuses more requests for longer than
// the client is willing to wait.
type RateLimited struct {
	Until time.Time
	// Anonymous is set when no token was sent, which allows very few
	// requests.
	Anonymous bool
}

func (e *RateLimited) Error() string {
	text := "GitHub's request limit is used up"
	if !e.Until.IsZero() {
		text += fmt.Sprintf("; it resets at %s", e.Until.UTC().Format("15:04 UTC"))
	}
	if e.Anonymous {
		text += ". Without a token GitHub allows 60 requests an hour; set GH_TOKEN"
	}
	return text
}

// NotFound reports whether GitHub answered that the thing does not exist,
// which is also its answer for things the token may not see.
func NotFound(err error) bool { return hasStatus(err, http.StatusNotFound, http.StatusGone) }

// Denied reports whether GitHub refused the request for lack of permission.
func Denied(err error) bool {
	return hasStatus(err, http.StatusUnauthorized, http.StatusForbidden)
}

func hasStatus(err error, statuses ...int) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	for _, status := range statuses {
		if e.Status == status {
			return true
		}
	}
	return false
}

// get sends one request and returns the answer when it is a success. The
// address is a path under BaseURL, or a full address taken from an earlier
// answer.
func (c *Client) get(ctx context.Context, what, address string) (*http.Response, error) {
	if !strings.Contains(address, "://") {
		address = c.BaseURL + address
	} else if err := c.sameHost(address); err != nil {
		return nil, err
	}

	wait := c.RetryWait
	if wait == 0 {
		wait = 2 * time.Second
	}
	maxWait := c.MaxWait
	if maxWait == 0 {
		maxWait = 90 * time.Second
	}
	var last error
	waited := 0
	for try := 1; try <= attempts; try++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "mad-act (+https://github.com/balaji87-z/mad-act)")
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		c.requests.Add(1)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			last = fmt.Errorf("%s: %w", what, err)
		} else if resp.StatusCode < 300 {
			return resp, nil
		} else {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			var doc struct {
				Message string `json:"message"`
			}
			json.Unmarshal(body, &doc)
			last = &Error{Status: resp.StatusCode, Message: doc.Message, What: what}

			if pause, limited := rateLimit(resp); limited {
				until := time.Now().Add(pause)
				if waited++; pause > maxWait || waited > attempts {
					return nil, &RateLimited{Until: until, Anonymous: c.Token == ""}
				}
				if err := sleep(ctx, pause); err != nil {
					return nil, err
				}
				try-- // waiting out a limit is not a failed try
				continue
			}
			if resp.StatusCode < 500 {
				return nil, last
			}
		}
		if try < attempts {
			if err := sleep(ctx, wait); err != nil {
				return nil, err
			}
			wait *= 2
		}
	}
	return nil, last
}

// rateLimit reports whether an answer is GitHub refusing more requests for
// now, and how long it asks the caller to wait.
func rateLimit(resp *http.Response) (time.Duration, bool) {
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}
	if after, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
		return time.Duration(after+1) * time.Second, true
	}
	if resp.Header.Get("X-RateLimit-Remaining") == "0" {
		if reset, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			return max(time.Until(time.Unix(reset, 0))+time.Second, time.Second), true
		}
	}
	return 0, false
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// sameHost refuses to send the token to any server but the API's own.
func (c *Client) sameHost(address string) error {
	base, err := url.Parse(c.BaseURL)
	if err != nil {
		return err
	}
	u, err := url.Parse(address)
	if err != nil {
		return err
	}
	if u.Host != base.Host || u.Scheme != base.Scheme {
		return fmt.Errorf("GitHub's answer points at another server (%s); not followed", u.Host)
	}
	return nil
}

// page reads one page of a list into v and returns the address of the next
// page, or "".
func (c *Client) page(ctx context.Context, what, address string, v any) (next string, err error) {
	wait := c.RetryWait
	if wait == 0 {
		wait = 2 * time.Second
	}
	var resp *http.Response
	var body []byte
	// A connection that drops while the answer is being read is asked for
	// again, like one that drops before it.
	for try := 1; ; try++ {
		resp, err = c.get(ctx, what, address)
		if err != nil {
			return "", err
		}
		body, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if try == attempts {
			return "", &Dropped{What: what, Err: err}
		}
		if err := sleep(ctx, wait); err != nil {
			return "", err
		}
		wait *= 2
	}
	if err := json.Unmarshal(body, v); err != nil {
		return "", fmt.Errorf("%s: reading GitHub's answer: %w", what, err)
	}
	for _, link := range strings.Split(resp.Header.Get("Link"), ",") {
		target, rel, ok := strings.Cut(link, ";")
		if ok && strings.TrimSpace(rel) == `rel="next"` {
			return strings.Trim(strings.TrimSpace(target), "<>"), nil
		}
	}
	return "", nil
}

// Repo is one repository.
type Repo struct {
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	Fork          bool   `json:"fork"`
	Archived      bool   `json:"archived"`
	DefaultBranch string `json:"default_branch"`
	CloneURL      string `json:"clone_url"`
	HTMLURL       string `json:"html_url"`
	// Size is what GitHub says the repository takes on disk, in kilobytes.
	Size int `json:"size"`
}

// Repos lists the repositories of an organisation or a user. For a user it
// includes the private ones only when the token belongs to that user.
func (c *Client) Repos(ctx context.Context, owner string) ([]Repo, error) {
	what := "listing the projects of " + owner
	var account struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	}
	if _, err := c.page(ctx, what, "/users/"+url.PathEscape(owner), &account); err != nil {
		if NotFound(err) {
			return nil, fmt.Errorf("GitHub has no organisation or user called %q", owner)
		}
		return nil, err
	}

	address := "/users/" + url.PathEscape(owner) + "/repos?type=owner&per_page=100"
	if account.Type == "Organization" {
		address = "/orgs/" + url.PathEscape(owner) + "/repos?type=all&per_page=100"
	} else if c.Token != "" {
		var viewer struct {
			Login string `json:"login"`
		}
		// A token that cannot say whose it is still lists public projects.
		if _, err := c.page(ctx, what, "/user", &viewer); err == nil && strings.EqualFold(viewer.Login, account.Login) {
			address = "/user/repos?affiliation=owner&per_page=100"
		}
	}

	var repos []Repo
	for address != "" {
		var list []Repo
		next, err := c.page(ctx, what, address, &list)
		if err != nil {
			return nil, err
		}
		repos = append(repos, list...)
		address = next
	}
	sort.Slice(repos, func(i, j int) bool { return strings.ToLower(repos[i].Name) < strings.ToLower(repos[j].Name) })
	return repos, nil
}

// Repo reads one repository, named "owner/name".
func (c *Client) Repo(ctx context.Context, fullName string) (Repo, error) {
	var repo Repo
	_, err := c.page(ctx, "reading "+fullName, "/repos/"+fullName, &repo)
	if NotFound(err) {
		return repo, &NoProject{Name: fullName}
	}
	return repo, err
}

// NoProject is returned for a project GitHub says it does not have, which
// is also its answer for a project the token may not see.
type NoProject struct{ Name string }

func (e *NoProject) Error() string {
	return fmt.Sprintf("GitHub has no project called %q, or the token may not see it", e.Name)
}

// Run is one build: one run of a workflow.
type Run struct {
	ID int64 `json:"id"`
	// Path is the workflow file the build ran, inside the repository.
	Path       string    `json:"path"`
	Number     int       `json:"run_number"`
	Attempt    int       `json:"run_attempt"`
	Commit     string    `json:"head_sha"`
	Branch     string    `json:"head_branch"`
	Event      string    `json:"event"`
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
	Created    time.Time `json:"created_at"`
	Updated    time.Time `json:"updated_at"`
	HTMLURL    string    `json:"html_url"`
}

const stamp = "2006-01-02T15:04:05Z"

// Runs lists the builds of a repository that were created from one moment
// to another, oldest first.
func (c *Client) Runs(ctx context.Context, repo string, from, to time.Time) ([]Run, error) {
	from, to = from.UTC().Truncate(time.Second), to.UTC().Truncate(time.Second)
	if to.Before(from) {
		return nil, nil
	}
	runs, err := c.runs(ctx, repo, from, to)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].Created.Before(runs[j].Created) })
	// A build created on the second where two searches meet is in both.
	seen := map[int64]bool{}
	kept := runs[:0]
	for _, run := range runs {
		if !seen[run.ID] {
			seen[run.ID] = true
			kept = append(kept, run)
		}
	}
	return kept, nil
}

func (c *Client) runs(ctx context.Context, repo string, from, to time.Time) ([]Run, error) {
	what := "listing the builds of " + repo
	query := url.Values{"per_page": {"100"}, "created": {from.Format(stamp) + ".." + to.Format(stamp)}}
	address := "/repos/" + repo + "/actions/runs?" + query.Encode()
	var runs []Run
	for address != "" {
		var list struct {
			Total int   `json:"total_count"`
			Runs  []Run `json:"workflow_runs"`
		}
		next, err := c.page(ctx, what, address, &list)
		if err != nil {
			return nil, err
		}
		// GitHub cuts a search by date off at 1,000 builds, so a longer
		// list is asked for in two halves.
		if list.Total > searchLimit && to.Sub(from) >= 2*time.Second {
			middle := from.Add(to.Sub(from) / 2).Truncate(time.Second)
			early, err := c.runs(ctx, repo, from, middle)
			if err != nil {
				return nil, err
			}
			late, err := c.runs(ctx, repo, middle.Add(time.Second), to)
			if err != nil {
				return nil, err
			}
			return append(early, late...), nil
		}
		runs = append(runs, list.Runs...)
		address = next
	}
	return runs, nil
}

// Check is what a system other than GitHub Actions reported on a commit: a
// build on another build system, a deployment, a scanner.
type Check struct {
	// Name is the name the system gave its report, such as "ci/circleci:
	// build", and System the system, where GitHub records it.
	Name, System string
	// State is how it ended: "success", "failure" and so on.
	State string
	At    time.Time
}

// ownSystems report on a commit without being a build elsewhere: GitHub
// Actions, whose builds the scan reads itself, and GitHub's own helpers.
var ownSystems = map[string]bool{
	"github-actions": true, "github-advanced-security": true, "github-code-scanning": true,
	"dependabot": true, "github-pages": true, "copilot-pull-request-reviewer": true,
}

// ChecksOf lists what systems other than GitHub Actions reported on a
// commit.
func (c *Client) ChecksOf(ctx context.Context, repo, commit string) ([]Check, error) {
	what := fmt.Sprintf("reading what was reported on commit %s of %s", commit, repo)
	var checks []Check
	address := fmt.Sprintf("/repos/%s/commits/%s/check-runs?per_page=100", repo, commit)
	for address != "" {
		var list struct {
			Runs []struct {
				Name       string     `json:"name"`
				Conclusion string     `json:"conclusion"`
				Started    *time.Time `json:"started_at"`
				App        struct {
					Slug string `json:"slug"`
					Name string `json:"name"`
				} `json:"app"`
			} `json:"check_runs"`
		}
		next, err := c.page(ctx, what, address, &list)
		if err != nil {
			return nil, err
		}
		for _, run := range list.Runs {
			if ownSystems[run.App.Slug] {
				continue
			}
			check := Check{Name: run.Name, System: run.App.Name, State: run.Conclusion}
			if run.Started != nil {
				check.At = *run.Started
			}
			checks = append(checks, check)
		}
		address = next
	}
	var combined struct {
		Statuses []struct {
			Context string    `json:"context"`
			State   string    `json:"state"`
			Created time.Time `json:"created_at"`
		} `json:"statuses"`
	}
	if _, err := c.page(ctx, what, fmt.Sprintf("/repos/%s/commits/%s/status?per_page=100", repo, commit), &combined); err != nil {
		return nil, err
	}
	for _, status := range combined.Statuses {
		checks = append(checks, Check{Name: status.Context, State: status.State, At: status.Created})
	}
	sort.SliceStable(checks, func(i, j int) bool { return checks[i].At.Before(checks[j].At) })
	return checks, nil
}

// RunsOf lists the builds of one commit of a repository.
func (c *Client) RunsOf(ctx context.Context, repo, commit string) ([]Run, error) {
	query := url.Values{"per_page": {"100"}, "head_sha": {commit}}
	address := "/repos/" + repo + "/actions/runs?" + query.Encode()
	var runs []Run
	for address != "" {
		var list struct {
			Runs []Run `json:"workflow_runs"`
		}
		next, err := c.page(ctx, "listing the builds of "+repo, address, &list)
		if err != nil {
			return nil, err
		}
		runs = append(runs, list.Runs...)
		address = next
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].Created.Before(runs[j].Created) })
	return runs, nil
}

// RunsNewest lists the newest builds of a repository that were created from
// one moment to another, at most a given number of them, oldest first, and
// says how many GitHub holds for that time. GitHub hands the newest out
// first, so only as many pages are asked for as the number needs.
func (c *Client) RunsNewest(ctx context.Context, repo string, from, to time.Time, most int) (runs []Run, total int, err error) {
	from, to = from.UTC().Truncate(time.Second), to.UTC().Truncate(time.Second)
	if to.Before(from) || most < 1 {
		return nil, 0, nil
	}
	query := url.Values{"per_page": {strconv.Itoa(min(most, 100))}, "created": {from.Format(stamp) + ".." + to.Format(stamp)}}
	address := "/repos/" + repo + "/actions/runs?" + query.Encode()
	seen := map[int64]bool{}
	for address != "" && len(runs) < most {
		var list struct {
			Total int   `json:"total_count"`
			Runs  []Run `json:"workflow_runs"`
		}
		next, err := c.page(ctx, "listing the builds of "+repo, address, &list)
		if err != nil {
			return nil, 0, err
		}
		total = list.Total
		for _, run := range list.Runs {
			if !seen[run.ID] {
				seen[run.ID] = true
				runs = append(runs, run)
			}
		}
		address = next
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].Created.Before(runs[j].Created) })
	if len(runs) > most {
		runs = runs[len(runs)-most:]
	}
	return runs, max(total, len(runs)), nil
}

// RunsBefore counts the builds of a repository that GitHub still holds from
// before a moment.
func (c *Client) RunsBefore(ctx context.Context, repo string, before time.Time) (int, error) {
	query := url.Values{"per_page": {"1"}, "created": {"<" + before.UTC().Format(stamp)}}
	var list struct {
		Total int `json:"total_count"`
	}
	_, err := c.page(ctx, "listing the builds of "+repo, "/repos/"+repo+"/actions/runs?"+query.Encode(), &list)
	return list.Total, err
}

// Job is one job of a build, on one try of it.
type Job struct {
	ID         int64      `json:"id"`
	Attempt    int        `json:"run_attempt"`
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	Conclusion string     `json:"conclusion"`
	Started    *time.Time `json:"started_at"`
	Completed  *time.Time `json:"completed_at"`
	HTMLURL    string     `json:"html_url"`
	Steps      []Step     `json:"steps"`
}

type Step struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Number     int    `json:"number"`
}

// Dropped is returned when the connection was cut while GitHub's answer
// was being read, every time it was asked for.
type Dropped struct {
	What string
	Err  error
}

func (e *Dropped) Error() string {
	return fmt.Sprintf("%s: reading GitHub's answer: %v", e.What, e.Err)
}
func (e *Dropped) Unwrap() error { return e.Err }

// Jobs lists the jobs of a build, on every try of it. A build with hundreds
// of jobs can take GitHub so long to answer that the connection is cut, so
// a list that keeps being cut is asked for again in smaller pages.
func (c *Client) Jobs(ctx context.Context, repo string, run int64) ([]Job, error) {
	var dropped *Dropped
	for _, size := range []int{100, 25} {
		jobs, err := c.jobs(ctx, repo, run, size)
		if !errors.As(err, &dropped) {
			return jobs, err
		}
	}
	return nil, dropped
}

func (c *Client) jobs(ctx context.Context, repo string, run int64, size int) ([]Job, error) {
	address := fmt.Sprintf("/repos/%s/actions/runs/%d/jobs?filter=all&per_page=%d", repo, run, size)
	var jobs []Job
	for address != "" {
		var list struct {
			Jobs []Job `json:"jobs"`
		}
		next, err := c.page(ctx, fmt.Sprintf("listing the jobs of build %d of %s", run, repo), address, &list)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, list.Jobs...)
		address = next
	}
	return jobs, nil
}

// ErrLogGone is returned for a job whose log GitHub no longer holds.
var ErrLogGone = errors.New("GitHub no longer holds the log")

// JobLog opens the log of a job, as plain text. GitHub answers with the
// address of a file on its storage service; the token is not sent there.
func (c *Client) JobLog(ctx context.Context, repo string, job int64) (io.ReadCloser, error) {
	resp, err := c.get(ctx, fmt.Sprintf("reading the log of job %d of %s", job, repo),
		fmt.Sprintf("/repos/%s/actions/jobs/%d/logs", repo, job))
	if NotFound(err) {
		return nil, ErrLogGone
	}
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Secret is the name of a stored secret and when it was last given a value.
// GitHub never reveals the value.
type Secret struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created_at"`
	Updated time.Time `json:"updated_at"`
}

// RepoSecrets lists the secrets stored in a repository.
func (c *Client) RepoSecrets(ctx context.Context, repo string) ([]Secret, error) {
	return c.secrets(ctx, repo, "/repos/"+repo+"/actions/secrets?per_page=100")
}

// OrgSecrets lists the organisation's secrets that a repository may use. A
// repository that belongs to a user has none.
func (c *Client) OrgSecrets(ctx context.Context, repo string) ([]Secret, error) {
	secrets, err := c.secrets(ctx, repo, "/repos/"+repo+"/actions/organization-secrets?per_page=100")
	if hasStatus(err, http.StatusUnprocessableEntity) {
		return nil, nil
	}
	return secrets, err
}

// EnvSecrets lists the secrets stored in one deployment environment of a
// repository. An environment that does not exist has none.
func (c *Client) EnvSecrets(ctx context.Context, repo, environment string) ([]Secret, error) {
	secrets, err := c.secrets(ctx, repo, "/repos/"+repo+"/environments/"+url.PathEscape(environment)+"/secrets?per_page=100")
	if NotFound(err) {
		return nil, nil
	}
	return secrets, err
}

func (c *Client) secrets(ctx context.Context, repo, address string) ([]Secret, error) {
	var secrets []Secret
	for address != "" {
		var list struct {
			Secrets []Secret `json:"secrets"`
		}
		next, err := c.page(ctx, "reading the secret names of "+repo, address, &list)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, list.Secrets...)
		address = next
	}
	return secrets, nil
}
