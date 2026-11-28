package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Everything else in this package only reads. The functions below are the
// one place the tool writes to GitHub, and only "mad-act tasks --open"
// calls them: they open a task as an issue in a project and keep its text
// up to date.

// Issue is one issue of a repository.
type Issue struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
	// PullRequest is set for a pull request, which GitHub lists among the
	// issues.
	PullRequest *struct{} `json:"pull_request,omitempty"`
}

// Login returns the name of the account the token belongs to.
func (c *Client) Login(ctx context.Context) (string, error) {
	var user struct {
		Login string `json:"login"`
	}
	if _, err := c.page(ctx, "asking whose token this is", "/user", &user); err != nil {
		return "", err
	}
	return user.Login, nil
}

// IssuesBy lists the issues of a repository that one account opened, open
// and closed.
func (c *Client) IssuesBy(ctx context.Context, repo, login string) ([]Issue, error) {
	query := url.Values{"state": {"all"}, "creator": {login}, "per_page": {"100"}}
	address := "/repos/" + repo + "/issues?" + query.Encode()
	var issues []Issue
	for address != "" {
		var list []Issue
		next, err := c.page(ctx, "listing the issues of "+repo, address, &list)
		if err != nil {
			return nil, err
		}
		for _, issue := range list {
			if issue.PullRequest == nil {
				issues = append(issues, issue)
			}
		}
		address = next
	}
	return issues, nil
}

// OpenIssue opens an issue.
func (c *Client) OpenIssue(ctx context.Context, repo, title, body string) (Issue, error) {
	return c.write(ctx, "opening an issue in "+repo, http.MethodPost, "/repos/"+repo+"/issues",
		map[string]string{"title": title, "body": body})
}

// EditIssue gives an issue a new title and text. It stays open or closed
// as it was.
func (c *Client) EditIssue(ctx context.Context, repo string, number int, title, body string) (Issue, error) {
	return c.write(ctx, fmt.Sprintf("changing issue %d of %s", number, repo), http.MethodPatch,
		fmt.Sprintf("/repos/%s/issues/%d", repo, number), map[string]string{"title": title, "body": body})
}

// write sends one change. It is tried once: a second try after an answer
// that got lost could open the same issue twice.
func (c *Client) write(ctx context.Context, what, method, path string, doc any) (Issue, error) {
	var issue Issue
	data, err := json.Marshal(doc)
	if err != nil {
		return issue, err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(data))
	if err != nil {
		return issue, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "mad-act (+https://github.com/balaji87-z/mad-act)")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	c.requests.Add(1)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return issue, fmt.Errorf("%s: %w", what, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var failure struct {
			Message string `json:"message"`
		}
		json.Unmarshal(body, &failure)
		return issue, &Error{Status: resp.StatusCode, Message: failure.Message, What: what}
	}
	if err := json.Unmarshal(body, &issue); err != nil {
		return issue, fmt.Errorf("%s: reading GitHub's answer: %w", what, err)
	}
	return issue, nil
}
