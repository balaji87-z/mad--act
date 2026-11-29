package github

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func serve(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c := New(server.URL, "secret-token")
	c.RetryWait = time.Millisecond
	return c, server
}

// An organisation's projects come a page at a time, and every request
// carries the token.
func TestReposFollowsPages(t *testing.T) {
	var server *httptest.Server
	c, server := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Errorf("%s was asked for without the token", r.URL.Path)
		}
		switch {
		case r.URL.Path == "/users/acme":
			fmt.Fprint(w, `{"login":"acme","type":"Organization"}`)
		case r.URL.Path == "/orgs/acme/repos" && r.URL.Query().Get("page") == "":
			w.Header().Set("Link", `<`+server.URL+`/orgs/acme/repos?page=2>; rel="next", <`+server.URL+`/orgs/acme/repos?page=2>; rel="last"`)
			fmt.Fprint(w, `[{"name":"zeta","full_name":"acme/zeta"},{"name":"Beta","full_name":"acme/Beta","fork":true}]`)
		case r.URL.Path == "/orgs/acme/repos":
			fmt.Fprint(w, `[{"name":"alpha","full_name":"acme/alpha","private":true}]`)
		default:
			http.NotFound(w, r)
		}
	})
	repos, err := c.Repos(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range repos {
		names = append(names, r.Name)
	}
	if got := strings.Join(names, " "); got != "alpha Beta zeta" {
		t.Errorf("repos = %q, want all three in order of name", got)
	}
	if !repos[0].Private || !repos[1].Fork {
		t.Errorf("repos = %+v", repos)
	}
}

// A user's private projects are only listed by the endpoint for the
// token's own account.
func TestReposOfTheTokensOwnUser(t *testing.T) {
	asked := ""
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/Sam":
			fmt.Fprint(w, `{"login":"sam","type":"User"}`)
		case "/user":
			fmt.Fprint(w, `{"login":"sam"}`)
		case "/user/repos", "/users/Sam/repos":
			asked = r.URL.Path + "?" + r.URL.RawQuery
			fmt.Fprint(w, `[]`)
		}
	})
	if _, err := c.Repos(context.Background(), "Sam"); err != nil {
		t.Fatal(err)
	}
	if asked != "/user/repos?affiliation=owner&per_page=100" {
		t.Errorf("asked %q", asked)
	}

	c.Token = ""
	if _, err := c.Repos(context.Background(), "Sam"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(asked, "/users/Sam/repos?") {
		t.Errorf("without a token, asked %q", asked)
	}
}

func TestUnknownOwner(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	})
	_, err := c.Repos(context.Background(), "nobody")
	if err == nil || !strings.Contains(err.Error(), `"nobody"`) {
		t.Errorf("err = %v", err)
	}
}

// GitHub cuts a search by date off at 1,000 builds, so a busier stretch is
// asked for in halves until each answer is whole.
func TestRunsSplitsALongList(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// 2,500 builds, one a minute.
	const total = 2500
	var searches int
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		searches++
		a, b, _ := strings.Cut(r.URL.Query().Get("created"), "..")
		from, _ := time.Parse(time.RFC3339, a)
		to, _ := time.Parse(time.RFC3339, b)
		var ids []int
		for i := 0; i < total; i++ {
			if at := start.Add(time.Duration(i) * time.Minute); !at.Before(from) && !at.After(to) {
				ids = append(ids, i)
			}
		}
		page := 1
		fmt.Sscan(r.URL.Query().Get("page"), &page)
		// Like GitHub, hand out no more than the first 1,000.
		shown := ids
		if len(shown) > searchLimit {
			shown = shown[:searchLimit]
		}
		first := (page - 1) * 100
		if first+100 < len(shown) {
			q := r.URL.Query()
			q.Set("page", fmt.Sprint(page+1))
			w.Header().Set("Link", fmt.Sprintf(`<http://%s%s?%s>; rel="next"`, r.Host, r.URL.Path, q.Encode()))
		}
		fmt.Fprintf(w, `{"total_count":%d,"workflow_runs":[`, len(ids))
		for n := first; n < len(shown) && n < first+100; n++ {
			if n > first {
				fmt.Fprint(w, ",")
			}
			fmt.Fprintf(w, `{"id":%d,"created_at":%q}`, shown[n]+1, start.Add(time.Duration(shown[n])*time.Minute).Format(time.RFC3339))
		}
		fmt.Fprint(w, `]}`)
	})
	runs, err := c.Runs(context.Background(), "acme/busy", start, start.Add(total*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != total {
		t.Fatalf("got %d builds, want %d (in %d searches)", len(runs), total, searches)
	}
	for i, run := range runs {
		if run.ID != int64(i+1) {
			t.Fatalf("build %d has ID %d: the list is not whole and in order", i, run.ID)
		}
	}
}

func TestRunsBeforeAsksForEarlierBuilds(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("created"); got != "<2026-01-12T09:35:00Z" {
			t.Errorf("created = %q", got)
		}
		fmt.Fprint(w, `{"total_count":3,"workflow_runs":[{"id":1}]}`)
	})
	n, err := c.RunsBefore(context.Background(), "acme/app", time.Date(2026, 1, 12, 9, 35, 0, 0, time.UTC))
	if err != nil || n != 3 {
		t.Errorf("n = %d, err = %v", n, err)
	}
}

// A server error is tried again; a refusal is not.
func TestRetries(t *testing.T) {
	var calls atomic.Int32
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "resting", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `{"jobs":[{"id":7,"name":"test","steps":[{"name":"Run npm ci","conclusion":"success"}]}]}`)
	})
	jobs, err := c.Jobs(context.Background(), "acme/app", 1)
	if err != nil || len(jobs) != 1 || jobs[0].Steps[0].Name != "Run npm ci" {
		t.Fatalf("jobs = %+v, err = %v", jobs, err)
	}
	if c.Requests() != 3 {
		t.Errorf("made %d requests, want 3", c.Requests())
	}

	calls.Store(0)
	c, _ = serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"message":"Resource not accessible by personal access token"}`, http.StatusForbidden)
	})
	_, err = c.RepoSecrets(context.Background(), "acme/app")
	if !Denied(err) || calls.Load() != 1 || !strings.Contains(err.Error(), "not accessible") {
		t.Errorf("err = %v after %d calls", err, calls.Load())
	}
}

// A short pause asked for by GitHub is waited out; a long one ends the run
// with an error that says when to come back.
func TestRateLimit(t *testing.T) {
	var calls atomic.Int32
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, `{"message":"You have exceeded a secondary rate limit"}`, http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"secrets":[{"name":"NPM_TOKEN","updated_at":"2026-01-14T08:00:00Z"}]}`)
	})
	secrets, err := c.RepoSecrets(context.Background(), "acme/app")
	if err != nil || len(secrets) != 1 || secrets[0].Updated.Day() != 14 {
		t.Fatalf("secrets = %+v, err = %v", secrets, err)
	}

	reset := time.Now().Add(40 * time.Minute)
	c, _ = serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprint(reset.Unix()))
		http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
	})
	_, err = c.RepoSecrets(context.Background(), "acme/app")
	var limited *RateLimited
	if !errors.As(err, &limited) || limited.Until.Before(reset) {
		t.Fatalf("err = %v", err)
	}
	if Denied(err) {
		t.Error("a used-up limit must not be taken for a lack of permission")
	}
}

// A repository that belongs to a user has no organisation secrets, and an
// environment that was deleted has none either. Neither is an error.
func TestSecretsThatCannotExist(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/organization-secrets") {
			http.Error(w, `{"message":"Validation Failed"}`, http.StatusUnprocessableEntity)
			return
		}
		if r.URL.EscapedPath() != "/repos/sam/app/environments/pre%2Fprod/secrets" {
			t.Errorf("asked for %s", r.URL.EscapedPath())
		}
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	})
	if list, err := c.OrgSecrets(context.Background(), "sam/app"); err != nil || list != nil {
		t.Errorf("organisation secrets = %v, %v", list, err)
	}
	if list, err := c.EnvSecrets(context.Background(), "sam/app", "pre/prod"); err != nil || list != nil {
		t.Errorf("environment secrets = %v, %v", list, err)
	}
}

// GitHub answers a request for a log with the address of a file on another
// service. The token must not follow it there.
func TestJobLog(t *testing.T) {
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the token was sent to the storage service")
		}
		fmt.Fprint(w, "line one\nline two\n")
	}))
	defer storage.Close()
	// The same machine under another name is another server to a client.
	u, _ := url.Parse(storage.URL)
	elsewhere := "http://localhost:" + u.Port()

	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/app/actions/jobs/5/logs":
			http.Redirect(w, r, elsewhere+"/log/5", http.StatusFound)
		default:
			http.Error(w, `{"message":"Gone"}`, http.StatusGone)
		}
	})
	body, err := c.JobLog(context.Background(), "acme/app", 5)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(body)
	body.Close()
	if string(text) != "line one\nline two\n" {
		t.Errorf("log = %q", text)
	}

	if _, err := c.JobLog(context.Background(), "acme/app", 6); !errors.Is(err, ErrLogGone) {
		t.Errorf("err = %v, want ErrLogGone", err)
	}
}

// The address of a next page comes from the answer. One that points at
// another server is not followed, because the token would go with it.
func TestNextPageOnAnotherServerIsRefused(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://evil.example/steal>; rel="next"`)
		fmt.Fprint(w, `{"secrets":[]}`)
	})
	_, err := c.RepoSecrets(context.Background(), "acme/app")
	if err == nil || !strings.Contains(err.Error(), "evil.example") {
		t.Errorf("err = %v", err)
	}
}

// cut answers with the start of a body and then drops the connection.
func cut(w http.ResponseWriter) {
	w.Header().Set("Content-Length", "1000")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `{"jobs":[`)
}

// A connection that drops while the answer is being read is asked for
// again, and a list of jobs that keeps dropping is asked for in smaller
// pages.
func TestAnswerThatIsCutOffIsAskedForAgain(t *testing.T) {
	asked := 0
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if asked++; asked == 1 {
			cut(w)
			return
		}
		fmt.Fprint(w, `{"jobs":[{"id":7,"name":"build"}]}`)
	})
	jobs, err := c.Jobs(context.Background(), "acme/shop", 1)
	if err != nil || len(jobs) != 1 || jobs[0].ID != 7 || asked != 2 {
		t.Errorf("jobs = %+v, err = %v, asked %d times", jobs, err, asked)
	}

	var sizes []string
	c, _ = serve(t, func(w http.ResponseWriter, r *http.Request) {
		size := r.URL.Query().Get("per_page")
		sizes = append(sizes, size)
		if size == "100" {
			cut(w)
			return
		}
		fmt.Fprint(w, `{"jobs":[{"id":7,"name":"build"}]}`)
	})
	jobs, err = c.Jobs(context.Background(), "acme/huge", 1)
	if err != nil || len(jobs) != 1 {
		t.Errorf("jobs = %+v, err = %v", jobs, err)
	}
	if want := []string{"100", "100", "100", "25"}; !reflect.DeepEqual(sizes, want) {
		t.Errorf("page sizes asked for = %v, want %v", sizes, want)
	}

	c, _ = serve(t, func(w http.ResponseWriter, r *http.Request) { cut(w) })
	var dropped *Dropped
	if _, err := c.Jobs(context.Background(), "acme/down", 1); !errors.As(err, &dropped) {
		t.Errorf("err = %v, want a dropped connection", err)
	}
}

func TestRunsOfAsksForOneCommit(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("head_sha"); got != "abc123" {
			t.Errorf("head_sha = %q", got)
		}
		fmt.Fprint(w, `{"workflow_runs":[{"id":2,"created_at":"2026-01-13T10:00:00Z"},{"id":1,"created_at":"2026-01-12T10:00:00Z"}]}`)
	})
	runs, err := c.RunsOf(context.Background(), "acme/shop", "abc123")
	if err != nil || len(runs) != 2 || runs[0].ID != 1 {
		t.Errorf("runs = %+v, err = %v", runs, err)
	}
}

// A drill wants the newest builds only. GitHub hands the newest out first,
// so no page past the ones that hold them is asked for.
func TestRunsNewestStopsAtTheNumberAskedFor(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const total = 730
	var pages []string
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("created"); got != "2026-01-01T00:00:00Z..2026-01-02T00:00:00Z" {
			t.Errorf("created = %q", got)
		}
		size, page := 0, 1
		fmt.Sscan(r.URL.Query().Get("per_page"), &size)
		fmt.Sscan(r.URL.Query().Get("page"), &page)
		pages = append(pages, fmt.Sprintf("%d of %d", page, size))
		first := (page - 1) * size
		if first+size < total {
			q := r.URL.Query()
			q.Set("page", fmt.Sprint(page+1))
			w.Header().Set("Link", fmt.Sprintf(`<http://%s%s?%s>; rel="next"`, r.Host, r.URL.Path, q.Encode()))
		}
		fmt.Fprintf(w, `{"total_count":%d,"workflow_runs":[`, total)
		// Newest first: build 730 is the newest.
		for n := first; n < total && n < first+size; n++ {
			if n > first {
				fmt.Fprint(w, ",")
			}
			id := total - n
			fmt.Fprintf(w, `{"id":%d,"created_at":%q}`, id, start.Add(time.Duration(id)*time.Minute).Format(time.RFC3339))
		}
		fmt.Fprint(w, `]}`)
	})

	runs, held, err := c.RunsNewest(context.Background(), "acme/busy", start, start.Add(24*time.Hour), 150)
	if err != nil {
		t.Fatal(err)
	}
	if held != total || len(runs) != 150 || runs[0].ID != total-149 || runs[149].ID != total {
		t.Fatalf("held %d, got %d builds, from %d to %d", held, len(runs), runs[0].ID, runs[len(runs)-1].ID)
	}
	if got := strings.Join(pages, "; "); got != "1 of 100; 2 of 100" {
		t.Errorf("pages asked for: %s", got)
	}

	// Fewer than a page is asked for as a smaller page.
	pages = nil
	runs, held, err = c.RunsNewest(context.Background(), "acme/busy", start, start.Add(24*time.Hour), 50)
	if err != nil || held != total || len(runs) != 50 || runs[0].ID != total-49 {
		t.Fatalf("held %d, got %d builds, err %v", held, len(runs), err)
	}
	if got := strings.Join(pages, "; "); got != "1 of 50" {
		t.Errorf("pages asked for: %s", got)
	}

	// Nothing is asked for a stretch of time that ends before it begins.
	pages = nil
	if runs, _, err := c.RunsNewest(context.Background(), "acme/busy", start, start.Add(-time.Hour), 50); err != nil || len(runs) != 0 || len(pages) != 0 {
		t.Errorf("got %d builds in %d requests, err %v", len(runs), len(pages), err)
	}
}
