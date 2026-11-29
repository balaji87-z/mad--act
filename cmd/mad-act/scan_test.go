package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/testrepo"
)

const expectedScan = "../../testdata/expected-scan-report.txt"

// The planted organisation as it would be on GitHub: the projects of
// testdata/org as repositories, with the builds that ran on them, their
// logs and their stored secrets. Everything is made up.
//
// The scan is run as of 20 February 2026. The fast-cache attack was on
// 12 January from 09:35 to 13:00 UTC, the release-step attack on 3 February
// from 08:00 to 19:30 UTC.
const scanAsOf = "2026-02-20T12:00:00Z"

type fakeGitHub struct {
	t      *testing.T
	server *httptest.Server
	source string // the folder that holds the repositories to fetch from

	mu       sync.Mutex
	repos    []*fakeRepo
	requests []string
	// listings are the questions asked about the builds of a repository.
	listings []string
	// refuse answers every request whose path contains it with 403.
	refuse string
	// limited answers every request with a used-up request limit.
	limited bool
	// anonymous answers requests that carry no token, as GitHub does for
	// public projects.
	anonymous bool
	// writes lets a command open and change issues, which only "mad-act
	// tasks --open" may; written counts those requests.
	writes  bool
	written int
}

type fakeIssue struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
}

type fakeRepo struct {
	name    string
	fork    bool
	commits map[string]string // by the name the test gives each commit
	runs    []fakeRun
	// Secrets are name and the day of the last change.
	secrets, orgSecrets [][2]string
	// broken makes the address GitHub gives for the repository useless.
	broken bool
	// private is set for a repository that only the token can see, and
	// size is what GitHub says it takes on disk, in kilobytes.
	private bool
	size    int
	issues  []fakeIssue
	// elsewhere are the reports of other systems on a commit, by the name
	// the test gives the commit: "context=state=time".
	elsewhere map[string][]string
}

type fakeRun struct {
	id      int64
	number  int
	path    string
	commit  string // a name in fakeRepo.commits
	created string
	jobs    []fakeJob
}

type fakeJob struct {
	name       string
	conclusion string
	// steps are "name=conclusion".
	steps []string
	log   string
	// logGone makes GitHub answer that it no longer holds the log.
	logGone bool
}

const (
	setUp    = "Set up job=success"
	checkout = "Run actions/checkout@v4=success"
	badStep  = "1111111111111111111111111111111111111111"
)

// plain is the log of a job that shows nothing of interest.
const plain = "2026-01-12T10:00:00.0000000Z Current runner version: '2.338.2'\n" +
	"2026-01-12T10:00:01.0000000Z Download action repository 'actions/checkout@v4' (SHA:4444444444444444444444444444444444444444)\n" +
	"2026-01-12T10:00:05.0000000Z added 3 packages in 2s\n"

func ok(name string, steps ...string) fakeJob {
	return fakeJob{name: name, conclusion: "success", steps: append([]string{setUp, checkout}, steps...), log: plain}
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	g := &fakeGitHub{t: t, source: filepath.Join(t.TempDir(), "github")}

	// Every repository starts with a commit that holds only a README, and
	// most have a build on it, from before both attacks: a build that old
	// shows that GitHub's records go back far enough.
	plant := func(name string, when string, runs ...fakeRun) *fakeRepo {
		r := &fakeRepo{name: name, commits: map[string]string{}}
		repo := testrepo.New(t, filepath.Join(g.source, name))
		repo.Write("README.md", "# "+name+"\n")
		repo.Commit("2025-12-01T09:00:00Z", "Start the project")
		r.commits["start"] = head(t, repo)
		copyProject(t, filepath.Join(org, name), repo.Root)
		repo.Commit(when, "Add the project")
		r.commits["project"] = head(t, repo)
		r.runs = runs
		g.repos = append(g.repos, r)
		return r
	}
	before := func(id int64, path string) fakeRun {
		return fakeRun{id: id, number: 1, path: path, commit: "start", created: "2025-12-01T09:01:00Z",
			jobs: []fakeJob{ok("build")}}
	}
	change := func(r *fakeRepo, name, when, file, old, new string) {
		repo := &testrepo.Repo{Root: filepath.Join(g.source, r.name)}
		data, err := os.ReadFile(filepath.Join(repo.Root, file))
		if err != nil || !strings.Contains(string(data), old) {
			t.Fatalf("%s/%s does not hold %q: %v", r.name, file, old, err)
		}
		os.WriteFile(filepath.Join(repo.Root, file), []byte(strings.Replace(string(data), old, new, 1)), 0o644)
		cmd := exec.Command("git", "-C", repo.Root, "-c", "user.name=test", "-c", "user.email=test@example.com",
			"-c", "commit.gpgsign=false", "commit", "-q", "-a", "-m", "Change "+file)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+when, "GIT_COMMITTER_DATE="+when)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git commit: %v\n%s", err, out)
		}
		out, err := exec.Command("git", "-C", repo.Root, "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		r.commits[name] = strings.TrimSpace(string(out))
	}

	const ci = ".github/workflows/ci.yml"

	// CONFIRMED: took the poisoned version at 09:50, built it at 09:52,
	// and went back to the old version that afternoon. The deploy job's
	// log shows the malware calling home.
	deploy := ok("deploy", "Run npm ci=success", "Run npm run deploy=success")
	deploy.log += "2026-01-12T09:53:10.0000000Z > fast-cache@6.0.0 postinstall\n" +
		"2026-01-12T09:53:11.0000000Z curl: (6) Could not resolve host: example-exfil.invalid\n"
	r := plant("checkout-api", "2026-01-12T09:50:00Z",
		before(1001, ci),
		fakeRun{id: 1002, number: 41, path: ci, commit: "project", created: "2026-01-12T09:52:00Z", jobs: []fakeJob{
			ok("test", "Run npm ci=success", "Run npm test=success"), deploy, ok("notify", `Run curl -X POST "$HOOK"=success`)}},
		fakeRun{id: 1003, number: 42, path: ci, commit: "fixed", created: "2026-01-12T15:01:00Z", jobs: []fakeJob{
			ok("test", "Run npm ci=success", "Run npm test=success"),
			ok("deploy", "Run npm ci=success", "Run npm run deploy=success"), ok("notify", `Run curl -X POST "$HOOK"=success`)}})
	change(r, "fixed", "2026-01-12T15:00:00Z", "package-lock.json", `"version": "6.0.0"`, `"version": "5.2.0"`)
	r.secrets = [][2]string{{"AWS_DEPLOY_KEY", "2026-01-14"}, {"NPM_TOKEN", "2025-11-02"}, {"SLACK_WEBHOOK", "2025-03-01"}}
	r.orgSecrets = [][2]string{{"STRIPE_API_KEY", "2025-06-01"}}

	// LISTED, and a build that may have installed it: the install step
	// failed part-way.
	r = plant("admin-portal", "2026-01-12T10:30:00Z",
		before(1101, ".github/workflows/build.yml"),
		fakeRun{id: 1102, number: 8, path: ".github/workflows/build.yml", commit: "project", created: "2026-01-12T10:31:00Z",
			jobs: []fakeJob{{name: "test", conclusion: "failure", log: plain,
				steps: []string{setUp, checkout, "Run yarn install --frozen-lockfile=failure", "Run yarn test=skipped"}}}})
	r.secrets = [][2]string{{"DATABASE_URL", "2026-01-13"}, {"SLACK_WEBHOOK", "2024-09-09"}}

	// CONFIRMED, with install scripts off: the version was downloaded and
	// its install script did not run.
	r = plant("data-pipeline", "2026-01-12T11:00:00Z",
		before(1201, ci),
		fakeRun{id: 1202, number: 3, path: ci, commit: "project", created: "2026-01-12T11:01:00Z", jobs: []fakeJob{
			ok("build", "Run pnpm install --frozen-lockfile --ignore-scripts=success", "Run pnpm build=success")}})
	r.secrets = [][2]string{{"WAREHOUSE_PASSWORD", "2025-01-01"}}

	// LISTED from the files alone: GitHub holds no build of it at all.
	plant("locked-down", "2026-01-12T12:00:00Z")

	// POSSIBLE: no lockfile, the version rule allowed the poisoned version,
	// and a build installed packages at 11:20.
	plant("mobile-backend", "2025-12-10T09:00:00Z",
		before(1401, ci),
		fakeRun{id: 1402, number: 2, path: ci, commit: "project", created: "2026-01-12T11:20:00Z", jobs: []fakeJob{
			ok("build", "Run npm install=success", "Run npm run push=success")}})

	// CLEAR, where the files alone say POSSIBLE: its only build since the
	// attack began ran three days after the poisoned version was removed.
	r = plant("tools-image", "2025-12-10T09:00:00Z",
		before(1501, ".github/workflows/image.yml"),
		fakeRun{id: 1502, number: 5, path: ".github/workflows/image.yml", commit: "project", created: "2026-01-15T08:00:00Z",
			jobs: []fakeJob{ok("image", "Run sudo npm install -g fast-cache=success", "Run npx some-linter .=success",
				"Run docker build -t tools .=success")}})
	r.orgSecrets = [][2]string{{"REGISTRY_PASSWORD", "2025-05-05"}}

	// UNKNOWN: no lockfile, no builds.
	plant("docs-site", "2025-12-10T09:00:00Z")
	plant("legacy-widget", "2025-12-10T09:00:00Z")

	// CLEAR, with a build during the attack that installed a safe version.
	r = plant("near-miss", "2025-12-10T09:00:00Z",
		before(1701, ci),
		fakeRun{id: 1702, number: 9, path: ci, commit: "project", created: "2026-01-12T10:10:00Z", jobs: []fakeJob{
			ok("build", "Run npm ci=success")}})
	r.secrets = [][2]string{{"API_KEY", "2025-07-07"}}
	plant("monorepo", "2025-12-10T09:00:00Z")
	plant("python-service", "2025-12-10T09:00:00Z",
		before(1901, ci),
		fakeRun{id: 1902, number: 4, path: ci, commit: "project", created: "2026-01-12T12:00:00Z", jobs: []fakeJob{
			ok("test", "Run pip install -r requirements.txt=success", "Run pytest=success")}})

	// CONFIRMED for the build step: it is used by the label v2, and the
	// log of the build at 10:15 shows the label gave it the bad commit.
	// The build at 18:40 ran the same label after it was moved back.
	const release = ".github/workflows/release.yml"
	publish := func(commit string) fakeJob {
		job := ok("publish", "Publish the release=success")
		job.log += "2026-02-03T10:15:05.0000000Z Download action repository 'acme/release-step@v2' (SHA:" + commit + ")\n"
		return job
	}
	r = plant("release-tools", "2025-12-10T09:00:00Z",
		before(2001, release),
		fakeRun{id: 2002, number: 12, path: release, commit: "project", created: "2026-02-03T10:15:00Z", jobs: []fakeJob{
			ok("lint", "Run make lint=success"), publish(badStep)}},
		fakeRun{id: 2003, number: 13, path: release, commit: "project", created: "2026-02-03T18:40:00Z", jobs: []fakeJob{
			ok("lint", "Run make lint=success"), publish("3333333333333333333333333333333333333333")}})
	r.secrets = [][2]string{{"LINT_TOKEN", "2025-02-02"}, {"RELEASE_TOKEN", "2026-02-04"}, {"SIGNING_KEY", "2025-08-08"}}

	// LISTED: the workflow was pinned to the bad commit on 3 February, and
	// the records show that no build has run since.
	r = plant("infra-scripts", "2026-02-03T09:00:00Z", before(2101, release))
	r.secrets = [][2]string{{"INFRA_RELEASE_TOKEN", "2025-04-04"}}

	// CLEAR: pinned to a good commit.
	plant("careful-app", "2025-12-10T09:00:00Z")

	// Left out: a copy of someone else's project, and a project with no
	// commits.
	g.repos = append(g.repos, &fakeRepo{name: "forked-lib", fork: true})
	testrepo.New(t, filepath.Join(g.source, "empty"))
	g.repos = append(g.repos, &fakeRepo{name: "empty"})

	g.server = httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.server.Close)
	t.Setenv("MAD_ACT_GITHUB_TOKEN", "test-token")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	return g
}

func head(t *testing.T, repo *testrepo.Repo) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repo.Root, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func copyProject(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(to, rel)), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (g *fakeGitHub) repo(name string) *fakeRepo {
	for _, r := range g.repos {
		if r.name == name {
			return r
		}
	}
	return nil
}

func (g *fakeGitHub) describe(r *fakeRepo) map[string]any {
	clone := filepath.Join(g.source, r.name)
	if r.broken {
		clone = filepath.Join(g.source, "no-such-repository")
	}
	return map[string]any{
		"name": r.name, "full_name": "acme/" + r.name, "fork": r.fork, "default_branch": "main",
		"clone_url": clone, "html_url": "https://github.example/acme/" + r.name,
		"private": r.private, "size": r.size,
	}
}

func (g *fakeGitHub) serve(w http.ResponseWriter, req *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requests = append(g.requests, req.URL.Path)
	if req.Method != http.MethodGet {
		if !g.writes {
			g.t.Errorf("%s %s: the scan must only read", req.Method, req.URL.Path)
		}
		g.written++
	}
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")

	// The stored log, which GitHub keeps on another service.
	if parts[0] == "storage" {
		repo, job, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/storage/"), "/")
		for _, run := range g.repo(repo).runs {
			for n, j := range run.jobs {
				if fmt.Sprint(run.id*10+int64(n)) == job {
					fmt.Fprint(w, j.log)
					return
				}
			}
		}
		http.NotFound(w, req)
		return
	}

	if g.limited {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprint(time.Now().Add(time.Hour).Unix()))
		http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
		return
	}
	if auth := req.Header.Get("Authorization"); auth != "Bearer test-token" && !(g.anonymous && auth == "") {
		http.Error(w, `{"message":"Requires authentication"}`, http.StatusUnauthorized)
		return
	}
	if g.refuse != "" && strings.Contains(req.URL.Path, g.refuse) {
		http.Error(w, `{"message":"Resource not accessible by personal access token"}`, http.StatusForbidden)
		return
	}

	switch {
	case req.URL.Path == "/user":
		send(map[string]any{"login": "responder"})
		return
	case req.URL.Path == "/users/acme":
		send(map[string]any{"login": "acme", "type": "Organization"})
		return
	case req.URL.Path == "/orgs/acme/repos":
		// Two pages, as a real organisation has more projects than one
		// answer holds.
		const perPage = 10
		page := 1
		fmt.Sscan(req.URL.Query().Get("page"), &page)
		var list []map[string]any
		for i, r := range g.repos {
			if i/perPage == page-1 {
				list = append(list, g.describe(r))
			}
		}
		if page*perPage < len(g.repos) {
			w.Header().Set("Link", fmt.Sprintf(`<%s/orgs/acme/repos?page=%d>; rel="next"`, g.server.URL, page+1))
		}
		send(list)
		return
	}
	if len(parts) < 3 || parts[0] != "repos" || parts[1] != "acme" || g.repo(parts[2]) == nil {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		return
	}
	r := g.repo(parts[2])
	rest := strings.Join(parts[3:], "/")
	secrets := func(list [][2]string) {
		out := []map[string]string{}
		for _, s := range list {
			out = append(out, map[string]string{"name": s[0], "created_at": "2024-01-01T00:00:00Z", "updated_at": s[1] + "T08:00:00Z"})
		}
		send(map[string]any{"total_count": len(out), "secrets": out})
	}
	switch {
	case rest == "":
		send(g.describe(r))
	case rest == "issues" && req.Method == http.MethodGet:
		if req.URL.Query().Get("creator") != "responder" || req.URL.Query().Get("state") != "all" {
			g.t.Errorf("issues asked for with %s", req.URL.RawQuery)
		}
		if r.issues == nil {
			send([]fakeIssue{})
		} else {
			send(r.issues)
		}
	case rest == "issues" && req.Method == http.MethodPost:
		var issue fakeIssue
		json.NewDecoder(req.Body).Decode(&issue)
		issue.Number, issue.State = len(r.issues)+1, "open"
		issue.HTMLURL = fmt.Sprintf("https://github.example/acme/%s/issues/%d", r.name, issue.Number)
		r.issues = append(r.issues, issue)
		w.WriteHeader(http.StatusCreated)
		send(issue)
	case len(parts) == 5 && parts[3] == "issues" && req.Method == http.MethodPatch:
		var change fakeIssue
		json.NewDecoder(req.Body).Decode(&change)
		for i := range r.issues {
			if fmt.Sprint(r.issues[i].Number) == parts[4] {
				r.issues[i].Title, r.issues[i].Body = change.Title, change.Body
				send(r.issues[i])
				return
			}
		}
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	case rest == "actions/runs":
		g.listings = append(g.listings, req.URL.RawQuery)
		created := req.URL.Query().Get("created")
		var from, to time.Time
		if before, ok := strings.CutPrefix(created, "<"); ok {
			to, _ = time.Parse(time.RFC3339, before)
			to = to.Add(-time.Second)
		} else {
			a, b, _ := strings.Cut(created, "..")
			from, _ = time.Parse(time.RFC3339, a)
			to, _ = time.Parse(time.RFC3339, b)
		}
		of := req.URL.Query().Get("head_sha")
		if of != "" {
			to = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
		}
		runs := []map[string]any{}
		for _, run := range r.runs {
			at, _ := time.Parse(time.RFC3339, run.created)
			if at.Before(from) || at.After(to) || (of != "" && r.commits[run.commit] != of) {
				continue
			}
			runs = append(runs, map[string]any{
				"id": run.id, "run_number": run.number, "run_attempt": 1, "path": run.path, "head_sha": r.commits[run.commit],
				"status": "completed", "conclusion": "success", "created_at": run.created, "updated_at": run.created,
				"html_url": fmt.Sprintf("https://github.example/acme/%s/actions/runs/%d", r.name, run.id),
			})
		}
		send(map[string]any{"total_count": len(runs), "workflow_runs": runs})
	case len(parts) == 7 && parts[4] == "runs" && parts[6] == "jobs":
		jobs := []map[string]any{}
		for _, run := range r.runs {
			if fmt.Sprint(run.id) != parts[5] {
				continue
			}
			at, _ := time.Parse(time.RFC3339, run.created)
			for n, j := range run.jobs {
				steps := []map[string]any{}
				for i, step := range j.steps {
					name, conclusion, _ := strings.Cut(step, "=")
					steps = append(steps, map[string]any{"name": name, "status": "completed", "conclusion": conclusion, "number": i + 1})
				}
				jobs = append(jobs, map[string]any{
					"id": run.id*10 + int64(n), "run_attempt": 1, "name": j.name, "status": "completed", "conclusion": j.conclusion,
					"started_at": at.Add(10 * time.Second).Format(time.RFC3339), "completed_at": at.Add(90 * time.Second).Format(time.RFC3339),
					"steps": steps,
				})
			}
		}
		send(map[string]any{"total_count": len(jobs), "jobs": jobs})
	case len(parts) == 7 && parts[4] == "jobs" && parts[6] == "logs":
		for _, run := range r.runs {
			for n, j := range run.jobs {
				if fmt.Sprint(run.id*10+int64(n)) == parts[5] && !j.logGone {
					http.Redirect(w, req, "/storage/"+r.name+"/"+parts[5], http.StatusFound)
					return
				}
			}
		}
		http.Error(w, `{"message":"Gone"}`, http.StatusGone)
	case strings.HasPrefix(rest, "commits/") && strings.HasSuffix(rest, "/check-runs"):
		send(map[string]any{"total_count": 0, "check_runs": []any{}})
	case strings.HasPrefix(rest, "commits/") && strings.HasSuffix(rest, "/status"):
		statuses := []map[string]any{}
		for name, reports := range r.elsewhere {
			if r.commits[name] != parts[4] {
				continue
			}
			for _, report := range reports {
				fields := strings.SplitN(report, "=", 3)
				statuses = append(statuses, map[string]any{"context": fields[0], "state": fields[1], "created_at": fields[2]})
			}
		}
		send(map[string]any{"state": "success", "statuses": statuses})
	case rest == "actions/secrets":
		secrets(r.secrets)
	case rest == "actions/organization-secrets":
		secrets(r.orgSecrets)
	default:
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	}
}

func (g *fakeGitHub) scan(t *testing.T, wantStatus int, args ...string) (stdout, stderr string) {
	t.Helper()
	return g.scan0(t, "scan", wantStatus, args...)
}

// scan0 runs one of the commands that scan: scan, tasks or report.
func (g *fakeGitHub) scan0(t *testing.T, command string, wantStatus int, args ...string) (stdout, stderr string) {
	t.Helper()
	args = append([]string{command, "--incident", incidents, "--api-url", g.server.URL, "--as-of", scanAsOf,
		"--cache", filepath.Join(t.TempDir(), "cache")}, args...)
	return mustRun(t, wantStatus, args...)
}

// The planted organisation, with its build records, must produce exactly
// the report in testdata/expected-scan-report.txt.
func TestScanReportForPlantedOrganisation(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.scan(t, 1, "acme")
	if *update {
		if err := os.WriteFile(expectedScan, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expectedScan)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("report differs from %s\n--- got ---\n%s", expectedScan, out)
	}
}

// verdicts runs a scan and returns the verdict of every project, by
// incident and project name, with the whole result as JSON.
func (g *fakeGitHub) verdicts(t *testing.T, wantStatus int, args ...string) (map[string]map[string]string, scanJSON) {
	t.Helper()
	out, _ := g.scan(t, wantStatus, append([]string{"--json"}, args...)...)
	var got scanJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	verdicts := map[string]map[string]string{}
	for _, in := range got.Incidents {
		verdicts[in.Incident.ID] = map[string]string{}
		for _, r := range in.Results {
			verdicts[in.Incident.ID][r.Project] = r.Verdict
		}
	}
	return verdicts, got
}

type scanJSON struct {
	Projects int `json:"projects_checked"`
	Scan     struct {
		Builds   int      `json:"builds_read"`
		Logs     int      `json:"logs_searched"`
		Forks    []string `json:"forks_left_out"`
		Empty    []string `json:"empty_projects"`
		LogsOff  bool     `json:"logs_not_asked_for"`
		LogsGone int      `json:"logs_no_longer_held"`
		Failed   []struct {
			Project string `json:"project"`
		} `json:"could_not_be_read"`
	} `json:"scan"`
	Incidents []struct {
		Incident struct {
			ID string `json:"id"`
		} `json:"incident"`
		Results []scanResult `json:"results"`
		Secrets []struct {
			Name   string `json:"name"`
			Stored []struct {
				Project string `json:"project"`
				State   string `json:"state"`
				Where   string `json:"where"`
			} `json:"stored"`
		} `json:"secrets_to_replace"`
	} `json:"incidents"`
}

type scanResult struct {
	Project  string `json:"project"`
	Path     string `json:"path"`
	Verdict  string `json:"verdict"`
	Findings []struct {
		Verdict string   `json:"verdict"`
		Text    string   `json:"text"`
		Builds  int      `json:"builds"`
		Links   []string `json:"links"`
	} `json:"findings"`
	Jobs []struct {
		Job string `json:"job"`
	} `json:"jobs"`
	JobsRan     bool   `json:"jobs_from_build_records"`
	AtRiskUntil string `json:"secrets_at_risk_until"`
	Notes       []string
}

func (s scanJSON) result(t *testing.T, incident, project string) scanResult {
	t.Helper()
	for _, in := range s.Incidents {
		if in.Incident.ID != incident {
			continue
		}
		for _, r := range in.Results {
			if r.Project == project {
				return r
			}
		}
	}
	t.Fatalf("no result for %s in %s", project, incident)
	return scanResult{}
}

func TestScanJSON(t *testing.T) {
	g := newFakeGitHub(t)
	verdicts, got := g.verdicts(t, 1, "acme")

	want := map[string]string{
		"checkout-api": "CONFIRMED", "data-pipeline": "CONFIRMED", "admin-portal": "LISTED", "locked-down": "LISTED",
		"mobile-backend": "POSSIBLE", "docs-site": "UNKNOWN", "legacy-widget": "UNKNOWN", "tools-image": "CLEAR",
		"near-miss": "CLEAR", "monorepo": "CLEAR", "python-service": "CLEAR", "release-tools": "CLEAR",
		"infra-scripts": "CLEAR", "careful-app": "CLEAR",
	}
	for name, verdict := range want {
		if verdicts["2026-fast-cache"][name] != verdict {
			t.Errorf("fast-cache: %s is %s, want %s", name, verdicts["2026-fast-cache"][name], verdict)
		}
	}
	if len(verdicts["2026-fast-cache"]) != len(want) {
		t.Errorf("fast-cache: %d projects, want %d", len(verdicts["2026-fast-cache"]), len(want))
	}
	for name, verdict := range map[string]string{"release-tools": "CONFIRMED", "infra-scripts": "LISTED", "careful-app": "CLEAR"} {
		if verdicts["2026-release-step"][name] != verdict {
			t.Errorf("release-step: %s is %s, want %s", name, verdicts["2026-release-step"][name], verdict)
		}
	}

	if got.Projects != 14 || got.Scan.Builds != 8 || len(got.Scan.Forks) != 1 || got.Scan.Forks[0] != "acme/forked-lib" ||
		len(got.Scan.Empty) != 1 || got.Scan.Empty[0] != "acme/empty" {
		t.Errorf("summary = %+v", got.Scan)
	}

	r := got.result(t, "2026-fast-cache", "checkout-api")
	if r.Path != "https://github.example/acme/checkout-api" || !r.JobsRan || len(r.Jobs) != 2 {
		t.Errorf("checkout-api = %+v", r)
	}
	// The build ran at 09:52; its jobs ended a minute and a half later.
	if r.AtRiskUntil != "2026-01-12T09:53:30Z" {
		t.Errorf("checkout-api secrets at risk until %q", r.AtRiskUntil)
	}
	first := r.Findings[0]
	if first.Verdict != "CONFIRMED" || first.Builds != 1 || len(first.Links) != 1 ||
		first.Links[0] != "https://github.example/acme/checkout-api/actions/runs/1002" {
		t.Errorf("checkout-api first finding = %+v", first)
	}

	states := map[string]string{}
	for _, s := range got.Incidents[0].Secrets {
		for _, st := range s.Stored {
			states[s.Name+" in "+st.Project] = st.State + " " + st.Where
		}
	}
	for secret, state := range map[string]string{
		"AWS_DEPLOY_KEY in checkout-api":        "replaced repository",
		"NPM_TOKEN in checkout-api":             "not replaced repository",
		"STRIPE_API_KEY in checkout-api":        "not replaced organisation",
		"PUSH_KEY in mobile-backend (possible)": "not stored ",
	} {
		if states[secret] != state {
			t.Errorf("%s is %q, want %q", secret, states[secret], state)
		}
	}
}

// One project can be scanned by name, and nothing else is fetched.
func TestScanOneProject(t *testing.T) {
	g := newFakeGitHub(t)
	out, stderr := g.scan(t, 1, "acme/checkout-api")
	if !strings.Contains(out, "Scanned 1 project (acme/checkout-api) on GitHub") || !strings.Contains(out, "CONFIRMED checkout-api") {
		t.Errorf("report:\n%s", out)
	}
	if strings.Contains(out+stderr, "test-token") {
		t.Error("the token is in the output")
	}
	for _, path := range g.requests {
		if strings.HasPrefix(path, "/repos/acme/") && !strings.HasPrefix(path, "/repos/acme/checkout-api") {
			t.Errorf("asked for %s", path)
		}
	}
}

// Without the logs, a build that installed is still CONFIRMED, because that
// comes from the lockfile and the result of the install step. What only a
// log can show is left open, and the report says so.
func TestScanWithoutLogs(t *testing.T) {
	g := newFakeGitHub(t)
	verdicts, got := g.verdicts(t, 1, "--no-logs", "acme")
	if verdicts["2026-fast-cache"]["checkout-api"] != "CONFIRMED" || verdicts["2026-release-step"]["release-tools"] != "POSSIBLE" {
		t.Errorf("verdicts = %v", verdicts)
	}
	r := got.result(t, "2026-release-step", "release-tools")
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Text, "the log that names the code they ran was not read") || r.Findings[0].Builds != 2 {
		t.Errorf("release-tools findings = %+v", r.Findings)
	}
	if !got.Scan.LogsOff || got.Scan.Logs != 0 {
		t.Errorf("summary = %+v", got.Scan)
	}
	for _, path := range g.requests {
		if strings.HasSuffix(path, "/logs") {
			t.Errorf("asked for %s", path)
		}
	}
	out, _ := g.scan(t, 1, "--no-logs", "acme")
	if !strings.Contains(out, "build logs were not read") || !strings.Contains(out, "- Build logs, which were not read.") {
		t.Errorf("the report should say that logs were not read:\n%s", out)
	}
}

// A second scan fetches only what changed, and sees it.
func TestScanAgain(t *testing.T) {
	g := newFakeGitHub(t)
	cache := filepath.Join(t.TempDir(), "kept")
	first, _ := g.scan(t, 1, "--cache", cache, "acme")
	second, _ := g.scan(t, 1, "--cache", cache, "acme")
	if first != second {
		t.Errorf("the second scan differs from the first:\n%s", second)
	}

	// near-miss takes the poisoned version in a pull request, and the
	// pull request is built. No branch ever holds the commit.
	r := g.repo("near-miss")
	repo := &testrepo.Repo{Root: filepath.Join(g.source, "near-miss")}
	git := func(when string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo.Root, "-c", "user.name=test", "-c", "user.email=test@example.com",
			"-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+when, "GIT_COMMITTER_DATE="+when)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("", "checkout", "-q", "-b", "update")
	lock := filepath.Join(repo.Root, "package-lock.json")
	data, _ := os.ReadFile(lock)
	if !strings.Contains(string(data), `"version": "4.5.4"`) {
		t.Fatalf("near-miss does not pin fast-cache 4.5.4:\n%s", data)
	}
	os.WriteFile(lock, []byte(strings.Replace(string(data), `"version": "4.5.4"`, `"version": "6.0.0"`, 1)), 0o644)
	const when = "2026-01-12T11:30:00Z"
	git(when, "commit", "-q", "-a", "-m", "Update fast-cache")
	r.commits["pull"] = head(t, repo)
	git("", "update-ref", "refs/pull/7/head", "HEAD")
	git("", "checkout", "-q", "main")
	git("", "branch", "-q", "-D", "update")
	r.runs = append(r.runs, fakeRun{id: 1703, number: 10, path: ".github/workflows/ci.yml", commit: "pull",
		created: "2026-01-12T11:31:00Z", jobs: []fakeJob{ok("build", "Run npm ci=success")}})
	r.secrets = [][2]string{{"API_KEY", "2026-01-12"}}

	verdicts, got := g.verdicts(t, 1, "--cache", cache, "acme")
	if verdicts["2026-fast-cache"]["near-miss"] != "CONFIRMED" {
		t.Fatalf("near-miss is %s after its pull request was built", verdicts["2026-fast-cache"]["near-miss"])
	}
	found := got.result(t, "2026-fast-cache", "near-miss")
	if len(found.Findings) != 2 || !strings.Contains(found.Findings[0].Text, "build 10 of ci.yml on 2026-01-12 at 11:31 UTC") ||
		!strings.Contains(found.Findings[1].Text, "named fast-cache 6.0.0 in the past") {
		t.Errorf("near-miss findings = %+v", found.Findings)
	}
	// The secret was changed that morning, before the build: not replaced.
	for _, s := range got.Incidents[0].Secrets {
		if s.Name == "API_KEY" && (len(s.Stored) != 1 || s.Stored[0].State != "not replaced") {
			t.Errorf("API_KEY = %+v", s.Stored)
		}
	}
}

// A commit whose lockfile names the poisoned version can be built long
// after the attack, from a cache or a mirror. Those builds are asked for by
// commit: the scan does not list every build made since.
func TestScanAsksForLaterBuildsByCommit(t *testing.T) {
	g := newFakeGitHub(t)
	r := g.repo("checkout-api")
	ci := ".github/workflows/ci.yml"
	// A build of the poisoned commit a week later, and builds of the fixed
	// commit before and after it, which have nothing to say.
	r.runs = append(r.runs,
		fakeRun{id: 1004, number: 43, path: ci, commit: "fixed", created: "2026-01-16T09:00:00Z", jobs: []fakeJob{ok("test", "Run npm ci=success")}},
		fakeRun{id: 1005, number: 44, path: ci, commit: "project", created: "2026-01-19T09:00:00Z", jobs: []fakeJob{ok("test", "Run npm ci=success")}},
		fakeRun{id: 1006, number: 45, path: ci, commit: "fixed", created: "2026-01-21T09:00:00Z", jobs: []fakeJob{ok("test", "Run npm ci=success")}})

	_, got := g.verdicts(t, 1, "acme/checkout-api")
	found := got.result(t, "2026-fast-cache", "checkout-api")
	if found.Verdict != "CONFIRMED" || !strings.Contains(found.Findings[0].Text, "2 builds installed fast-cache 6.0.0") ||
		!strings.Contains(found.Findings[0].Text, "the last build 44 of ci.yml on 2026-01-19 at 09:00 UTC") {
		t.Errorf("checkout-api: %s, findings = %+v", found.Verdict, found.Findings)
	}

	byCommit := 0
	for _, query := range g.listings {
		values, _ := url.ParseQuery(query)
		if values.Get("head_sha") != "" {
			if values.Get("head_sha") != r.commits["project"] {
				t.Errorf("asked for the builds of %s, which does not name the poisoned version", values.Get("head_sha"))
			}
			byCommit++
			continue
		}
		// The attack ended on 12 January at 13:00. The other incident of
		// the test is in February.
		if from, to, ok := strings.Cut(values.Get("created"), ".."); ok && strings.HasPrefix(from, "2026-01-") && to > "2026-01-12T13:00:00Z" {
			t.Errorf("listed the builds from %s to %s, after the attack", from, to)
		}
	}
	if byCommit == 0 {
		t.Error("the builds of the commit that names the poisoned version were not asked for")
	}
}

// A project can build somewhere other than GitHub Actions, where the tool
// cannot look. GitHub is still told that such a build ran, and on which
// commit.
func TestScanSaysWhenAnotherSystemBuiltThePoisonedCommit(t *testing.T) {
	g := newFakeGitHub(t)
	r := g.repo("checkout-api")
	r.elsewhere = map[string][]string{
		"project": {"ci/circleci: build=success=2026-01-12T09:53:00Z"},
		"fixed":   {"ci/circleci: build=success=2026-01-12T15:02:00Z"},
	}
	_, got := g.verdicts(t, 1, "acme/checkout-api")
	notes := strings.Join(got.result(t, "2026-fast-cache", "checkout-api").Notes, "\n")
	want := `systems other than GitHub Actions reported on the commits whose lockfile names the poisoned version, and if one of them is a build, the tool cannot read what it installed: "ci/circleci: build" (success) on commit ` +
		r.commits["project"][:7] + ` on 2026-01-12 at 09:53 UTC`
	if !strings.Contains(notes, want) {
		t.Errorf("notes = %s\nwant %s", notes, want)
	}
	if strings.Contains(notes, "15:02") {
		t.Errorf("the commit that went back to a clean version was asked about: %s", notes)
	}
}

// GitHub deletes logs by age. Once it has said that it no longer holds the
// newest ones, the older ones are not asked for.
func TestScanStopsAskingForLogsThatAreGone(t *testing.T) {
	g := newFakeGitHub(t)
	r := g.repo("near-miss")
	for i := 0; i < 40; i++ {
		build := ok("build", "Run npm ci=success")
		build.logGone = true
		r.runs = append(r.runs, fakeRun{id: int64(5000 + i), number: 100 + i, path: ".github/workflows/ci.yml", commit: "project",
			created: fmt.Sprintf("2026-01-12T10:%02d:00Z", i), jobs: []fakeJob{build}})
	}
	for i := range r.runs {
		for j := range r.runs[i].jobs {
			r.runs[i].jobs[j].logGone = true
		}
	}

	verdicts, got := g.verdicts(t, 0, "acme/near-miss")
	if verdicts["2026-fast-cache"]["near-miss"] != "CLEAR" {
		t.Errorf("near-miss is %s", verdicts["2026-fast-cache"]["near-miss"])
	}
	asked := 0
	for _, path := range g.requests {
		if strings.HasSuffix(path, "/logs") {
			asked++
		}
	}
	// Eight are asked for at once, so a few more than eight go out.
	if asked < 8 || asked > 16 {
		t.Errorf("asked for %d logs of builds whose logs are all gone", asked)
	}
	if got.Scan.LogsGone < 40 {
		t.Errorf("the report counts %d logs as gone, of at least 40", got.Scan.LogsGone)
	}
}

// A build on a commit that GitHub no longer hands over cannot be checked,
// and must not be counted as a build that did nothing.
func TestScanBuildOnACommitThatIsGone(t *testing.T) {
	g := newFakeGitHub(t)
	r := g.repo("tools-image")
	r.commits["gone"] = "dddddddddddddddddddddddddddddddddddddddd"
	r.runs = append(r.runs, fakeRun{id: 1503, number: 4, path: ".github/workflows/image.yml", commit: "gone",
		created: "2026-01-12T10:00:00Z", jobs: []fakeJob{ok("image", "Run sudo npm install -g fast-cache=success")}})

	verdicts, got := g.verdicts(t, 1, "acme/tools-image")
	if verdicts["2026-fast-cache"]["tools-image"] != "POSSIBLE" {
		t.Fatalf("tools-image is %s", verdicts["2026-fast-cache"]["tools-image"])
	}
	notes := strings.Join(got.result(t, "2026-fast-cache", "tools-image").Notes, "\n")
	if !strings.Contains(notes, "1 ran on a commit that could not be read") {
		t.Errorf("notes = %q", notes)
	}
}

// A build from a few minutes before the attack began shows, as well as an
// older one does, that GitHub's list of builds has no gap at its start. The
// planted organisation on GitHub was set up minutes before its attack, and
// a project whose builds had all run outside the attack was flagged.
func TestScanBuildJustBeforeTheAttack(t *testing.T) {
	g := newFakeGitHub(t)
	r := g.repo("tools-image")
	for i := range r.runs {
		if r.runs[i].id == 1501 {
			r.runs[i].created = "2026-01-12T09:30:00Z"
		}
	}
	verdicts, got := g.verdicts(t, 0, "acme/tools-image")
	if verdicts["2026-fast-cache"]["tools-image"] != "CLEAR" {
		t.Errorf("tools-image is %s:\n%s", verdicts["2026-fast-cache"]["tools-image"],
			strings.Join(got.result(t, "2026-fast-cache", "tools-image").Notes, "\n"))
	}
}

// What GitHub refuses is named in the report, and never passed over as if
// it had been read.
func TestScanSaysWhatItCouldNotRead(t *testing.T) {
	t.Run("builds", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.refuse = "/actions/runs"
		verdicts, got := g.verdicts(t, 1, "acme")
		// Without build records the answers are the ones the files give.
		if verdicts["2026-fast-cache"]["checkout-api"] != "LISTED" || verdicts["2026-fast-cache"]["tools-image"] != "POSSIBLE" {
			t.Errorf("verdicts = %v", verdicts["2026-fast-cache"])
		}
		notes := strings.Join(got.result(t, "2026-fast-cache", "tools-image").Notes, "\n")
		if !strings.Contains(notes, "the build records could not be read") {
			t.Errorf("notes = %q", notes)
		}
		out, _ := g.scan(t, 1, "acme")
		if !strings.Contains(out, "- The build records of ") || !strings.Contains(out, "Their verdicts come from the files alone.") {
			t.Errorf("the report should name the projects whose builds were not read:\n%s", out)
		}
	})

	t.Run("secrets", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.refuse = "/actions/secrets"
		out, _ := g.scan(t, 1, "acme")
		if !strings.Contains(out, "checkout-api: date not read") || strings.Contains(out, "NOT REPLACED") ||
			!strings.Contains(out, "- The dates of the secrets of ") {
			t.Errorf("report:\n%s", out)
		}
	})

	t.Run("one project", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.repo("near-miss").broken = true
		out, stderr := g.scan(t, 2, "acme")
		if !strings.Contains(out, "COULD NOT BE READ, so not covered by this report: acme/near-miss") ||
			!strings.Contains(out, "Scanned 13 projects") || !strings.Contains(out, "CONFIRMED checkout-api") {
			t.Errorf("the rest should still be reported:\n%s", out)
		}
		if !strings.Contains(stderr, "1 of the projects could not be read") {
			t.Errorf("stderr = %q", stderr)
		}
	})

	t.Run("request limit", func(t *testing.T) {
		g := newFakeGitHub(t)
		g.limited = true
		out, stderr := g.scan(t, 2, "acme")
		if out != "" || !strings.Contains(stderr, "request limit is used up") {
			t.Errorf("stdout %q, stderr %q", out, stderr)
		}
	})

	t.Run("no such owner", func(t *testing.T) {
		g := newFakeGitHub(t)
		_, stderr := g.scan(t, 2, "nobody")
		if !strings.Contains(stderr, `"nobody"`) {
			t.Errorf("stderr = %q", stderr)
		}
	})
}

func TestScanArguments(t *testing.T) {
	_, stderr := mustRun(t, 2, "scan")
	if !strings.Contains(stderr, "scan needs an organisation") {
		t.Errorf("stderr = %q", stderr)
	}
	_, stderr = mustRun(t, 2, "scan", "https://github.com/acme")
	if !strings.Contains(stderr, "is not an organisation or user") {
		t.Errorf("stderr = %q", stderr)
	}
	if _, stderr = mustRun(t, 0, "scan", "--help"); !strings.Contains(stderr, "mad-act scan [options] owner") {
		t.Errorf("help = %q", stderr)
	}
}
