package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/trap"
)

// fakeTraps is a team that keeps trap keys: the stand-in for GitHub, a
// listener, and the folder the keys are kept in.
type fakeTraps struct {
	t        *testing.T
	g        *fakeGitHub
	state    string
	hits     string
	listener *httptest.Server
}

const readToken = "a-reading-password-of-the-test"

func newFakeTraps(t *testing.T) *fakeTraps {
	t.Helper()
	dir := t.TempDir()
	f := &fakeTraps{t: t, g: newFakeGitHub(t), state: filepath.Join(dir, "traps"), hits: filepath.Join(dir, "hits.jsonl")}
	l := &trap.Listener{File: f.hits, ReadToken: readToken}
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	f.listener = httptest.NewServer(l.Handler())
	t.Cleanup(func() {
		f.listener.Close()
		l.Close()
	})
	t.Setenv(readTokenName, "")
	return f
}

// run runs "mad-act trap" with the folder of this team and the stand-in
// for GitHub.
func (f *fakeTraps) run(wantStatus int, part string, args ...string) (stdout, stderr string) {
	f.t.Helper()
	args = append([]string{"trap", part, "--state", f.state, "--api-url", f.g.server.URL, "--cache", filepath.Join(f.t.TempDir(), "cache")}, args...)
	return mustRun(f.t, wantStatus, args...)
}

// new makes keys that point at the listener of the test.
func (f *fakeTraps) new(wantStatus int, args ...string) (stdout, stderr string) {
	f.t.Helper()
	return f.run(wantStatus, "new", append([]string{"--listener", f.listener.URL}, args...)...)
}

func (f *fakeTraps) keys() []trap.Key {
	f.t.Helper()
	store, err := trap.Open(f.state)
	if err != nil {
		f.t.Fatal(err)
	}
	return store.Keys
}

func (f *fakeTraps) key(project string) trap.Key {
	f.t.Helper()
	var found *trap.Key
	keys := f.keys()
	for i := range keys {
		if keys[i].Project == project && keys[i].Retired == nil {
			found = &keys[i]
		}
	}
	if found == nil {
		f.t.Fatalf("no key for %s", project)
	}
	return *found
}

// arm does what the plan asks of a person: it stores the secret, and hands
// it to every build by a line at the top of each workflow file.
func (f *fakeTraps) arm(project string, store, hand bool) {
	f.t.Helper()
	name := strings.TrimPrefix(project, "acme/")
	if store {
		r := f.g.repo(name)
		r.secrets = append(r.secrets, [2]string{trap.DefaultName, "2026-01-10"})
	}
	if !hand {
		return
	}
	root := filepath.Join(f.g.source, name)
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		f.t.Fatalf("%s has no workflow file: %v", project, err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(data), "\njobs:\n") {
			f.t.Fatalf("%s: %v", file, err)
		}
		lines := "\nenv:\n  " + trap.DefaultName + ": ${{ secrets." + trap.DefaultName + " }}\njobs:\n"
		os.WriteFile(file, []byte(strings.Replace(string(data), "\njobs:\n", lines, 1)), 0o644)
	}
	cmd := exec.Command("git", "-C", root, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false",
		"commit", "-q", "-a", "-m", "Hand the trap key to every build")
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE=2026-01-10T12:00:00Z", "GIT_COMMITTER_DATE=2026-01-10T12:00:00Z")
	if out, err := cmd.CombinedOutput(); err != nil {
		f.t.Fatalf("git commit: %v\n%s", err, out)
	}
}

// use sends a request with a key to the listener, as whoever stole it
// would.
func (f *fakeTraps) use(key trap.Key, agent string) {
	f.t.Helper()
	req, err := http.NewRequest(http.MethodGet, key.Value(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("User-Agent", agent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		f.t.Fatalf("the listener answered %s", resp.Status)
	}
}

// noKeyIn fails the test when a text holds a key.
func (f *fakeTraps) noKeyIn(what, text string) {
	f.t.Helper()
	keys := f.keys()
	if len(keys) == 0 {
		f.t.Fatal("no key was made")
	}
	for _, key := range keys {
		if strings.Contains(text, key.Token) {
			f.t.Errorf("%s holds the key of %s:\n%s", what, key.Project, text)
		}
	}
}

var anyToken = regexp.MustCompile(`[0-9a-f]{32}`)

// flat puts a report on one line, so that a test does not depend on where
// its lines break: the folders of a test have long names.
func flat(text string) string { return strings.Join(strings.Fields(text), " ") }

// says reports whether a report holds a text, wherever its lines break.
func says(report, text string) bool { return strings.Contains(flat(report), flat(text)) }

// A key is made for every project with a build, and the plan says how to
// put it there without showing it.
func TestTrapNewForPlantedOrganisation(t *testing.T) {
	f := newFakeTraps(t)
	// A secret of that name is stored for one project already, and storing
	// the key would overwrite it.
	f.g.repo("python-service").secrets = [][2]string{{trap.DefaultName, "2025-06-01"}}
	out, stderr := f.new(0, "acme")
	if stderr != "" {
		t.Errorf("stderr = %q", stderr)
	}

	made := map[string]bool{}
	for _, key := range f.keys() {
		made[key.Project] = true
		if key.Name != trap.DefaultName || key.Retired != nil || !strings.HasPrefix(key.Value(), "http://ci:"+key.Token+"@127.0.0.1:") {
			t.Errorf("key = %+v", key)
		}
	}
	want := []string{"checkout-api", "admin-portal", "data-pipeline", "locked-down", "mobile-backend", "near-miss", "tools-image",
		"release-tools", "infra-scripts", "careful-app"}
	if len(made) != len(want) {
		t.Errorf("keys were made for %v", made)
	}
	for _, name := range want {
		if !made["acme/"+name] {
			t.Errorf("no key was made for %s", name)
		}
	}

	for _, want := range []string{
		"Trap keys: 10 keys made, as of ",
		"It opens nothing: the address is your own listener, 127.0.0.1:",
		"Nothing was stored or changed on GitHub.",
		"Read 14 projects of acme on GitHub, each as its main branch is now, in ",
		"Two steps put a key in the builds of its project: 1. Store it as the secret DEPLOY_WEBHOOK_URL, with the command given for the project. The value goes from one command into the other and is not shown.",
		`2. Hand it to every build. At the top level of each workflow file named for the project, beside "on:" and "jobs:", add these two lines, or the second one to the "env:" block that is there: env: DEPLOY_WEBHOOK_URL: ${{ secrets.DEPLOY_WEBHOOK_URL }}`,
		"MADE acme/checkout-api 1. mad-act trap value --state " + f.state + " acme/checkout-api | gh secret set DEPLOY_WEBHOOK_URL --repo acme/checkout-api 2. The workflow files: - .github/workflows/ci.yml (jobs test and deploy install packages) MADE",
		"- .github/workflows/build.yml (job test installs packages)",
		"TAKEN     acme/python-service: GitHub already holds a secret named DEPLOY_WEBHOOK_URL (repository,\n          last changed on 2025-06-01), and storing the trap key would overwrite it. No key was\n          made; --name chooses another name.",
		"NO BUILD  3 projects have no GitHub Actions workflow with a job of its own, so there is no build\n          to put a key in: acme/docs-site, acme/legacy-widget, acme/monorepo.",
		`After the steps, "mad-act trap check --state ` + f.state + `" says whether each key is`,
	} {
		if !says(out, want) {
			t.Errorf("the plan lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
	// No key is shown, and none that was not asked about is hinted at.
	f.noKeyIn("the plan", out)
	if anyToken.MatchString(out) || says(out, "Note: whether GitHub already holds") {
		t.Errorf("the plan shows something shaped like a key, or doubts a name it checked:\n%s", out)
	}
	if info, err := os.Stat(filepath.Join(f.state, "traps.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the keys are kept as %v, %v", info, err)
	}

	// A second time nothing is made: every project has one.
	before := len(f.keys())
	out, _ = f.run(0, "new", "acme")
	if len(f.keys()) != before || !says(out, "Trap keys: 0 keys made") ||
		!says(out, "HAS ONE   acme/checkout-api: DEPLOY_WEBHOOK_URL, made on ") || says(out, "MADE ") {
		t.Errorf("second time:\n%s", out)
	}
}

// Making keys reads GitHub and writes nothing to it: no secret is stored
// and no file changed. The steps are left to a person.
func TestTrapNewOnlyReads(t *testing.T) {
	f := newFakeTraps(t)
	f.new(0, "acme")
	f.new(0, "--replace", "--json", "acme/checkout-api")
	f.g.mu.Lock()
	written, requests := f.g.written, len(f.g.requests)
	f.g.mu.Unlock()
	if written != 0 || requests == 0 {
		t.Errorf("%d of %d requests were not reads", written, requests)
	}
	for _, part := range []string{"/actions/runs", "/logs", "/issues", "/public-key"} {
		if found := f.g.asked(part); len(found) > 0 {
			t.Errorf("trap new asked for %v", found)
		}
	}
	// A project with no build is not asked about its secrets.
	for _, name := range []string{"docs-site", "legacy-widget", "monorepo"} {
		if found := f.g.asked("/repos/acme/" + name + "/"); len(found) > 0 {
			t.Errorf("%s has no build, and was asked about: %v", name, found)
		}
	}
}

func TestTrapNewNamesAndReplaces(t *testing.T) {
	f := newFakeTraps(t)
	// near-miss uses a secret named API_KEY, in its workflow and on GitHub.
	out, _ := f.new(0, "--name", "api_key", "acme/near-miss", "acme/checkout-api")
	if !says(out, "TAKEN     acme/near-miss: a workflow file already names secrets.API_KEY. No key was made;") ||
		!says(out, "MADE      acme/checkout-api\n") || !says(out, "gh secret set API_KEY --repo acme/checkout-api") {
		t.Errorf("plan:\n%s", out)
	}
	first := f.key("acme/checkout-api")
	if first.Name != "API_KEY" || len(f.keys()) != 1 {
		t.Errorf("keys = %+v", f.keys())
	}

	// Replaced, the project keeps the name of its secret, and the old key
	// is retired and kept.
	f.g.repo("checkout-api").secrets = append(f.g.repo("checkout-api").secrets, [2]string{"API_KEY", "2026-01-10"})
	out, _ = f.run(0, "new", "--replace", "acme/checkout-api")
	if !says(out, "REPLACED acme/checkout-api The key the project had is retired. A request with it still counts, and step 1 puts the new one in its place.") ||
		!says(out, "gh secret set API_KEY --repo acme/checkout-api") {
		t.Errorf("replaced:\n%s", out)
	}
	keys := f.keys()
	if len(keys) != 2 || keys[0].Retired == nil || keys[0].Token != first.Token || keys[1].Token == first.Token || keys[1].Name != "API_KEY" {
		t.Errorf("keys = %+v", keys)
	}
	f.noKeyIn("the plan", out)

	// As JSON, without a key in it.
	out, _ = f.run(0, "new", "--json", "acme/checkout-api", "acme/docs-site")
	var plan struct {
		Listener string `json:"listener"`
		Projects []struct {
			Project   string `json:"project"`
			Outcome   string `json:"outcome"`
			Secret    string `json:"secret"`
			Workflows []struct {
				Workflow string `json:"workflow"`
			} `json:"workflows"`
		} `json:"projects"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(plan.Projects) != 2 || plan.Projects[0].Outcome != "HAS ONE" || plan.Projects[0].Secret != "API_KEY" ||
		plan.Projects[1].Outcome != "NO BUILD" || !strings.HasPrefix(plan.Listener, "http://127.0.0.1:") {
		t.Errorf("plan = %+v", plan)
	}
	f.noKeyIn("the plan as JSON", out)
}

// Without a token the files are read, and the plan says that it could not
// check whether the name is taken on GitHub.
func TestTrapNewWithoutAToken(t *testing.T) {
	f := newFakeTraps(t)
	f.g.anonymous = true
	t.Setenv("MAD_ACT_GITHUB_TOKEN", "")
	out, stderr := f.new(0, "acme/checkout-api")
	if !strings.Contains(stderr, "no token in MAD_ACT_GITHUB_TOKEN") || len(f.g.asked("secrets")) != 0 {
		t.Errorf("stderr %q, asked %v", stderr, f.g.asked("secrets"))
	}
	if !says(out, "MADE      acme/checkout-api") ||
		!says(out, "Note: whether GitHub already holds a secret named DEPLOY_WEBHOOK_URL could not be\n            checked (no token was given), and step 1 would overwrite it. \"gh secret list --repo\n            acme/checkout-api\" shows the names.") {
		t.Errorf("plan:\n%s", out)
	}
}

// "trap value" is the one command that shows a key: the value as it is
// stored, with no line end, and nothing else.
func TestTrapValue(t *testing.T) {
	f := newFakeTraps(t)
	f.new(0, "acme/checkout-api")
	out, stderr := mustRun(t, 0, "trap", "value", "--state", f.state, "acme/checkout-api")
	if key := f.key("acme/checkout-api"); out != key.Value() || stderr != "" || strings.ContainsAny(out, "\n ") {
		t.Errorf("value = %q, stderr %q", out, stderr)
	}
	// The value is an address of the listener, and nothing a provider of
	// anything would take for a key of its own.
	if !regexp.MustCompile(`^http://ci:[0-9a-f]{32}@127\.0\.0\.1:\d+/hooks/deploy$`).MatchString(out) {
		t.Errorf("value = %q", out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"acme/admin-portal"}, `no trap key has been made for acme/admin-portal; "mad-act trap new acme/admin-portal" makes one`},
		{nil, "trap value prints the key of one project"},
		{[]string{"acme/checkout-api", "acme/admin-portal"}, "trap value prints the key of one project"},
	} {
		out, stderr := mustRun(t, 2, append([]string{"trap", "value", "--state", f.state}, c.args...)...)
		if out != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("trap value %v: stdout %q, stderr %q", c.args, out, stderr)
		}
	}
}

// The whole round: keys are made, a person puts one in the builds, nothing
// happens, and then somebody uses it.
func TestTrapCheckTellsWhenAKeyWasUsed(t *testing.T) {
	f := newFakeTraps(t)
	f.new(0, "acme/checkout-api", "acme/admin-portal", "acme/mobile-backend")
	f.arm("acme/checkout-api", true, true)
	f.arm("acme/admin-portal", true, false)
	f.arm("acme/mobile-backend", false, true)

	// Nobody has used a key.
	out, _ := f.run(0, "check", "--hits", f.hits)
	for _, want := range []string{
		"Trap keys: 3 keys, as of ",
		"Read 3 projects (acme/checkout-api, acme/admin-portal, acme/mobile-backend) on GitHub, each as\n  its main branch is now, in ",
		"Read the listener's record from " + f.hits + ": it holds no request that carried a\n  password shaped like a key's.",
		"  No key was used.\n  1 key is armed, 2 keys are not in a build, and cannot tell anything.",
		"NOT ARMED acme/admin-portal, DEPLOY_WEBHOOK_URL\n          No build job is handed it: no workflow file on the main branch names\n            secrets.DEPLOY_WEBHOOK_URL\n",
		"NOT ARMED acme/mobile-backend, DEPLOY_WEBHOOK_URL\n          GitHub holds no secret named DEPLOY_WEBHOOK_URL for the project, so the builds get\n            an empty value\n",
		"ARMED     acme/checkout-api, DEPLOY_WEBHOOK_URL\n          Stored as a secret of the repository since 2026-01-10, and handed to 3 build jobs.\n",
		"- A thief who never tries the key.",
	} {
		if !says(out, want) {
			t.Errorf("the check lacks %q", want)
		}
	}
	if says(out, "USED") || says(out, "What to do") {
		t.Error("the check speaks of a used key")
	}
	if t.Failed() {
		t.Log(out)
	}
	f.noKeyIn("the check", out)

	// Somebody uses the key of checkout-api, twice, and a stranger sends a
	// password of the same shape.
	key := f.key("acme/checkout-api")
	f.use(key, "curl/8.5.0")
	f.use(key, "python-requests/2.32")
	f.use(trap.Key{Token: strings.Repeat("9", 32), Address: key.Address}, "scanner")

	out, _ = f.run(1, "check", "--hits", f.hits)
	for _, want := range []string{
		"Read the listener's record from " + f.hits + ": 3 requests that carried a password\n  shaped like a key's, 1 of them with a password that is no key of these.",
		"  1 key was USED: a request that carried it reached the listener.\n  2 keys are not in a build, and cannot tell anything.",
		"USED      acme/checkout-api, DEPLOY_WEBHOOK_URL\n          2 requests carried this key, the first on ",
		" GET /hooks/deploy from 127.0.0.1 (curl/8.5.0)\n",
		" GET /hooks/deploy from 127.0.0.1 (python-requests/2.32)\n",
		"Something read the secrets of a build of this project and tried this one. The key is\n            handed to: ci.yml, job test; ci.yml, job deploy; ci.yml, job notify.",
		"Those jobs also hold, most powerful first: AWS_DEPLOY_KEY (cloud account), NPM_TOKEN\n            (publishes packages or images), STRIPE_API_KEY (payments), SLACK_WEBHOOK (chat or\n            notification). Whoever took the key took those too.",
		"- Replace those secrets, in that order. How: mad-act guide AWS_DEPLOY_KEY NPM_TOKEN\n              STRIPE_API_KEY SLACK_WEBHOOK",
		`"mad-act scan acme/checkout-api" checks them`,
		"- Then give the project a new key: mad-act trap new --state " + f.state,
		"--replace acme/checkout-api",
	} {
		if !says(out, want) {
			t.Errorf("the check lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
	f.noKeyIn("the check", out)

	// The used key comes first, and the check as JSON holds no key either.
	out, _ = f.run(1, "check", "--json", "--hits", f.hits)
	var got struct {
		Keys []struct {
			Project  string `json:"project"`
			State    string `json:"state"`
			Requests []struct {
				From  string `json:"from"`
				Agent string `json:"user_agent"`
			} `json:"requests_with_the_key"`
			Beside []string `json:"other_secrets_of_those_jobs"`
		} `json:"keys"`
		Requests  int `json:"requests_in_the_record"`
		Strangers int `json:"requests_with_no_key_of_these"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if len(got.Keys) != 3 || got.Keys[0].Project != "acme/checkout-api" || got.Keys[0].State != "USED" || len(got.Keys[0].Requests) != 2 ||
		got.Keys[0].Requests[1].Agent != "python-requests/2.32" || len(got.Keys[0].Beside) != 4 || got.Keys[1].State != "NOT ARMED" ||
		got.Requests != 3 || got.Strangers != 1 {
		t.Errorf("check = %+v", got)
	}
	f.noKeyIn("the check as JSON", out)

	// A new key takes the place of the used one. A request with the old
	// one still counts, and the new one stands by itself.
	f.run(0, "new", "--replace", "acme/checkout-api")
	out, _ = f.run(1, "check", "--hits", f.hits)
	if !regexp.MustCompile(`USED      acme/checkout-api, DEPLOY_WEBHOOK_URL \(the key made on \d{4}-\d\d-\d\d and retired on\s+\d{4}-\d\d-\d\d\)`).MatchString(out) ||
		!says(out, "ARMED     acme/checkout-api, DEPLOY_WEBHOOK_URL\n") ||
		!says(out, "while it held this key") {
		t.Errorf("after the key was replaced:\n%s", out)
	}
}

// Checking reads GitHub and the record, and changes neither.
func TestTrapCheckOnlyReads(t *testing.T) {
	f := newFakeTraps(t)
	f.new(0, "acme/checkout-api", "acme/admin-portal")
	f.arm("acme/checkout-api", true, true)
	f.use(f.key("acme/checkout-api"), "curl/8.5.0")
	record, _ := os.ReadFile(f.hits)
	keys, _ := os.ReadFile(filepath.Join(f.state, "traps.json"))

	f.run(1, "check", "--hits", f.hits)
	f.run(1, "check", "--json", "--hits", f.hits)

	f.g.mu.Lock()
	written, requests := f.g.written, len(f.g.requests)
	f.g.mu.Unlock()
	if written != 0 || requests == 0 {
		t.Errorf("%d of %d requests were not reads", written, requests)
	}
	for _, part := range []string{"/actions/runs", "/logs", "/issues", "/public-key", "/orgs/"} {
		if found := f.g.asked(part); len(found) > 0 {
			t.Errorf("trap check asked for %v", found)
		}
	}
	if after, _ := os.ReadFile(f.hits); string(after) != string(record) {
		t.Error("the check changed the listener's record")
	}
	if after, _ := os.ReadFile(filepath.Join(f.state, "traps.json")); string(after) != string(keys) {
		t.Error("the check changed the keys")
	}
}

// From another computer the record is read from the listener itself, with
// the reading password of the environment.
func TestTrapCheckReadsTheRecordFromTheListener(t *testing.T) {
	f := newFakeTraps(t)
	f.new(0, "acme/checkout-api")
	f.arm("acme/checkout-api", true, true)
	f.use(f.key("acme/checkout-api"), "curl/8.5.0")

	t.Setenv(readTokenName, readToken)
	out, _ := f.run(1, "check")
	if !says(out, "Read the listener's record from the listener at "+f.listener.URL+": 1 request that carried") ||
		!says(out, "USED      acme/checkout-api") {
		t.Errorf("check:\n%s", out)
	}
	if says(out, readToken) {
		t.Error("the check shows the reading password")
	}

	// A record that was not read is never read as "no key was used".
	t.Setenv(readTokenName, "not-the-reading-password-at-all")
	out, _ = f.run(2, "check")
	for _, want := range []string{
		"THE LISTENER'S RECORD WAS NOT READ: the listener at " + f.listener.URL + " did not take the reading password in",
		"So this check does not say whether a key was used.",
		"  Whether a key was used is not known.\n  1 key is armed.",
		"ARMED     acme/checkout-api",
	} {
		if !says(out, want) {
			t.Errorf("the check lacks %q:\n%s", want, out)
		}
	}
	if says(out, "No key was used") || says(out, "USED      ") {
		t.Errorf("the check speaks of use it did not read:\n%s", out)
	}

	t.Setenv(readTokenName, "")
	out, _ = f.run(2, "check")
	if !says(out, "THE LISTENER'S RECORD WAS NOT READ: no record was named: give --hits FILE, or put the listener's\n  reading password in MAD_ACT_TRAP_READ_TOKEN.") {
		t.Errorf("check:\n%s", out)
	}
	out, _ = f.run(2, "check", "--hits", filepath.Join(f.state, "no-such-file"))
	if !says(out, "THE LISTENER'S RECORD WAS NOT READ: ") || !says(out, "no-such-file") {
		t.Errorf("check:\n%s", out)
	}
	os.WriteFile(f.hits, []byte("not a record\n"), 0o600)
	out, _ = f.run(2, "check", "--hits", f.hits)
	if !says(out, "line 1 is not a request of a listener's record") {
		t.Errorf("check:\n%s", out)
	}
	// A record that had no room may lack the request that matters.
	os.WriteFile(f.hits, []byte(`{"record_full":true,"at":"2026-01-12T09:53:01Z"}`+"\n"), 0o600)
	out, _ = f.run(2, "check", "--hits", f.hits)
	if !says(out, "THE RECORD WAS FULL: it holds requests for 5000 passwords and took no more") {
		t.Errorf("check:\n%s", out)
	}
}

func TestTrapCheckSaysWhatItCouldNotRead(t *testing.T) {
	t.Run("no token", func(t *testing.T) {
		f := newFakeTraps(t)
		f.new(0, "acme/checkout-api")
		f.arm("acme/checkout-api", true, true)
		f.g.anonymous = true
		t.Setenv("MAD_ACT_GITHUB_TOKEN", "")
		out, _ := f.run(0, "check", "--hits", f.hits)
		if !says(out, "For 1 key it is not known.") ||
			!says(out, "UNKNOWN   acme/checkout-api, DEPLOY_WEBHOOK_URL\n          Whether GitHub holds the secret is not known: no token was given\n          Handed to 3 build jobs.") {
			t.Errorf("check:\n%s", out)
		}
	})

	// GitHub does not answer, and a key was used: the use is reported.
	t.Run("github", func(t *testing.T) {
		f := newFakeTraps(t)
		f.new(0, "acme/checkout-api")
		f.use(f.key("acme/checkout-api"), "curl/8.5.0")
		f.g.limited = true
		out, stderr := f.run(1, "check", "--hits", f.hits)
		if !strings.Contains(stderr, "the projects could not be read") || !says(out, "USED      acme/checkout-api") ||
			!says(out, "1 request carried this key") {
			t.Errorf("stderr %q\n%s", stderr, out)
		}
	})

	t.Run("one project", func(t *testing.T) {
		f := newFakeTraps(t)
		f.new(0, "acme/checkout-api", "acme/near-miss")
		f.arm("acme/checkout-api", true, true)
		f.g.repo("near-miss").broken = true
		out, _ := f.run(2, "check", "--hits", f.hits)
		if !says(out, "UNKNOWN   acme/near-miss, DEPLOY_WEBHOOK_URL\n          The project could not be read: ") ||
			!says(out, "ARMED     acme/checkout-api") {
			t.Errorf("check:\n%s", out)
		}
	})

	t.Run("no keys", func(t *testing.T) {
		f := newFakeTraps(t)
		out, _ := f.run(0, "check")
		if !says(out, "Trap keys: 0 keys") || !says(out, `No trap key has been made. "mad-act trap new --state `+f.state+` OWNER" makes one`) {
			t.Errorf("check:\n%s", out)
		}
		f.g.mu.Lock()
		defer f.g.mu.Unlock()
		if len(f.g.requests) != 0 {
			t.Errorf("with no keys, GitHub was asked: %v", f.g.requests)
		}
	})
}

func TestTrapRefusesWhatItCannotRun(t *testing.T) {
	state := filepath.Join(t.TempDir(), "traps")
	cases := []struct {
		args []string
		want string
	}{
		{nil, "mad-act trap puts a trap key in the builds"},
		{[]string{"plant"}, `trap does not know "plant": it is followed by new, value, check or listen`},
		{[]string{"new"}, "trap new needs an organisation, a user or a project to make keys for"},
		{[]string{"new", "acme"}, "trap new needs the address of your listener the first time"},
		{[]string{"new", "--listener", "http://traps.example.com", "acme"}, "must start with https://"},
		{[]string{"new", "--listener", "https://me:pw@traps.example.com", "acme"}, "must not hold a user name or a password"},
		{[]string{"new", "--listener", "https://traps.example.com", "--name", "GITHUB_TOKEN", "acme"}, "build tools read by themselves"},
		{[]string{"new", "--listener", "https://traps.example.com", "--name", "AWS_SECRET_ACCESS_KEY", "acme"}, "build tools read by themselves"},
		{[]string{"new", "--listener", "https://traps.example.com", "--name", "my-key", "acme"}, "not a name a secret can have"},
		{[]string{"new", "--listener", "https://traps.example.com", "acme/a/b"}, `"acme/a/b" is not an organisation or user`},
		{[]string{"check", "acme"}, "trap check takes no project"},
		{[]string{"listen", "acme"}, "trap listen takes no project"},
		{[]string{"listen", "--visitor-header", "X Forwarded"}, "--visitor-header takes the name of a request header"},
	}
	for _, c := range cases {
		args := []string{"trap"}
		if len(c.args) > 0 {
			args = append(args, c.args[0], "--state", state)
			args = append(args, c.args[1:]...)
		}
		if len(c.args) > 0 && c.args[0] == "listen" || len(c.args) > 0 && c.args[0] == "plant" {
			args = append([]string{"trap"}, c.args...)
		}
		out, stderr := mustRun(t, 2, args...)
		if out != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("trap %v: stdout %q, stderr %q, want %q", c.args, out, stderr, c.want)
		}
	}
	// Nothing was kept by a command that was refused.
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("a refused command left %s: %v", state, err)
	}

	t.Setenv(readTokenName, "short")
	if _, stderr := mustRun(t, 2, "trap", "listen", "--addr", "127.0.0.1:0"); !strings.Contains(stderr, "is shorter than 24 characters") || strings.Contains(stderr, "short ") {
		t.Errorf("stderr = %q", stderr)
	}
	if out, _ := mustRun(t, 0, "trap", "--help"); !says(out, "mad-act trap new [options] owner ...") {
		t.Errorf("help:\n%s", out)
	}
}

// The listener starts, turns a request away, writes it down, and stops.
func TestTrapListenStartsAnswersAndStops(t *testing.T) {
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	hits := filepath.Join(t.TempDir(), "hits.jsonl")
	t.Setenv(readTokenName, "")
	var out, errs lockedBuffer
	ended := make(chan int, 1)
	go func() { ended <- trapListen(stop, []string{"--addr", "127.0.0.1:0", "--hits", hits}, &out, &errs) }()

	printed := regexp.MustCompile(`(?m)^The listener is at (http://\S+/)\. It turns every request away`)
	at := ""
	for end := time.Now().Add(10 * time.Second); at == ""; time.Sleep(10 * time.Millisecond) {
		if m := printed.FindStringSubmatch(out.String()); m != nil {
			at = m[1]
			break
		}
		select {
		case status := <-ended:
			t.Fatalf("the listener ended with status %d before it printed its address\nstderr: %s", status, errs.String())
		default:
		}
		if time.Now().After(end) {
			t.Fatalf("the listener did not print its address\nstdout: %s\nstderr: %s", out.String(), errs.String())
		}
	}

	key := trap.Key{Token: strings.Repeat("ab", 16), Address: at + "v2/"}
	resp, err := http.Get(key.Value())
	if err != nil {
		t.Fatalf("the address the listener printed, %s, does not answer: %v", at, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d", resp.StatusCode)
	}

	cancel()
	select {
	case status := <-ended:
		if status != 0 {
			t.Errorf("stopped, the listener ended with status %d\nstderr: %s", status, errs.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the listener did not end when it was stopped")
	}

	file, err := os.Open(hits)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	record, err := trap.ReadHits(file)
	if err != nil || len(trap.Carrying(key, record)) != 1 {
		t.Errorf("record = %+v, %v", record, err)
	}
	if !strings.Contains(out.String(), "The record is kept in "+hits) || !strings.Contains(errs.String(), "a request carried a password with the shape of a trap key's: GET /v2/ from 127.0.0.1") ||
		strings.Contains(out.String()+errs.String(), key.Token) {
		t.Errorf("stdout: %s\nstderr: %s", out.String(), errs.String())
	}
}

// The scan and the drill work as before in a project that holds a trap
// key. They do not know it from a real secret, and list it with the least
// powerful ones.
func TestScanAndDrillTreatATrapKeyLikeAnySecret(t *testing.T) {
	f := newFakeTraps(t)
	f.new(0, "acme/checkout-api")
	f.arm("acme/checkout-api", true, true)

	got := f.g.drilled(t, 0, "fast-cache", "acme/checkout-api")
	if states := got.states(); states["checkout-api"] != "EXPOSED" {
		t.Fatalf("drill = %+v", got)
	}
	var names []string
	for _, s := range got.Secrets {
		names = append(names, s.Name)
	}
	if strings.Join(names, " ") != "AWS_DEPLOY_KEY NPM_TOKEN STRIPE_API_KEY DEPLOY_WEBHOOK_URL" {
		t.Errorf("secrets in reach = %v", names)
	}

	out, _ := f.g.scan(t, 1, "acme/checkout-api")
	if !strings.Contains(out, "CONFIRMED") || !strings.Contains(out, "checkout-api") {
		t.Errorf("scan:\n%s", out)
	}
	f.noKeyIn("the scan", out)
}
