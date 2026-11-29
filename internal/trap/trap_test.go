package trap

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/secrets"
)

var made = time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)

// bytesOf stands in for random bytes, so that a test knows the key.
func bytesOf(b byte) *bytes.Reader { return bytes.NewReader(bytes.Repeat([]byte{b}, 16)) }

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "traps"))
	if err != nil {
		t.Fatal(err)
	}
	s.Listener = "https://traps.example.com/hooks/deploy"
	return s
}

// A trap key is an address with a made-up password. It is not shaped like
// the key of a cloud or of any other service.
func TestAKeyIsAnAddressAndNotACredential(t *testing.T) {
	s := newStore(t)
	key, err := s.Make("acme/checkout-api", "deploy_webhook_url", made, bytesOf(0xab))
	if err != nil {
		t.Fatal(err)
	}
	if key.Value() != "https://ci:abababababababababababababababab@traps.example.com/hooks/deploy" {
		t.Errorf("value = %s", key.Value())
	}
	if key.Name != "DEPLOY_WEBHOOK_URL" || !IsToken(key.Token) || !key.Made.Equal(made) {
		t.Errorf("key = %+v", key)
	}
	u, err := url.Parse(key.Value())
	if err != nil || u.Scheme != "https" || u.Host != "traps.example.com" {
		t.Fatalf("the value is not an address of the listener: %v, %v", u, err)
	}
	// The beginnings by which the keys of well-known services are told.
	for _, shape := range []string{"AKIA", "ASIA", "ghp_", "gho_", "ghs_", "github_pat_", "npm_", "sk_live_", "xoxb-", "xoxp-", "AIza", "-----BEGIN"} {
		if strings.Contains(key.Value(), shape) || strings.HasPrefix(key.Token, shape) {
			t.Errorf("the key holds %q, the shape of a real credential", shape)
		}
	}

	// A secret scanner that tests what it finds looks for addresses that
	// carry a password, and this is one. The pattern is the one TruffleHog
	// uses (pkg/detectors/uri/uri.go).
	scanner := regexp.MustCompile(`\bhttps?:\/\/[\w!#$%&()*+,\-./;<=>?@[\\\]^_{|}~]{0,50}:([\w!#$%&()*+,\-./:;<=>?[\\\]^_{|}~]{3,50})@[a-zA-Z0-9.-]+(?:\.[a-zA-Z]{2,})?(?::\d{1,5})?[\w/]+\b`)
	if m := scanner.FindStringSubmatch("DEPLOY_WEBHOOK_URL=" + key.Value() + "\n"); m == nil || m[1] != key.Token {
		t.Errorf("a scanner for addresses with passwords does not find the key in %s: %v", key.Value(), m)
	}

	// Two keys from different bytes differ, and a key made without random
	// bytes is no key.
	other, _ := s.Make("acme/admin-portal", DefaultName, made, bytesOf(0xcd))
	if other.Token == key.Token {
		t.Error("two keys are the same")
	}
	if _, err := s.Make("acme/x", DefaultName, made, bytes.NewReader([]byte{1, 2, 3})); err == nil {
		t.Error("a key was made from three bytes")
	}
	if _, err := (&Store{}).Make("acme/x", DefaultName, made, bytesOf(1)); err == nil {
		t.Error("a key was made without a listener to point at")
	}
}

// What a listener writes down is the SHA-256 of the password, from which
// the key cannot be had back.
func TestTheMarkIsNotTheKey(t *testing.T) {
	key := Key{Token: strings.Repeat("ab", 16)}
	if mark := key.Mark(); len(mark) != 64 || strings.Contains(mark, key.Token) || mark != MarkOf(key.Token) || mark == MarkOf(strings.Repeat("ac", 16)) {
		t.Errorf("mark = %s", mark)
	}
	for password, want := range map[string]bool{
		strings.Repeat("ab", 16): true, strings.Repeat("0", 32): true,
		strings.Repeat("AB", 16): false, strings.Repeat("ab", 15): false, strings.Repeat("ab", 17): false, "hunter2": false, "": false,
		strings.Repeat("ab", 15) + "zz": false,
	} {
		if IsToken(password) != want {
			t.Errorf("IsToken(%q) = %v, want %v", password, !want, want)
		}
	}
}

func TestCheckName(t *testing.T) {
	// The commands that rank secrets take the usual name for one of the
	// least powerful kind, so a trap key never comes before a real secret.
	if kind := secrets.Classify(DefaultName); kind.Rank != secrets.RankNotification {
		t.Errorf("%s is ranked as %q", DefaultName, kind.Label)
	}
	for _, name := range []string{DefaultName, "deploy_webhook_url", "ARTIFACT_STORE_URL", "_X", "BUILD_CACHE_2", "CINEMA_URL", "NODEPOOL_URL"} {
		if err := CheckName(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Not names, and names that an honest build would use by itself.
	for name, want := range map[string]string{
		"":                       "not a name a secret can have",
		"2FAST":                  "not a name a secret can have",
		"MY-KEY":                 "not a name a secret can have",
		"MY KEY":                 "not a name a secret can have",
		"GITHUB_TOKEN":           "build tools read by themselves",
		"github_anything":        "build tools read by themselves",
		"NPM_TOKEN":              "build tools read by themselves",
		"NODE_AUTH_TOKEN":        "build tools read by themselves",
		"AWS_ACCESS_KEY_ID":      "build tools read by themselves",
		"DATABASE_URL":           "build tools read by themselves",
		"HTTPS_PROXY":            "build tools read by themselves",
		"CI":                     "build tools read by themselves",
		strings.Repeat("A", 101): "too long",
	} {
		if err := CheckName(name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckName(%q) = %v, want %q", name, err, want)
		}
	}
}

func TestCheckListener(t *testing.T) {
	for address, want := range map[string]string{
		"https://traps.example.com":            "https://traps.example.com/hooks/deploy",
		"https://traps.example.com/":           "https://traps.example.com/hooks/deploy",
		" https://traps.example.com/registry ": "https://traps.example.com/registry",
		"https://traps.example.com:8443/a/b":   "https://traps.example.com:8443/a/b",
		"http://127.0.0.1:8322":                "http://127.0.0.1:8322/hooks/deploy",
		"http://localhost:8322/x":              "http://localhost:8322/x",
		"http://[::1]:8322":                    "http://[::1]:8322/hooks/deploy",
	} {
		if got, err := CheckListener(address); err != nil || got != want {
			t.Errorf("CheckListener(%q) = %q, %v, want %q", address, got, err, want)
		}
	}
	for address, want := range map[string]string{
		"":                                    "is not an address",
		"traps.example.com":                   "is not an address",
		"http://traps.example.com":            "must start with https://",
		"ftp://traps.example.com":             "starts with https://",
		"https://me:secret@traps.example.com": "must not hold a user name or a password",
		"https://traps.example.com/?a=b":      "without a query",
		"https://traps.example.com/#x":        "without a query",
	} {
		if _, err := CheckListener(address); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckListener(%q) = %v, want %q", address, err, want)
		}
	}
}

// The keys are kept where only their owner reads them, and come back as
// they were.
func TestTheStoreIsKeptForItsOwnerOnly(t *testing.T) {
	s := newStore(t)
	if _, err := s.Make("acme/checkout-api", DefaultName, made, bytesOf(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{s.File(): 0o600, filepath.Dir(s.File()): 0o700} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s is kept with mode %o, want %o", path, got, want)
		}
	}
	again, err := Open(filepath.Dir(s.File()))
	if err != nil {
		t.Fatal(err)
	}
	if again.Listener != s.Listener || len(again.Keys) != 1 || again.Keys[0] != s.Keys[0] {
		t.Errorf("read back %+v", again)
	}
	if again.Current("ACME/Checkout-API") == nil || again.Current("acme/other") != nil {
		t.Error("the key of a project is not found by the project's name")
	}

	// A folder with no store starts an empty one, and a broken store is
	// not taken for an empty one.
	if empty, err := Open(t.TempDir()); err != nil || len(empty.Keys) != 0 {
		t.Errorf("empty folder: %+v, %v", empty, err)
	}
	os.WriteFile(s.File(), []byte("{"), 0o600)
	if _, err := Open(filepath.Dir(s.File())); err == nil {
		t.Error("a broken store was read as an empty one")
	}
}

// load reads a project made of the files given.
func load(t *testing.T, files map[string]string) *project.Project {
	t.Helper()
	root := filepath.Join(t.TempDir(), "app")
	for name, content := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const armedWorkflow = `name: CI
on: [push]
env:
  DEPLOY_WEBHOOK_URL: ${{ secrets.DEPLOY_WEBHOOK_URL }}
jobs:
  test:
    steps:
      - run: npm ci
  deploy:
    steps:
      - run: npm ci
      - run: npm run deploy
        env:
          AWS_DEPLOY_KEY: ${{ secrets.AWS_DEPLOY_KEY }}
          SLACK_WEBHOOK: ${{ secrets.SLACK_WEBHOOK }}
  notify:
    steps:
      - run: echo done
`

const bareWorkflow = `name: Release
on: [push]
jobs:
  build:
    steps:
      - run: npm ci
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
  hand-over:
    uses: acme/shared/.github/workflows/release.yml@main
    secrets: inherit
`

// What is set for the whole workflow file reaches every job of it, and a
// job that is handed every secret is handed the trap key too.
func TestSurveySaysWhichJobsAreHandedTheKey(t *testing.T) {
	p := load(t, map[string]string{".github/workflows/ci.yml": armedWorkflow, ".github/workflows/release.yml": bareWorkflow})
	got := Survey(p, "deploy_webhook_url")
	if len(got) != 2 || got[0].Path != ".github/workflows/ci.yml" || got[1].Path != ".github/workflows/release.yml" {
		t.Fatalf("survey = %+v", got)
	}
	type row struct {
		job              string
		installs, handed bool
		secrets          string
	}
	var rows []row
	for _, wf := range got {
		for _, job := range wf.Jobs {
			rows = append(rows, row{job.Job, job.Installs, job.Handed, strings.Join(job.Secrets, " ")})
		}
	}
	want := []row{
		{"test", true, true, ""},
		{"deploy", true, true, "AWS_DEPLOY_KEY SLACK_WEBHOOK"},
		{"notify", false, true, ""},
		{"build", true, false, "NPM_TOKEN"},
		{"hand-over", false, true, ""},
	}
	if len(rows) != len(want) {
		t.Fatalf("jobs = %+v", rows)
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("job %d = %+v, want %+v", i, rows[i], want[i])
		}
	}
	if over := got[1].Jobs[1]; over.HandsOver == "" || !over.AllSecrets || over.Names {
		t.Errorf("hand-over = %+v", over)
	}

	site := Site{Workflows: got}
	if !site.Builds() || !site.Names() {
		t.Errorf("builds %v, names %v", site.Builds(), site.Names())
	}
	// Surveyed for another name, no job names it, and the one that is
	// handed every secret still holds it.
	other := Site{Workflows: Survey(p, "OTHER_URL")}
	if other.Names() || !other.Workflows[1].Jobs[1].Handed || other.Workflows[0].Jobs[0].Handed {
		t.Errorf("other = %+v", other)
	}
	if (Site{}).Builds() || (Site{Workflows: []Workflow{{Jobs: []Job{{HandsOver: "x"}}}}}).Builds() {
		t.Error("a project with no job of its own has a build")
	}
}

func siteOf(t *testing.T, name string, files map[string]string) Site {
	t.Helper()
	return Site{Project: "acme/app", Workflows: Survey(load(t, files), name), StoredRead: true}
}

var storedTrap = []Stored{{Where: "repository", Changed: made}}

// A key is made for a project with a build, once, under a name that
// nothing else uses.
func TestPlanMakesAKeyWhereItIsSafeTo(t *testing.T) {
	bare := map[string]string{".github/workflows/release.yml": bareWorkflow}
	now := made.Add(48 * time.Hour)

	s := newStore(t)
	plan, err := s.Plan(siteOf(t, DefaultName, bare), DefaultName, false, made, bytesOf(1))
	if err != nil || plan.Outcome != Made || plan.Name != DefaultName || len(s.Keys) != 1 || !plan.Made.Equal(made) {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	if len(plan.Workflows) != 1 || plan.Workflows[0].Path != ".github/workflows/release.yml" || plan.Unchecked != "" {
		t.Errorf("plan = %+v", plan)
	}
	// What is planned never holds the key.
	if data, _ := json.Marshal(plan); strings.Contains(string(data), s.Keys[0].Token) {
		t.Errorf("the plan holds the key: %s", data)
	}

	// A second time, the project has one.
	plan, _ = s.Plan(siteOf(t, DefaultName, bare), DefaultName, false, now, bytesOf(2))
	if plan.Outcome != HasOne || len(s.Keys) != 1 || !plan.Made.Equal(made) {
		t.Errorf("second plan = %+v", plan)
	}

	// Replaced: the old key is retired and kept, the secret that is stored
	// under its name is expected, and the new key is another.
	site := siteOf(t, DefaultName, map[string]string{".github/workflows/ci.yml": armedWorkflow})
	site.Stored = storedTrap
	plan, err = s.Plan(site, DefaultName, true, now, bytesOf(3))
	if err != nil || plan.Outcome != Replaced || len(s.Keys) != 2 {
		t.Fatalf("replaced = %+v, %v", plan, err)
	}
	if old, cur := s.Keys[0], s.Current("acme/app"); old.Retired == nil || !old.Retired.Equal(now) || cur == nil || cur.Token == old.Token || cur.Retired != nil {
		t.Errorf("keys = %+v", s.Keys)
	}

	// No build, no key.
	for _, files := range []map[string]string{
		{"package.json": `{"name": "app"}`},
		{".github/workflows/x.yml": "jobs:\n  over:\n    uses: acme/shared/.github/workflows/x.yml@main\n"},
	} {
		s := newStore(t)
		if plan, _ := s.Plan(siteOf(t, DefaultName, files), DefaultName, false, made, bytesOf(1)); plan.Outcome != NoBuild || len(s.Keys) != 0 {
			t.Errorf("no build: %+v", plan)
		}
	}

	// The name is in use: a workflow names it, or GitHub holds a secret of
	// that name, which storing the key would overwrite.
	s = newStore(t)
	plan, _ = s.Plan(siteOf(t, "NPM_TOKEN_2", map[string]string{".github/workflows/ci.yml": strings.ReplaceAll(bareWorkflow, "NPM_TOKEN", "NPM_TOKEN_2")}), "NPM_TOKEN_2", false, made, bytesOf(1))
	if plan.Outcome != Taken || !strings.Contains(plan.Why, "a workflow file already names secrets.NPM_TOKEN_2") || len(s.Keys) != 0 {
		t.Errorf("named: %+v", plan)
	}
	site = siteOf(t, DefaultName, bare)
	site.Stored = []Stored{{Where: "organisation", Changed: made}}
	plan, _ = s.Plan(site, DefaultName, false, made, bytesOf(1))
	if plan.Outcome != Taken || !strings.Contains(plan.Why, "GitHub already holds a secret named DEPLOY_WEBHOOK_URL (organisation, last changed on 2026-01-10)") || len(s.Keys) != 0 {
		t.Errorf("stored: %+v", plan)
	}
	// A key replaced under another name needs that name to be free too.
	s = newStore(t)
	s.Make("acme/app", DefaultName, made, bytesOf(1))
	site = siteOf(t, "OTHER_URL", bare)
	site.Stored = storedTrap
	if plan, _ := s.Plan(site, "OTHER_URL", true, now, bytesOf(2)); plan.Outcome != Taken || len(s.Keys) != 1 || s.Keys[0].Retired != nil {
		t.Errorf("replaced under a taken name: %+v, keys %+v", plan, s.Keys)
	}

	// Where GitHub was not asked, the key is made and the plan says that
	// the name was not checked.
	s = newStore(t)
	site = siteOf(t, DefaultName, bare)
	site.StoredRead, site.StoredUnread = false, "no token was given"
	if plan, _ := s.Plan(site, DefaultName, false, made, bytesOf(1)); plan.Outcome != Made || plan.Unchecked != "no token was given" {
		t.Errorf("unchecked: %+v", plan)
	}
}

func TestJudge(t *testing.T) {
	key := Key{Project: "acme/app", Name: DefaultName, Token: strings.Repeat("ab", 16), Made: made}
	armed := siteOf(t, DefaultName, map[string]string{".github/workflows/ci.yml": armedWorkflow, ".github/workflows/release.yml": bareWorkflow})
	armed.Stored = storedTrap
	hit := Hit{Mark: key.Mark(), At: made.Add(time.Hour), From: "203.0.113.9", Method: "GET", Path: "/v2/"}

	f := Judge(key, &armed, nil)
	if f.State != Armed || len(f.Why) != 0 {
		t.Errorf("armed: %+v", f)
	}
	if got := strings.Join(f.Holders, "; "); got != "ci.yml, job test; ci.yml, job deploy; ci.yml, job notify; release.yml, job hand-over" {
		t.Errorf("holders = %s", got)
	}
	// The job that installs packages and is not handed the key is a gap,
	// and the other secrets of the jobs that hold it went with it.
	if strings.Join(f.Gaps, "; ") != "release.yml, job build" || strings.Join(f.Beside, " ") != "AWS_DEPLOY_KEY SLACK_WEBHOOK" || !f.AllSecrets {
		t.Errorf("gaps %v, beside %v, all %v", f.Gaps, f.Beside, f.AllSecrets)
	}

	if f := Judge(key, &armed, []Hit{hit}); f.State != Used || len(f.Hits) != 1 {
		t.Errorf("used: %+v", f)
	}

	// Stored, and no job is handed it.
	unhanded := siteOf(t, DefaultName, map[string]string{".github/workflows/ci.yml": strings.ReplaceAll(bareWorkflow, "    secrets: inherit\n", "")})
	unhanded.Stored = storedTrap
	if f := Judge(key, &unhanded, nil); f.State != NotArmed || len(f.Why) != 1 || !strings.Contains(f.Why[0], "no build job is handed it") {
		t.Errorf("not handed: %+v", f)
	}
	// Handed, and not stored: the builds get an empty value.
	unstored := armed
	unstored.Stored = nil
	if f := Judge(key, &unstored, nil); f.State != NotArmed || !strings.Contains(f.Why[0], "GitHub holds no secret named DEPLOY_WEBHOOK_URL") {
		t.Errorf("not stored: %+v", f)
	}
	// Handed, and GitHub was not asked.
	unasked := armed
	unasked.Stored, unasked.StoredRead, unasked.StoredUnread = nil, false, "no token was given"
	if f := Judge(key, &unasked, nil); f.State != Unknown || !strings.Contains(f.Why[0], "not known: no token was given") {
		t.Errorf("not asked: %+v", f)
	}
	// Neither handed nor known to be stored is not armed, whatever GitHub
	// would say.
	unhanded.Stored, unhanded.StoredRead, unhanded.StoredUnread = nil, false, "no token was given"
	if f := Judge(key, &unhanded, nil); f.State != NotArmed || len(f.Why) != 2 {
		t.Errorf("not handed, not asked: %+v", f)
	}

	if f := Judge(key, &Site{Project: "acme/app", Unread: "the repository is gone"}, nil); f.State != Unknown || !strings.Contains(f.Why[0], "the repository is gone") {
		t.Errorf("unread: %+v", f)
	}
	if f := Judge(key, nil, nil); f.State != Unknown {
		t.Errorf("no site: %+v", f)
	}

	// A retired key is not looked for in the builds, and a request with
	// it still counts.
	at := made.Add(24 * time.Hour)
	retired := key
	retired.Retired = &at
	if f := Judge(retired, &armed, nil); f.State != NotArmed || !strings.Contains(f.Why[0], "a newer key took its place on 2026-01-11") {
		t.Errorf("retired: %+v", f)
	}
	if f := Judge(retired, &armed, []Hit{hit}); f.State != Used {
		t.Errorf("retired and used: %+v", f)
	}
}

func TestStatesAndOutcomesHaveNames(t *testing.T) {
	data, err := json.Marshal(map[string]any{"state": Used, "outcome": Replaced})
	if err != nil || string(data) != `{"outcome":"REPLACED","state":"USED"}` {
		t.Errorf("%s, %v", data, err)
	}
	if NotArmed.String() != "NOT ARMED" || Taken.String() != "TAKEN" || NoBuild.String() != "NO BUILD" {
		t.Error("names")
	}
	// Every word fits the column of a report.
	wide := regexp.MustCompile(`^.{1,9}$`)
	for _, word := range []string{Used.String(), NotArmed.String(), Unknown.String(), Armed.String(), Made.String(), Replaced.String(), HasOne.String(), Taken.String(), NoBuild.String()} {
		if !wide.MatchString(word) {
			t.Errorf("%q does not fit the column", word)
		}
	}
}
