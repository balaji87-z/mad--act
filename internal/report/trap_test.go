package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/scan"
	"github.com/balaji87-z/mad-act/internal/trap"
)

var trapAt = *moment("2026-01-16T12:00:00Z")

func trapPlanText(plan TrapPlan) string {
	var out bytes.Buffer
	TrapPlanText(&out, plan)
	return out.String()
}

func trapCheckText(c TrapCheck) string {
	var out bytes.Buffer
	TrapCheckText(&out, c)
	return out.String()
}

// flat puts a report on one line, so that a test does not depend on where
// its lines break.
func flat(text string) string { return strings.Join(strings.Fields(text), " ") }

func lacking(t *testing.T, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(flat(text), flat(want)) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}

func ciWorkflow(jobs ...trap.Job) []trap.Workflow {
	return []trap.Workflow{{Path: ".github/workflows/ci.yml", Jobs: jobs}}
}

// Where the projects keep their keys under different names, the steps are
// spelled out for each.
func TestTrapPlanSpellsOutTheSteps(t *testing.T) {
	plan := TrapPlan{AsOf: trapAt, Listener: "https://traps.example.com/v2/", State: " --state keys", Projects: []trap.Planned{
		{Project: "acme/shop", Outcome: trap.Made, Name: "DEPLOY_WEBHOOK_URL", Made: trapAt,
			Workflows: ciWorkflow(trap.Job{Job: "test", Installs: true}, trap.Job{Job: "release", HandsOver: "acme/shared/.github/workflows/release.yml@main"}),
			Unchecked: "no token was given"},
		{Project: "acme/billing", Outcome: trap.Replaced, Name: "BUILD_CACHE_URL", Made: trapAt, Workflows: ciWorkflow(trap.Job{Job: "build"})},
		{Project: "acme/site", Outcome: trap.HasOne, Name: "DEPLOY_WEBHOOK_URL", Made: trapAt.Add(-48 * time.Hour)},
		{Project: "acme/api", Outcome: trap.Taken, Name: "DEPLOY_WEBHOOK_URL", Why: "a workflow file already names secrets.DEPLOY_WEBHOOK_URL"},
		{Project: "acme/docs", Outcome: trap.NoBuild},
	}}
	text := trapPlanText(plan)
	lacking(t, text,
		"Trap keys: 2 keys made, as of 2026-01-16 at 12:00 UTC.",
		"It opens nothing: the address is your own listener, traps.example.com, which turns every request away and writes it down.",
		"Nothing was stored or changed on GitHub.",
		"MADE acme/shop 1. Store the key as the secret DEPLOY_WEBHOOK_URL. The value goes from one command into the other and is not shown: mad-act trap value --state keys acme/shop | gh secret set DEPLOY_WEBHOOK_URL --repo acme/shop",
		"env: DEPLOY_WEBHOOK_URL: ${{ secrets.DEPLOY_WEBHOOK_URL }} - .github/workflows/ci.yml (job test installs packages) Job release hands over to another workflow, which these lines do not reach.",
		`Note: whether GitHub already holds a secret named DEPLOY_WEBHOOK_URL could not be checked (no token was given), and step 1 would overwrite it. "gh secret list --repo acme/shop" shows the names.`,
		"REPLACED acme/billing The key the project had is retired. A request with it still counts, and step 1 puts the new one in its place. Where the workflow files hand the secret to the builds already, step 2 is done.",
		"gh secret set BUILD_CACHE_URL --repo acme/billing",
		"env: BUILD_CACHE_URL: ${{ secrets.BUILD_CACHE_URL }} - .github/workflows/ci.yml TAKEN",
		"TAKEN acme/api: a workflow file already names secrets.DEPLOY_WEBHOOK_URL. No key was made; --name chooses another name.",
		"HAS ONE acme/site: DEPLOY_WEBHOOK_URL, made on 2026-01-14. --replace makes a new key.",
		"NO BUILD 1 project has no GitHub Actions workflow with a job of its own, so there is no build to put a key in: acme/docs.",
		`After the steps, "mad-act trap check --state keys" says whether each key is in the builds, and whether one was used.`,
	)
	if strings.Contains(text, "Two steps put a key") {
		t.Error("the steps are said once for keys under two names")
	}

	// Nothing made: nothing is said of steps.
	text = trapPlanText(TrapPlan{AsOf: trapAt, Listener: "https://traps.example.com/v2/", Projects: []trap.Planned{{Project: "acme/docs", Outcome: trap.NoBuild}}})
	if !strings.Contains(text, "Trap keys: 0 keys made") || strings.Contains(text, "After the steps") || strings.Contains(text, "Two steps") {
		t.Errorf("nothing made:\n%s", text)
	}
}

func usedKey(project string, hits int) trap.Finding {
	f := trap.Finding{Project: project, Name: "DEPLOY_WEBHOOK_URL", Made: trapAt.Add(-72 * time.Hour), State: trap.Used}
	for i := 0; i < hits; i++ {
		f.Hits = append(f.Hits, trap.Hit{At: trapAt.Add(time.Duration(i) * time.Hour), From: "203.0.113.9", Method: "GET", Path: "/v2/", Agent: "curl/8.5.0"})
	}
	return f
}

// The used keys come first, then the ones that tell nothing, and a retired
// key is listed only when it was used.
func TestTrapCheckPutsTheUsedKeysFirst(t *testing.T) {
	retired := trapAt.Add(-24 * time.Hour)
	old := usedKey("acme/old", 1)
	old.Retired = &retired
	c := NewTrapCheck(trapAt, []trap.Finding{
		{Project: "acme/armed", Name: "X_URL", State: trap.Armed, Holders: []string{"ci.yml, job build"}, Gaps: []string{"ci.yml, job lint"},
			Stored: []trap.Stored{{Where: "organisation", Changed: trapAt.Add(-48 * time.Hour)}}},
		{Project: "acme/unknown", Name: "X_URL", State: trap.Unknown, Why: []string{"whether GitHub holds the secret is not known: no token was given"}, Holders: []string{"ci.yml, job build"}},
		{Project: "acme/gone", Name: "X_URL", State: trap.NotArmed, Retired: &retired},
		{Project: "acme/bare", Name: "X_URL", State: trap.NotArmed, Why: []string{"no build job is handed it"}, Gaps: []string{"ci.yml, job build"}},
		usedKey("acme/used", 2),
		old,
	})
	var order []string
	for _, f := range c.Keys {
		order = append(order, f.Project)
	}
	if got := strings.Join(order, " "); got != "acme/old acme/used acme/bare acme/unknown acme/armed" || c.Retired != 1 || c.Used() != 2 {
		t.Errorf("order = %s, %d retired, %d used", got, c.Retired, c.Used())
	}
	c.Record, c.Requests, c.Strangers = "hits.jsonl", 5, 2
	text := trapCheckText(c)
	lacking(t, text,
		"Trap keys: 5 keys, as of 2026-01-16 at 12:00 UTC.",
		"Read the listener's record from hits.jsonl: 5 requests that carried a password shaped like a key's, 2 of them with a password that is no key of these.",
		"2 keys were USED: a request that carried it reached the listener. 1 key is armed, 1 key is not in a build, and cannot tell anything, for 1 key it is not known.",
		"USED acme/old, DEPLOY_WEBHOOK_URL (the key made on 2026-01-13 and retired on 2026-01-15) 1 request carried this key, on 2026-01-16 at 12:00 UTC: 2026-01-16 at 12:00 UTC GET /v2/ from 203.0.113.9 (curl/8.5.0)",
		"USED acme/used, DEPLOY_WEBHOOK_URL 2 requests carried this key, the first on 2026-01-16 at 12:00 UTC and the last on 2026-01-16 at 13:00 UTC:",
		"NOT ARMED acme/bare, X_URL No build job is handed it UNKNOWN",
		"UNKNOWN acme/unknown, X_URL Whether GitHub holds the secret is not known: no token was given Handed to 1 build job.",
		"ARMED acme/armed, X_URL Stored as a secret of the organisation since 2026-01-14, and handed to 1 build job. Not handed to 1 job that installs packages: ci.yml, job lint.",
		"1 older key is retired and not listed: no request carried it.",
	)
}

// What went with a used key, and what to do about it.
func TestTrapCheckSaysWhatWentWithAUsedKey(t *testing.T) {
	named := usedKey("acme/shop", 1)
	named.Holders = []string{"ci.yml, job test", "ci.yml, job deploy"}
	named.Beside = []string{"SLACK_WEBHOOK", "DATABASE_URL", "AWS_DEPLOY_KEY", "NPM_TOKEN"}
	handed := usedKey("acme/release", 1)
	handed.Holders, handed.AllSecrets = []string{"release.yml, job publish"}, true
	alone := usedKey("acme/lint", 1)
	alone.Holders = []string{"lint.yml, job lint"}
	nowhere := usedKey("acme/nowhere", 1)

	c := NewTrapCheck(trapAt, []trap.Finding{named, handed, alone, nowhere})
	c.Record, c.Requests, c.State = "hits.jsonl", 4, " --state keys"
	text := trapCheckText(c)
	lacking(t, text,
		"4 keys were USED",
		"Something read the secrets of a build of this project and tried this one. The key is handed to: ci.yml, job test; ci.yml, job deploy.",
		"Those jobs also hold, most powerful first: AWS_DEPLOY_KEY (cloud account), NPM_TOKEN (publishes packages or images), DATABASE_URL (database), SLACK_WEBHOOK (chat or notification). Whoever took the key took those too.",
		"- Replace those secrets, in that order. How: mad-act guide AWS_DEPLOY_KEY NPM_TOKEN DATABASE_URL SLACK_WEBHOOK",
		`- Find what read them: the builds of the project before 2026-01-16 at 12:00 UTC, and what they installed and ran. "mad-act scan acme/shop" checks them against the attacks that are known.`,
		"- Then give the project a new key: mad-act trap new --state keys --replace acme/shop",
		`It is a false alarm only if someone who was shown the key used it: "mad-act trap value" prints it, and the folder the keys are kept in holds it.`,
		"A job that holds it is handed every secret the repository can use. Whoever took the key took those too.",
		`- Replace every secret of the project, the most powerful first. "gh secret list --repo acme/release" names them, and "mad-act guide NAME" says how to replace one.`,
		"The key is handed to: lint.yml, job lint. Those jobs name no other secret.",
		"No build job on the main branch is handed this key now. If none ever was, it was not taken from a build: whoever used it was shown it, or read the folder the keys are kept in.",
	)

	// Many requests: the first few are shown, and the record's limit said.
	busy := usedKey("acme/busy", trap.PerKey)
	text = trapCheckText(NewTrapCheck(trapAt, []trap.Finding{busy}))
	lacking(t, text, "20 requests carried this key", "and 15 more", "The listener keeps the first 20 requests with one key. There may have been more.")
	if n := strings.Count(text, "GET /v2/ from 203.0.113.9"); n != 5 {
		t.Errorf("%d requests are shown, want 5", n)
	}
}

// A record that was not read, or that had no room, never reads as "no key
// was used".
func TestTrapCheckSaysWhenItCannotTellWhetherAKeyWasUsed(t *testing.T) {
	armed := trap.Finding{Project: "acme/shop", Name: "X_URL", State: trap.Armed, Holders: []string{"ci.yml, job build"}}

	c := NewTrapCheck(trapAt, []trap.Finding{armed})
	c.Unread = "the listener at https://traps.example.com did not answer"
	text := trapCheckText(c)
	lacking(t, text,
		"THE LISTENER'S RECORD WAS NOT READ: the listener at https://traps.example.com did not answer. So this check does not say whether a key was used.",
		"Whether a key was used is not known. 1 key is armed.")
	if strings.Contains(text, "No key was used") {
		t.Errorf("unread:\n%s", text)
	}

	c = NewTrapCheck(trapAt, []trap.Finding{armed})
	c.Record, c.Full, c.Requests, c.Strangers = "hits.jsonl", true, 7, 7
	text = trapCheckText(c)
	lacking(t, text,
		"7 requests that carried a password shaped like a key's, none of them a key of these.",
		"THE RECORD WAS FULL: it holds requests for 5000 passwords and took no more, so a request with a key may be missing from it. Start the listener with an empty record.",
		"No key was used.")

	c = NewTrapCheck(trapAt, []trap.Finding{armed})
	c.Record = "hits.jsonl"
	c.Scan = &scan.Summary{Targets: []string{"acme/shop", "acme/gone"}, Projects: 1, Requests: 4, Failed: []scan.Failure{{Project: "acme/gone", Reason: "not found"}}}
	text = trapCheckText(c)
	lacking(t, text,
		"Read 1 project (acme/shop, acme/gone) on GitHub, as its main branch is now, in 4 requests to GitHub.",
		"COULD NOT BE READ: acme/gone (not found)",
		"Read the listener's record from hits.jsonl: it holds no request that carried a password shaped like a key's.",
		"- acme/gone, which could not be read: not found.",
		"- A thief who never tries the key. A trap key is an address, and it tells only when somebody, or a thief's tool, sends a request to it.",
	)
}

// Neither report can show a key: what they are made from holds none.
func TestTrapReportsHoldNoKey(t *testing.T) {
	var out bytes.Buffer
	if err := TrapPlanJSON(&out, TrapPlan{AsOf: trapAt, Listener: "https://traps.example.com/v2/", Projects: []trap.Planned{{Project: "acme/shop", Outcome: trap.Made, Name: "X_URL", Made: trapAt}}}); err != nil {
		t.Fatal(err)
	}
	if err := TrapCheckJSON(&out, NewTrapCheck(trapAt, []trap.Finding{usedKey("acme/shop", 1)})); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, field := range []string{`"key"`, `"token"`, `"value"`, `"key_sha256": "",`} {
		if strings.Contains(text, field) {
			t.Errorf("the reports as JSON hold %s:\n%s", field, text)
		}
	}
	for _, want := range []string{`"outcome": "MADE"`, `"state": "USED"`, `"requests_with_the_key": [`, `"keys": [`, `"projects": [`} {
		if !strings.Contains(text, want) {
			t.Errorf("the reports as JSON lack %s:\n%s", want, text)
		}
	}
	// An empty check is a list, and not null.
	out.Reset()
	if err := TrapCheckJSON(&out, NewTrapCheck(trapAt, nil)); err != nil || !strings.Contains(out.String(), `"keys": []`) {
		t.Errorf("empty check: %v\n%s", err, out.String())
	}
}
