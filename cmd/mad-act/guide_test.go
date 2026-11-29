package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func lacks(t *testing.T, what, out string, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if !strings.Contains(out, fragment) {
			t.Errorf("%s lacks %q", what, fragment)
		}
	}
	if t.Failed() {
		t.Logf("%s:\n%s", what, out)
	}
}

func TestGuideForNames(t *testing.T) {
	out, _ := mustRun(t, 0, "guide", "NPM_TOKEN", "ACME_INTERNAL_THING")
	lacks(t, "the guide", out,
		"Cancel first: whoever copied the old value can use",
		"NPM_TOKEN: npm access token",
		`  1. Cancel: On npmjs.com click your picture, Access Tokens, and delete the token ("npm token`,
		"  2. New: Generate New Token, on the same page",
		`"gh secret set NPM_TOKEN --repo OWNER/PROJECT"`,
		"  4. Look: The versions of every package the token could publish",
		"  Source: https://docs.npmjs.com/revoking-access-tokens",
		"ACME_INTERNAL_THING: a secret the tool does not recognise",
		"  1. Cancel: First find out what it is for",
	)
}

func TestGuideListAndJSON(t *testing.T) {
	out, _ := mustRun(t, 0, "guide")
	lacks(t, "the list of guides", out, "  aws           AWS access key", "  npm           npm access token", "  every-secret  every secret the repository can use")

	out, _ = mustRun(t, 0, "guide", "--json", "AWS_SECRET_ACCESS_KEY")
	var named []struct {
		Name  string
		Kind  string
		Rank  int
		Guide struct{ ID, Cancel, New, Look, Source string } `json:"how_to_replace"`
	}
	if err := json.Unmarshal([]byte(out), &named); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(named) != 1 || named[0].Name != "AWS_SECRET_ACCESS_KEY" || named[0].Kind != "cloud account" || named[0].Rank != 1 ||
		named[0].Guide.ID != "aws" || !strings.Contains(named[0].Guide.Cancel, "aws iam delete-access-key") ||
		!strings.HasPrefix(named[0].Guide.Source, "https://docs.aws.amazon.com/") {
		t.Errorf("guide as JSON: %+v", named)
	}

	if _, stderr := mustRun(t, 0, "guide", "--help"); !strings.Contains(stderr, "mad-act guide says how to replace a secret") {
		t.Errorf("help: %s", stderr)
	}
}

// Without --guides a report names the command that prints the steps; with
// it the steps are at the end, once for each kind of secret.
func TestReportWithGuides(t *testing.T) {
	out, _ := mustRun(t, 1, "check", "--incident", incidents, org)
	lacks(t, "the report", out, `How to replace each one: "mad-act guide AWS_DEPLOY_KEY NPM_TOKEN`, "and --guides adds them to this")
	if strings.Contains(out, "HOW TO REPLACE") {
		t.Errorf("the report prints the guides without being asked:\n%s", out)
	}

	out, _ = mustRun(t, 1, "check", "--guides", "--incident", incidents, org)
	lacks(t, "the report with guides", out,
		"How to replace each one is at the end of this report.",
		"HOW TO REPLACE the secrets listed above. Cancel the old value where it was issued",
		`"gh secret set NAME --repo OWNER/PROJECT"`,
		"          AWS_DEPLOY_KEY: AWS access key",
		"            Cancel: In the AWS console open IAM",
		"          STRIPE_API_KEY: Stripe key",
		"          DATABASE_URL: database password",
		"What this check did not cover",
	)
	// Two release tokens of two incidents share one guide.
	if n := strings.Count(out, ": token that publishes packages"); n != 1 {
		t.Errorf("the general guide for publishing is printed %d times", n)
	}
	lacks(t, "the report with guides", out, "REGISTRY_PASSWORD, INFRA_RELEASE_TOKEN, RELEASE_TOKEN: token that publishes packages")
	// A secret that needs no replacing gets no guide.
	if strings.Contains(out, "VAULT_TOKEN: HashiCorp Vault token") {
		t.Errorf("a secret held only by jobs with install scripts off has a guide:\n%s", out)
	}
}

// A task holds the guide for each secret of its project, with the command
// that stores the new value in the place GitHub keeps the old one.
func TestTasksHoldTheGuides(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.scan0(t, "tasks", 1, "acme")
	start := strings.Index(out, "======== Task for acme/checkout-api:")
	if start < 0 {
		t.Fatalf("no task for checkout-api:\n%s", out)
	}
	task := out[start:]
	if end := strings.Index(task[10:], "======== Task for "); end > 0 {
		task = task[:end+10]
	}
	lacks(t, "the task of checkout-api", task,
		"## How to replace the secrets",
		"**`AWS_DEPLOY_KEY`: AWS access key**",
		"1. Cancel: In the AWS console open IAM",
		"3. Store: `gh secret set AWS_DEPLOY_KEY --repo acme/checkout-api` asks for the new value and stores it",
		"**`NPM_TOKEN`: npm access token**",
		"3. Store: `gh secret set NPM_TOKEN --repo acme/checkout-api` asks",
		"**`STRIPE_API_KEY`: Stripe key**",
		"3. Store: `STRIPE_API_KEY` is an organisation secret: give it the new value on the organisation's page under Settings",
		"Source: https://docs.stripe.com/keys",
	)
	if strings.Contains(task, "SLACK_WEBHOOK") || strings.Contains(task, "database password") {
		t.Errorf("the task of checkout-api holds the guide for another project's secret:\n%s", task)
	}
	lacks(t, "the tasks", out,
		"3. Store: GitHub has no `PUSH_KEY` for the project now, so there is nothing to store unless a build still needs it. The old value is still to be cancelled.")

	// The report on the incident points at the tasks.
	out, _ = g.scan0(t, "report", 1, "acme")
	lacks(t, "the incident report", out, "How to replace each kind of secret is written in the task of each project")
}

func TestScanJSONHoldsTheGuides(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.scan(t, 1, "--json", "acme")
	var run struct {
		Incidents []struct {
			Secrets []struct {
				Name     string
				Shielded bool                 `json:"install_scripts_off"`
				Guide    *struct{ ID string } `json:"how_to_replace"`
			} `json:"secrets_to_replace"`
		}
	}
	if err := json.Unmarshal([]byte(out), &run); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, in := range run.Incidents {
		for _, s := range in.Secrets {
			switch {
			case s.Shielded && s.Guide != nil:
				t.Errorf("%s needs no replacing and has guide %q", s.Name, s.Guide.ID)
			case s.Shielded:
				got[s.Name] = "none"
			case s.Guide == nil:
				t.Errorf("%s has no guide", s.Name)
			default:
				got[s.Name] = s.Guide.ID
			}
		}
	}
	for name, want := range map[string]string{"AWS_DEPLOY_KEY": "aws", "NPM_TOKEN": "npm", "PUSH_KEY": "code", "SLACK_WEBHOOK": "slack",
		"SIGNING_KEY": "signing", "VAULT_TOKEN": "none"} {
		if got[name] != want {
			t.Errorf("guide of %s is %q, want %q", name, got[name], want)
		}
	}
}
