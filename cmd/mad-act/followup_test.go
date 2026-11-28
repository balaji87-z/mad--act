package main

import (
	"os"
	"strings"
	"testing"
)

const expectedIncidentReport = "../../testdata/expected-incident-report.md"

// Printing the tasks writes nothing to GitHub: the stand-in for GitHub
// fails the test on any request that is not a read.
func TestTasksArePrintedWithoutOpening(t *testing.T) {
	g := newFakeGitHub(t)
	out, _ := g.scan0(t, "tasks", 1, "acme")
	for _, fragment := range []string{
		"======== Task for acme/checkout-api: [mad-act] 2026-fast-cache: a build ran the poisoned code",
		"<!-- mad-act task for incident 2026-fast-cache -->",
		"**CONFIRMED: a build ran the poisoned code.** Incident `2026-fast-cache`: fast-cache 6.0.0 poisoned",
		"- 1 build installed fast-cache 6.0.0: build 41 of ci.yml on 2026-01-12 at 09:52 UTC ([build](https://github.example/acme/checkout-api/actions/runs/1002))",
		"- [x] Replace `AWS_DEPLOY_KEY` (cloud account): replaced on 2026-01-14",
		"- [ ] Replace `NPM_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2025-11-02",
		"- [x] Move off the poisoned code: no file names it now (`package-lock.json` named fast-cache 6.0.0, first in commit ",
		"- [ ] Move off the poisoned code: `yarn.lock` names fast-cache 6.0.0",
		"- [x] `WAREHOUSE_PASSWORD` needs no replacing: the jobs that hold it install with install scripts off",
		"======== Task for acme/release-tools: [mad-act] 2026-release-step: a build ran the poisoned code",
		"- [ ] Move off the poisoned code: `.github/workflows/release.yml` pins acme/release-step to the bad commit 1111111",
		"## To keep the next one out",
		"7 tasks written and none opened. Run again with --open to open them as issues.",
	} {
		if !strings.Contains(out, fragment) {
			t.Errorf("the tasks lack %q", fragment)
		}
	}
	if t.Failed() {
		t.Logf("tasks:\n%s", out)
	}
}

// With --open each task becomes one issue in its project. A second run
// finds the issues again and changes only what has changed.
func TestTasksAreOpenedOnceAndKeptUpToDate(t *testing.T) {
	g := newFakeGitHub(t)
	g.writes = true
	out, _ := g.scan0(t, "tasks", 1, "--open", "acme")
	if n := strings.Count(out, "opened     https://github.example/acme/"); n != 7 || g.written != 7 {
		t.Fatalf("%d tasks opened in %d requests:\n%s", n, g.written, out)
	}
	if !strings.Contains(out, "opened     https://github.example/acme/checkout-api/issues/1 (CONFIRMED, 2 of 4 ticked)") {
		t.Errorf("first run:\n%s", out)
	}
	checkout := g.repo("checkout-api")
	if len(checkout.issues) != 1 || !strings.HasPrefix(checkout.issues[0].Body, "<!-- mad-act task for incident 2026-fast-cache -->") {
		t.Fatalf("issues of checkout-api: %+v", checkout.issues)
	}

	out, _ = g.scan0(t, "tasks", 1, "--open", "acme")
	if n := strings.Count(out, "unchanged  https://github.example/acme/"); n != 7 || g.written != 7 {
		t.Errorf("second run: %d unchanged, %d writes in all:\n%s", n, g.written, out)
	}

	// The token that publishes packages is replaced.
	for i, s := range checkout.secrets {
		if s[0] == "NPM_TOKEN" {
			checkout.secrets[i][1] = "2026-02-10"
		}
	}
	out, _ = g.scan0(t, "tasks", 1, "--open", "acme")
	if !strings.Contains(out, "updated    https://github.example/acme/checkout-api/issues/1 (CONFIRMED, 3 of 4 ticked)") ||
		strings.Count(out, "unchanged  ") != 6 || g.written != 8 {
		t.Errorf("third run, %d writes in all:\n%s", g.written, out)
	}
	if len(checkout.issues) != 1 || !strings.Contains(checkout.issues[0].Body, "- [x] Replace `NPM_TOKEN` (publishes packages or images): replaced on 2026-02-10") {
		t.Errorf("issues of checkout-api: %+v", checkout.issues)
	}

	// An issue that someone else wrote, or that is about another
	// incident, is left alone.
	tools := g.repo("release-tools")
	if len(tools.issues) != 1 || !strings.Contains(tools.issues[0].Title, "2026-release-step") {
		t.Errorf("issues of release-tools: %+v", tools.issues)
	}
}

// A token that may not write issues fails the run, and says so.
func TestTasksThatCannotBeOpened(t *testing.T) {
	g := newFakeGitHub(t)
	g.writes = true
	g.refuse = "/issues"
	_, stderr := g.scan0(t, "tasks", 2, "--open", "acme/checkout-api")
	if !strings.Contains(stderr, "acme/checkout-api") || !strings.Contains(stderr, "the token may not write issues there") {
		t.Errorf("stderr = %s", stderr)
	}
}

// The reports on the two made-up incidents must be exactly the ones in
// testdata/expected-incident-report.md.
func TestIncidentReport(t *testing.T) {
	defer func(v string) { version = v }(version)
	version = "1.2.3"
	g := newFakeGitHub(t)
	out, _ := g.scan0(t, "report", 1, "acme")
	if *update {
		if err := os.WriteFile(expectedIncidentReport, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expectedIncidentReport)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("report differs from %s\n--- got ---\n%s", expectedIncidentReport, out)
	}

	// Without a project that was reached there is nothing to report.
	out, _ = g.scan0(t, "report", 0, "acme/near-miss")
	if !strings.Contains(out, "No incident reached a project: 1 project was checked against 2 incidents") {
		t.Errorf("a clear project: %s", out)
	}
}
