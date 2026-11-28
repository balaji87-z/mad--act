package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ownRecord struct {
	Scan struct {
		OwnRecord struct {
			Added  int      `json:"builds_added"`
			Held   int      `json:"builds_held"`
			Used   int      `json:"builds_read_from_it"`
			Behind []string `json:"not_yet_up_to_date"`
		} `json:"own_record"`
	} `json:"scan"`
}

// GitHub deletes builds and logs after 90 days. A scan that keeps its own
// record answers from it afterwards: who installed the poisoned version,
// which commit a moved label gave a build, and what a build listed as
// installed.
func TestScanKeepsItsOwnRecord(t *testing.T) {
	g := newFakeGitHub(t)
	state := t.TempDir()
	// The build of mobile-backend during the attack printed what it had
	// installed.
	mobile := g.repo("mobile-backend")
	mobile.runs[1].jobs[0].steps = append(mobile.runs[1].jobs[0].steps, "Run npm ls --all=success")
	mobile.runs[1].jobs[0].log += "2026-01-12T11:20:30.0000000Z ##[group]Run npm ls --all\n" +
		"2026-01-12T11:20:30.1000000Z ##[endgroup]\n" +
		"2026-01-12T11:20:31.0000000Z mobile-backend@1.0.0 /home/runner/work/mobile-backend/mobile-backend\n" +
		"2026-01-12T11:20:31.0000000Z ├── fast-cache@6.0.0\n" +
		"2026-01-12T11:20:31.0000000Z └─┬ web-kit@2.3.0\n" +
		"2026-01-12T11:20:31.0000000Z   └── fast-cache@6.0.0 deduped\n"
	projects := []string{"acme/checkout-api", "acme/mobile-backend", "acme/release-tools"}

	scan := func(asOf string, extra ...string) (map[string]map[string]string, scanJSON, ownRecord) {
		t.Helper()
		out, _ := g.scan(t, 1, append(append([]string{"--json", "--as-of", asOf}, extra...), projects...)...)
		var got scanJSON
		var own ownRecord
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("output is not JSON: %v\n%s", err, out)
		}
		if err := json.Unmarshal([]byte(out), &own); err != nil {
			t.Fatal(err)
		}
		verdicts := map[string]map[string]string{}
		for _, in := range got.Incidents {
			verdicts[in.Incident.ID] = map[string]string{}
			for _, r := range in.Results {
				verdicts[in.Incident.ID][r.Project] = r.Verdict
			}
		}
		return verdicts, got, own
	}

	// The first scan, while GitHub holds everything: 3 + 2 + 3 builds.
	verdicts, _, own := scan(scanAsOf, "--state", state)
	if verdicts["2026-fast-cache"]["checkout-api"] != "CONFIRMED" || verdicts["2026-fast-cache"]["mobile-backend"] != "CONFIRMED" ||
		verdicts["2026-release-step"]["release-tools"] != "CONFIRMED" {
		t.Fatalf("first scan: %v", verdicts)
	}
	if got := own.Scan.OwnRecord; got.Added != 8 || got.Held != 8 || got.Used != 0 || len(got.Behind) != 0 {
		t.Errorf("first scan kept %+v", got)
	}
	matches, _ := filepath.Glob(filepath.Join(state, "builds", "*", "acme", "checkout-api.jsonl"))
	if len(matches) != 1 {
		t.Fatalf("the record of checkout-api: %v", matches)
	}
	record, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{`"workflow":".github/workflows/ci.yml"`, `"name":"deploy"`, `"secrets":["AWS_DEPLOY_KEY","NPM_TOKEN","STRIPE_API_KEY"]`,
		`"name":"Run npm ci","conclusion":"success"`, `"build_steps":{"actions/checkout@v4":"4444444444444444444444444444444444444444"}`} {
		if !strings.Contains(string(record), fragment) {
			t.Errorf("the record of checkout-api lacks %s:\n%s", fragment, record)
		}
	}
	// A scan with nothing new writes nothing.
	if _, _, own = scan(scanAsOf, "--state", state); own.Scan.OwnRecord.Added != 0 || own.Scan.OwnRecord.Held != 8 {
		t.Errorf("second scan kept %+v", own.Scan.OwnRecord)
	}

	// Half a year on, GitHub has deleted every build.
	for _, name := range []string{"checkout-api", "mobile-backend", "release-tools"} {
		g.repo(name).runs = nil
	}
	const later = "2026-08-01T12:00:00Z"
	verdicts, _, _ = scan(later)
	if verdicts["2026-fast-cache"]["checkout-api"] != "LISTED" || verdicts["2026-fast-cache"]["mobile-backend"] != "POSSIBLE" ||
		verdicts["2026-release-step"]["release-tools"] != "POSSIBLE" {
		t.Errorf("without the record: %v", verdicts)
	}
	verdicts, got, own := scan(later, "--state", state)
	if verdicts["2026-fast-cache"]["checkout-api"] != "CONFIRMED" || verdicts["2026-fast-cache"]["mobile-backend"] != "CONFIRMED" ||
		verdicts["2026-release-step"]["release-tools"] != "CONFIRMED" {
		t.Errorf("with the record: %v", verdicts)
	}
	if own.Scan.OwnRecord.Used == 0 || own.Scan.OwnRecord.Added != 0 {
		t.Errorf("the later scan: %+v", own.Scan.OwnRecord)
	}
	checkout := got.result(t, "2026-fast-cache", "checkout-api")
	if !strings.Contains(strings.Join(checkout.Notes, "\n"), "1 build read here is no longer on GitHub; it comes from the record this tool kept at the time") {
		t.Errorf("checkout-api notes = %q", checkout.Notes)
	}
	texts := func(r scanResult) string {
		var all []string
		for _, f := range r.Findings {
			all = append(all, f.Text)
		}
		return strings.Join(all, "\n")
	}
	if !strings.Contains(texts(checkout), "1 build installed fast-cache 6.0.0: build 41 of ci.yml") {
		t.Errorf("checkout-api findings:\n%s", texts(checkout))
	}
	if !strings.Contains(texts(got.result(t, "2026-fast-cache", "mobile-backend")), "1 build listed fast-cache 6.0.0 among the installed packages") {
		t.Errorf("mobile-backend findings:\n%s", texts(got.result(t, "2026-fast-cache", "mobile-backend")))
	}
	if !strings.Contains(texts(got.result(t, "2026-release-step", "release-tools")), "while that label pointed at the bad commit 1111111, which the build log names") {
		t.Errorf("release-tools findings:\n%s", texts(got.result(t, "2026-release-step", "release-tools")))
	}
}

// A scan may spend only so many requests on its record. One that runs out
// says so, and the next carries on where it stopped.
func TestScanRecordCarriesOn(t *testing.T) {
	g := newFakeGitHub(t)
	state := t.TempDir()
	scan := func(extra ...string) ownRecord {
		t.Helper()
		out, _ := g.scan(t, 1, append([]string{"--json", "--state", state, "acme/checkout-api"}, extra...)...)
		var own ownRecord
		if err := json.Unmarshal([]byte(out), &own); err != nil {
			t.Fatal(err)
		}
		return own
	}
	// One request lists the builds, and the next two builds were read for
	// the incident already; the oldest build needs a request of its own.
	own := scan("--record-requests", "1")
	if got := own.Scan.OwnRecord; got.Added != 0 || len(got.Behind) != 1 || got.Behind[0] != "acme/checkout-api" {
		t.Errorf("first scan: %+v", got)
	}
	own = scan()
	if got := own.Scan.OwnRecord; got.Added != 3 || len(got.Behind) != 0 {
		t.Errorf("second scan: %+v", got)
	}
}
