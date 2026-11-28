package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/expected-report.txt from the current output")

const (
	org       = "../../testdata/org"
	incidents = "../../testdata/incidents"
	expected  = "../../testdata/expected-report.txt"
)

func mustRun(t *testing.T, wantStatus int, args ...string) (stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	if status := run(args, &out, &errs); status != wantStatus {
		t.Fatalf("mad-act %s: exit status %d, want %d\nstderr: %s", strings.Join(args, " "), status, wantStatus, errs.String())
	}
	return out.String(), errs.String()
}

// The planted organisation must produce exactly the report in
// testdata/expected-report.txt. Run "go test ./cmd/mad-act -update" after an
// intended change to the output, and read the difference before committing.
func TestReportForPlantedOrganisation(t *testing.T) {
	out, _ := mustRun(t, 1, "check", "--incident", incidents, org)
	if *update {
		if err := os.WriteFile(expected, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(expected)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Errorf("report differs from %s\n--- got ---\n%s", expected, out)
	}
}

func TestExitStatus(t *testing.T) {
	// Clear and unknown projects do not fail the check.
	mustRun(t, 0, "check", "--incident", incidents, filepath.Join(org, "near-miss"), filepath.Join(org, "docs-site"))
	// Options may come after the folders.
	mustRun(t, 1, "check", filepath.Join(org, "mobile-backend"), "--incident", filepath.Join(incidents, "2026-fast-cache.yaml"), "--no-history")

	_, stderr := mustRun(t, 2, "check", "--incident", incidents, filepath.Join(org, "does-not-exist"))
	if !strings.Contains(stderr, "does-not-exist") {
		t.Errorf("stderr should name the missing folder: %q", stderr)
	}
	mustRun(t, 2, "check", "--incident", "no-such-incident.yaml", org)
	mustRun(t, 2, "frobnicate")
	mustRun(t, 2)
}

func TestJSONOutput(t *testing.T) {
	out, _ := mustRun(t, 1, "check", "--json", "--incident", incidents, org)
	var got struct {
		Projects  int `json:"projects_checked"`
		Incidents []struct {
			Incident struct {
				ID string `json:"id"`
			} `json:"incident"`
			Results []struct {
				Project string `json:"project"`
				Verdict string `json:"verdict"`
				Jobs    []struct {
					Job        string   `json:"job"`
					Secrets    []string `json:"secrets"`
					ScriptsOff *bool    `json:"install_scripts_off"`
				} `json:"jobs"`
			} `json:"results"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if got.Projects != 14 || len(got.Incidents) != 2 {
		t.Fatalf("got %d projects and %d incidents, want 14 and 2", got.Projects, len(got.Incidents))
	}
	fastCache := got.Incidents[0]
	if fastCache.Incident.ID != "2026-fast-cache" || len(fastCache.Results) != 14 {
		t.Fatalf("first incident = %+v", fastCache.Incident)
	}
	// Results come worst first, then by name.
	first := fastCache.Results[0]
	if first.Project != "admin-portal" || first.Verdict != "LISTED" {
		t.Errorf("first result = %+v", first)
	}
	if len(first.Jobs) != 1 || first.Jobs[0].ScriptsOff == nil || *first.Jobs[0].ScriptsOff {
		t.Errorf("admin-portal jobs = %+v", first.Jobs)
	}
	if last := fastCache.Results[13]; last.Verdict != "CLEAR" {
		t.Errorf("last result = %+v", last)
	}
}

func TestBuiltInIncidentsAreUsedByDefault(t *testing.T) {
	out, _ := mustRun(t, 0, "incidents")
	for _, id := range []string{
		"2018-07-eslint-scope", "2021-10-ua-parser-js", "2021-11-coa-rc", "2024-10-lottie-player",
		"2025-03-reviewdog-action-setup", "2025-03-tj-actions-changed-files", "2025-07-eslint-config-prettier",
		"2025-08-nx", "2025-09-chalk-debug", "2026-03-axios", "2026-08-keyv-cacheable",
	} {
		if !strings.Contains(out, id) {
			t.Errorf("incidents does not list %s", id)
		}
	}
	// The planted organisation uses made-up package names, so no real
	// incident matches it; the projects without lockfiles stay unknown.
	out, _ = mustRun(t, 0, "check", "--no-history", org)
	if !strings.Contains(out, "against 11 known incidents") || strings.Contains(out, "\nLISTED ") {
		t.Errorf("unexpected report:\n%s", out)
	}
}

func TestValidate(t *testing.T) {
	out, _ := mustRun(t, 0, "validate", incidents)
	if !strings.Contains(out, "ok  2026-fast-cache") || !strings.Contains(out, "ok  2026-release-step") {
		t.Errorf("validate output = %q", out)
	}

	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("id: Bad ID\ntitle: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, stderr := mustRun(t, 1, "validate", bad)
	if !strings.Contains(stderr, "lower-case") || !strings.Contains(stderr, "public source") {
		t.Errorf("validate should explain every problem: %q", stderr)
	}
}

func TestVersionAndHelp(t *testing.T) {
	if out, _ := mustRun(t, 0, "version"); !strings.HasPrefix(out, "mad-act ") {
		t.Errorf("version output = %q", out)
	}
	defer func(v string) { version = v }(version)
	version = "1.2.3"
	if out, _ := mustRun(t, 0, "--version"); out != "mad-act 1.2.3\n" {
		t.Errorf("version output of a release build = %q", out)
	}
	if out, _ := mustRun(t, 0, "help"); !strings.Contains(out, "mad-act check") {
		t.Errorf("help output = %q", out)
	}
}
