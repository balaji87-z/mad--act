package incident

import (
	"strings"
	"testing"
	"time"
)

const valid = `
id: 2026-fast-cache
title: fast-cache 6.0.0 poisoned
target: build-secrets
packages:
  - ecosystem: npm
    name: fast-cache
    versions: ["6.0.0"]
    window:
      start: 2026-01-12T09:35:00Z
      end: 2026-01-12T13:00:00Z
    starts_from: install-script
  - ecosystem: npm
    name: fast-cache
    versions: ["5.9.9"]
    window: {start: 2026-01-12T10:00:00Z}
    starts_from: install-script
actions:
  - name: Acme/Deploy-Step
    commits: ["0e58ed8671d6b60d0890c21b07f8835ace038e67"]
    tags: ["v2"]
traces:
  files: ["loader.mjs"]
  domains: ["example-exfil.invalid"]
references:
  - https://example.com/advisory
`

func TestParse(t *testing.T) {
	inc, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if inc.ID != "2026-fast-cache" || len(inc.Packages) != 2 || len(inc.Actions) != 1 {
		t.Fatalf("unexpected incident: %+v", inc)
	}

	window := inc.Packages[0].Window
	wantStart := time.Date(2026, 1, 12, 9, 35, 0, 0, time.UTC)
	if window.Start == nil || !window.Start.Equal(wantStart) || window.End == nil {
		t.Errorf("window = %+v", window)
	}
	if inc.Packages[1].Window.End != nil {
		t.Error("an end that is not given must stay unknown")
	}

	for _, tt := range []struct {
		name, version string
		want          bool
	}{
		{"fast-cache", "6.0.0", true},
		{"fast-cache", "v6.0.0", true},
		{"fast-cache", "5.9.9", true}, // named by the second entry
		{"fast-cache", "6.0.1", false},
		{"other", "6.0.0", false},
	} {
		if got := inc.IsBad(tt.name, tt.version); got != tt.want {
			t.Errorf("IsBad(%q, %q) = %v, want %v", tt.name, tt.version, got, tt.want)
		}
	}
	if got := inc.BadVersions("fast-cache"); len(got) != 2 {
		t.Errorf("BadVersions = %v", got)
	}
	if got := inc.PackageNames(); len(got) != 1 || got[0] != "fast-cache" {
		t.Errorf("PackageNames = %v", got)
	}
	if !inc.RunsOnInstallOnly() {
		t.Error("every package starts from an install script")
	}
}

func TestActionMatching(t *testing.T) {
	inc, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	// GitHub ignores case in action names, and a path inside the repository
	// is still the same repository.
	for _, name := range []string{"acme/deploy-step", "Acme/Deploy-Step", "acme/deploy-step/sub/dir"} {
		if inc.Action(name) == nil {
			t.Errorf("Action(%q) should match", name)
		}
	}
	for _, name := range []string{"acme/deploy-step-two", "acme/deploy", "other/deploy-step"} {
		if inc.Action(name) != nil {
			t.Errorf("Action(%q) should not match", name)
		}
	}
	action := inc.Action("acme/deploy-step")
	if !action.HasCommit("0E58ED8671D6B60D0890C21B07F8835ACE038E67") || action.HasCommit(strings.Repeat("a", 40)) {
		t.Error("HasCommit should match the bad commit only, in any case")
	}
	if !action.TagMoved("v2") || action.TagMoved("v3") {
		t.Error("TagMoved should match the listed labels only")
	}
	action.AllTags = true
	if !action.TagMoved("v3") {
		t.Error("with all_tags every label counts as moved")
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	broken := `
id: Not An ID
title: ""
target: servers
packages:
  - ecosystem: pypi
    name: requests
    versions: ["^2.0.0"]
    window: {start: 2026-01-12T13:00:00Z, end: 2026-01-12T09:00:00Z}
    starts_from: sometimes
actions:
  - name: not-a-repo
    commits: ["abc123"]
references:
  - http://example.com/insecure
`
	_, err := Parse([]byte(broken))
	if err == nil {
		t.Fatal("want validation errors")
	}
	for _, fragment := range []string{
		"id ", "title is missing", "target ", "ecosystem \"pypi\"", "not an exact version",
		"window end must be after its start", "starts_from", "owner/repo", "40-character", "https link",
	} {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("error does not mention %q:\n%v", fragment, err)
		}
	}
}

func TestParseRejectsUnknownFieldsAndEmptyIncidents(t *testing.T) {
	misspelt := strings.Replace(valid, "starts_from: install-script", "start_from: install-script", 1)
	if _, err := Parse([]byte(misspelt)); err == nil || !strings.Contains(err.Error(), "start_from") {
		t.Errorf("a misspelt field must be an error, got %v", err)
	}

	empty := "id: nothing\ntitle: Nothing\nreferences: [\"https://example.com\"]\n"
	if _, err := Parse([]byte(empty)); err == nil || !strings.Contains(err.Error(), "at least one package or action") {
		t.Errorf("an incident with nothing in it must be an error, got %v", err)
	}

	unsourced := strings.Replace(valid, "references:\n  - https://example.com/advisory\n", "", 1)
	if _, err := Parse([]byte(unsourced)); err == nil || !strings.Contains(err.Error(), "public source") {
		t.Errorf("an incident without a source must be an error, got %v", err)
	}
}

func TestRangesAndWholePackages(t *testing.T) {
	inc, err := Parse([]byte(`
id: from-a-feed
title: runs of versions
target: unknown
packages:
  - ecosystem: npm
    name: ranged
    versions: ["3.0.0"]
    ranges:
      - {from: "1.0.0", before: "1.2.11"}
      - {from: "2.0.0", through: "2.0.3"}
      - {before: "0.5.0"}
  - {ecosystem: npm, name: lookalike, all_versions: true}
references: [https://example.com/advisory]
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, version string
		want          bool
	}{
		{"ranged", "0.4.9", true},
		{"ranged", "0.5.0", false},
		{"ranged", "1.0.0", true},
		{"ranged", "1.2.10", true},
		{"ranged", "1.2.11", false},
		{"ranged", "1.2.11-rc.1", true}, // a pre-release comes before its release
		{"ranged", "2.0.3", true},
		{"ranged", "2.0.4", false},
		{"ranged", "3.0.0", true},
		{"ranged", "not-a-version", false},
		{"lookalike", "0.0.1", true},
		{"lookalike", "99.0.0", true},
		// What npm publishes in place of a removed package holds no code.
		{"lookalike", "0.0.1-security", false},
		{"lookalike", "0.0.1-security.0", false},
		{"other", "1.0.0", false},
	} {
		if got := inc.IsBad(tt.name, tt.version); got != tt.want {
			t.Errorf("IsBad(%s, %s) = %v, want %v", tt.name, tt.version, got, tt.want)
		}
	}
	if !inc.AllVersions("lookalike") || inc.AllVersions("ranged") {
		t.Error("only lookalike is malicious as a whole")
	}
	if got, want := inc.Describe("ranged"), "ranged 3.0.0, 1.0.0 up to, but not including, 1.2.11, 2.0.0 to 2.0.3, every version before 0.5.0"; got != want {
		t.Errorf("Describe = %q, want %q", got, want)
	}
	if got := inc.Describe("lookalike"); got != "lookalike (every version)" {
		t.Errorf("Describe = %q", got)
	}

	// What Marshal writes, Parse reads back unchanged.
	data, err := inc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(data)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if again.Describe("ranged") != inc.Describe("ranged") || !again.AllVersions("lookalike") || again.Target != TargetUnknown {
		t.Errorf("read back differently:\n%s", data)
	}
}

func TestRangeMistakes(t *testing.T) {
	for body, want := range map[string]string{
		`ranges: [{from: "1.x"}]`:                       "not an exact version",
		`ranges: [{before: "1.0.0", through: "0.9.0"}]`: "not both",
		`ranges: [{}]`:                                  "use all_versions",
		`versions: []`:                                  "needs versions, ranges or all_versions",
	} {
		_, err := Parse([]byte("id: x\ntitle: t\nreferences: [https://example.com/a]\npackages:\n  - ecosystem: npm\n    name: pkg\n    " + body + "\n"))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want it to mention %q", body, err, want)
		}
	}
}
