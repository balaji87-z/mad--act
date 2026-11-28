package madact

import (
	"testing"

	"github.com/balaji87-z/mad-act/internal/incident"
)

func TestBuiltInIncidentsAreValid(t *testing.T) {
	incidents, err := incident.LoadFS(Incidents, "incidents")
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) == 0 {
		t.Fatal("no built-in incidents were found")
	}
	for _, inc := range incidents {
		for _, p := range inc.Packages {
			if p.Window.Start == nil {
				t.Errorf("%s: %s has no start time; the npm registry records one for every version", inc.ID, p.Name)
			}
		}
	}

	byID := map[string]*incident.Incident{}
	for _, inc := range incidents {
		byID[inc.ID] = inc
	}
	keyv := byID["2026-08-keyv-cacheable"]
	if keyv == nil || !keyv.IsBad("keyv", "6.0.0") || keyv.IsBad("keyv", "5.6.0") || len(keyv.Packages) != 11 {
		t.Errorf("keyv incident is not as expected: %+v", keyv)
	}
	ua := byID["2021-10-ua-parser-js"]
	if ua == nil || !ua.IsBad("ua-parser-js", "0.7.29") || !ua.IsBad("ua-parser-js", "0.8.0") || !ua.IsBad("ua-parser-js", "1.0.0") {
		t.Errorf("ua-parser-js incident must name all three versions: %+v", ua)
	}
	if chalk := byID["2025-09-chalk-debug"]; chalk == nil || chalk.Target != incident.TargetBrowser || len(chalk.Packages) != 19 {
		t.Errorf("chalk incident is not as expected: %+v", chalk)
	}
	if tj := byID["2025-03-tj-actions-changed-files"]; tj == nil || tj.Action("tj-actions/changed-files") == nil {
		t.Errorf("tj-actions incident is not as expected: %+v", tj)
	}

	if len(incidents) != 11 {
		t.Errorf("%d built-in incidents, want 11", len(incidents))
	}
	for id, want := range map[string]struct {
		target   string
		packages int
		actions  int
		bad      [2]string // a package and version that must be named
		fine     [2]string // a version next to it that must not be
		scripts  bool      // every package starts from an install script
		ended    bool      // the incident has an end
	}{
		"2018-07-eslint-scope":           {incident.TargetBuildSecrets, 2, 0, [2]string{"eslint-scope", "3.7.2"}, [2]string{"eslint-scope", "3.7.3"}, true, true},
		"2021-11-coa-rc":                 {incident.TargetBuildSecrets, 2, 0, [2]string{"rc", "1.2.9"}, [2]string{"rc", "1.2.8"}, true, false},
		"2024-10-lottie-player":          {incident.TargetBrowser, 1, 0, [2]string{"@lottiefiles/lottie-player", "2.0.7"}, [2]string{"@lottiefiles/lottie-player", "2.0.8"}, false, false},
		"2025-03-reviewdog-action-setup": {incident.TargetBuildSecrets, 0, 6, [2]string{}, [2]string{}, false, true},
		"2025-07-eslint-config-prettier": {incident.TargetBuildSecrets, 6, 0, [2]string{"eslint-config-prettier", "10.1.7"}, [2]string{"eslint-config-prettier", "10.1.8"}, true, false},
		"2025-08-nx":                     {incident.TargetBuildSecrets, 8, 0, [2]string{"@nx/key", "3.2.0"}, [2]string{"nx", "21.4.1"}, true, true},
	} {
		inc := byID[id]
		if inc == nil {
			t.Errorf("%s is missing", id)
			continue
		}
		if inc.Target != want.target || len(inc.PackageNames()) != want.packages || len(inc.Actions) != want.actions ||
			inc.RunsOnInstallOnly() != want.scripts || (inc.Span().End != nil) != want.ended {
			t.Errorf("%s is not as expected: %+v", id, inc)
		}
		if want.bad[0] != "" && (!inc.IsBad(want.bad[0], want.bad[1]) || inc.IsBad(want.fine[0], want.fine[1])) {
			t.Errorf("%s: %s %s must be named and %s %s must not", id, want.bad[0], want.bad[1], want.fine[0], want.fine[1])
		}
	}
	// The bad commit behind reviewdog/action-setup@v1, and a build step that
	// ran it inside itself whatever label it was used by.
	dog := byID["2025-03-reviewdog-action-setup"]
	if dog != nil {
		setup, typos := dog.Action("reviewdog/action-setup"), dog.Action("reviewdog/action-typos")
		if setup == nil || !setup.HasCommit("f0d342d24037bb11d26b9bd8496e0808ba32e9ec") || !setup.TagMoved("v1") || setup.TagMoved("v2") ||
			typos == nil || !typos.TagMoved("v1.17.2") {
			t.Errorf("reviewdog incident is not as expected: %+v", dog)
		}
	}
}
