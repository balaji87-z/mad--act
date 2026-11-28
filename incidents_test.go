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
}
