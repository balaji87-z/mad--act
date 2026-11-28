package feed

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/osv"
)

func record(t *testing.T, text string) *osv.Record {
	t.Helper()
	var r osv.Record
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func at(stamp string) time.Time {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		panic(err)
	}
	return t
}

func TestConvertListedVersions(t *testing.T) {
	r := record(t, `{"id":"MAL-2026-7","summary":"Malicious code in pkg (npm)",
		"details":"First   paragraph.\n\n---\nper-source notes",
		"references":[{"url":"https://example.com/a"},{"url":"http://example.com/plain"},{"url":"https://example.com/a"}],
		"affected":[
			{"package":{"name":"pkg","ecosystem":"npm"},"versions":["1.10.0","1.9.0","v1.9.1","0.0.1-security","latest"]},
			{"package":{"name":"pkg","ecosystem":"PyPI"},"versions":["3.0.0"]},
			{"package":{"name":"other","ecosystem":"npm"},"versions":["2.0.0"]}],
		"database_specific":{"iocs":{"domains":["bad.invalid"],"ips":["192.0.2.1"],"urls":["http://bad.invalid/x"]}}}`)
	times := func(name string) map[string]time.Time {
		if name != "pkg" {
			return nil
		}
		return map[string]time.Time{
			"1.8.0":  at("2026-01-01T00:00:00Z"), // a clean version
			"1.9.0":  at("2026-03-01T10:00:00Z"),
			"1.9.1":  at("2026-03-01T10:05:00Z"),
			"1.10.0": at("2026-03-01T09:00:00Z"),
		}
	}
	inc, reason := Convert(r, times)
	if inc == nil {
		t.Fatal(reason)
	}
	if inc.ID != "mal-2026-7" || inc.Target != incident.TargetUnknown || inc.Summary != "First paragraph." {
		t.Errorf("incident = %+v", inc)
	}
	if len(inc.Packages) != 2 {
		t.Fatalf("packages = %+v", inc.Packages)
	}
	pkg := inc.Packages[0]
	// Sorted as versions, not as text; the placeholder and the label dropped.
	if want := []string{"1.9.0", "1.9.1", "1.10.0"}; !reflect.DeepEqual(pkg.Versions, want) {
		t.Errorf("versions = %v, want %v", pkg.Versions, want)
	}
	if pkg.Window.Start == nil || !pkg.Window.Start.Equal(at("2026-03-01T09:00:00Z")) || pkg.Window.End != nil {
		t.Errorf("window = %+v, want it to start with the first poisoned version", pkg.Window)
	}
	if inc.Packages[1].Window.Start != nil {
		t.Error("a package the registry was not asked about has no window")
	}
	if want := []string{"https://osv.dev/vulnerability/MAL-2026-7", "https://example.com/a"}; !reflect.DeepEqual(inc.References, want) {
		t.Errorf("references = %v", inc.References)
	}
	if !reflect.DeepEqual(inc.Traces.Domains, []string{"bad.invalid"}) ||
		!reflect.DeepEqual(inc.Traces.Strings, []string{"192.0.2.1", "http://bad.invalid/x"}) {
		t.Errorf("traces = %+v", inc.Traces)
	}

	// What is saved must read back as the same incident.
	data, err := inc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	again, err := incident.Parse(data)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if !reflect.DeepEqual(again, inc) {
		t.Errorf("saved and read back differently:\n%s", data)
	}
}

func TestConvertWholePackageAndRanges(t *testing.T) {
	whole, reason := Convert(record(t, `{"id":"MAL-2026-8","affected":[{"package":{"name":"lookalike","ecosystem":"npm"},
		"versions":["0.0.1-security"],"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`),
		func(string) map[string]time.Time {
			return map[string]time.Time{
				"1.0.0":          at("2026-04-01T06:00:00Z"),
				"0.0.1-security": at("2026-04-03T16:45:00Z"),
			}
		})
	if whole == nil {
		t.Fatal(reason)
	}
	p := whole.Packages[0]
	if !p.AllVersions || len(p.Versions) != 0 || whole.Title != "Malicious code in lookalike (npm)" {
		t.Errorf("incident = %+v", whole)
	}
	if !p.Has("9.9.9") || p.Has("0.0.1-security") {
		t.Error("every version but npm's placeholder is malicious")
	}
	if p.Window.End == nil || !p.Window.End.Equal(at("2026-04-03T16:45:00Z")) {
		t.Errorf("window = %+v, want it to end when the placeholder went up", p.Window)
	}

	ranged, reason := Convert(record(t, `{"id":"MAL-2026-9","affected":[{"package":{"name":"pkg","ecosystem":"npm"},
		"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.11"},{"introduced":"2.0.0"},{"last_affected":"2.0.3"}]},
		          {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.5.0"}]},
		          {"type":"GIT","events":[{"introduced":"abc"},{"fixed":"def"}]}]}]}`), nil)
	if ranged == nil {
		t.Fatal(reason)
	}
	want := []incident.Range{{From: "1.0.0", Before: "1.2.11"}, {From: "2.0.0", Through: "2.0.3"}, {Before: "0.5.0"}}
	if got := ranged.Packages[0].Ranges; !reflect.DeepEqual(got, want) {
		t.Errorf("ranges = %+v, want %+v", got, want)
	}
	for version, bad := range map[string]bool{
		"0.4.9": true, "0.5.0": false, "1.0.0": true, "1.2.10": true, "1.2.11": false,
		"2.0.3": true, "2.0.4": false, "1.1.0-beta.1": true,
	} {
		if got := ranged.IsBad("pkg", version); got != bad {
			t.Errorf("IsBad(pkg, %s) = %v, want %v", version, got, bad)
		}
	}
}

func TestConvertRefusesWhatItCannotExpress(t *testing.T) {
	withdrawn := at("2026-01-01T00:00:00Z")
	for name, r := range map[string]*osv.Record{
		"withdrawn":         {ID: "MAL-1", Withdrawn: &withdrawn},
		"no npm package":    record(t, `{"id":"MAL-2","affected":[{"package":{"name":"pkg","ecosystem":"PyPI"},"versions":["1.0.0"]}]}`),
		"no usable version": record(t, `{"id":"MAL-3","affected":[{"package":{"name":"pkg","ecosystem":"npm"},"versions":["2.x"]}]}`),
	} {
		if inc, reason := Convert(r, nil); inc != nil || reason == "" {
			t.Errorf("%s: converted to %+v", name, inc)
		}
	}
}

func TestSummariseCutsLongText(t *testing.T) {
	got := summarise(strings.Repeat("word ", 200))
	if len(got) > summaryLimit+4 || !strings.HasSuffix(got, "word ...") {
		t.Errorf("summary = %q", got)
	}
}

func TestCoveredBy(t *testing.T) {
	parse := func(text string) *incident.Incident {
		inc, err := incident.Parse([]byte(text + "\nreferences: [https://example.com/x]\n"))
		if err != nil {
			t.Fatal(err)
		}
		return inc
	}
	known := []*incident.Incident{parse(`
id: hand-written
title: two packages
packages:
  - {ecosystem: npm, name: axios, versions: ["1.14.1", "0.30.4"]}
  - {ecosystem: npm, name: plain-crypto-js, versions: ["4.2.0", "4.2.1"]}`)}

	for text, want := range map[string]string{
		`{ecosystem: npm, name: axios, versions: ["1.14.1"]}`:                                       "hand-written",
		`{ecosystem: npm, name: axios, versions: ["1.14.1", "1.14.2"]}`:                             "",
		`{ecosystem: npm, name: plain-crypto-js, versions: ["4.2.0", "4.2.1"], all_versions: true}`: "hand-written",
		`{ecosystem: npm, name: plain-crypto-js, all_versions: true}`:                               "",
		`{ecosystem: npm, name: axios, versions: ["1.14.1"], ranges: [{before: "0.1.0"}]}`:          "",
		`{ecosystem: npm, name: other, versions: ["1.0.0"]}`:                                        "",
	} {
		inc := parse("id: from-feed\ntitle: t\npackages:\n  - " + text)
		if got := CoveredBy(inc, known); got != want {
			t.Errorf("CoveredBy(%s) = %q, want %q", text, got, want)
		}
	}
}
