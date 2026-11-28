package report

import (
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
)

func moment(stamp string) *time.Time {
	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		panic(err)
	}
	return &at
}

func TestTimeToSafe(t *testing.T) {
	inc := &incident.Incident{ID: "made-up", Reported: moment("2026-01-12T12:40:00Z"),
		Packages: []incident.Package{{Name: "fast-cache", Window: incident.Window{Start: moment("2026-01-12T09:35:00Z"), End: moment("2026-01-12T13:00:00Z")}}}}
	replaced := func(when string) Store { return Store{State: stateReplaced, Changed: moment(when)} }
	open := Store{State: stateNotReplaced, Changed: moment("2025-06-01T08:00:00Z")}
	now := *moment("2026-01-20T12:40:00Z")

	for _, c := range []struct {
		name    string
		secrets []Secret
		want    string
	}{
		{"every secret replaced", []Secret{{Name: "A", Stores: []Store{replaced("2026-01-12T15:00:00Z")}}, {Name: "B", Stores: []Store{replaced("2026-01-13T19:40:00Z"), replaced("2026-01-13T08:00:00Z")}}},
			"Time to safe: 31 hours. The attack was made public on 2026-01-12 at 12:40 UTC, and the last of the 3 secrets was replaced on 2026-01-13 at 19:40 UTC."},
		{"one left", []Secret{{Name: "A", Stores: []Store{replaced("2026-01-12T15:00:00Z")}}, {Name: "B", Stores: []Store{open}}},
			"Time to safe: not there yet. 1 of the 2 secrets is not replaced, 8 days after the attack was made public on 2026-01-12 at 12:40 UTC."},
		{"quick, and one that GitHub does not date", []Secret{{Name: "A", Stores: []Store{replaced("2026-01-12T13:25:00Z")}}, {Name: "B", Stores: []Store{{State: stateNotStored}}}},
			"Time to safe: 45 minutes. The attack was made public on 2026-01-12 at 12:40 UTC, and the secret was replaced on 2026-01-12 at 13:25 UTC. 1 secret is not counted, because GitHub gave no date for it."},
		// A secret in a job that installs with install scripts off was
		// never in reach, and one that GitHub was not asked about cannot
		// be measured.
		{"nothing to measure", []Secret{{Name: "A", Shielded: true, Stores: []Store{open}}, {Name: "B"}}, ""},
	} {
		in := Incident{Incident: inc, Secrets: c.secrets}
		in.Measure(now)
		got := ""
		if in.TimeToSafe != nil {
			got = in.TimeToSafe.Describe()
		}
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}

	// Without the day the news broke, the clock starts when the attack ended.
	in := Incident{Incident: &incident.Incident{Packages: inc.Packages}, Secrets: []Secret{{Name: "A", Stores: []Store{replaced("2026-01-14T13:00:00Z")}}}}
	in.Measure(now)
	if in.TimeToSafe == nil || in.TimeToSafe.Hours != 48 || in.TimeToSafe.FromWhat != "the attack ended" {
		t.Errorf("without a reported time: %+v", in.TimeToSafe)
	}
}
