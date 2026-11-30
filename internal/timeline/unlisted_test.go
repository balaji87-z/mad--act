package timeline

import (
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
)

// Everything below is made up: the accounts, the addresses and what was
// done. No event holds a key.

// brief says an action that is kept apart in a few words: the minute,
// the address, its kind and why it is not listed.
func brief(u Unlisted) string {
	text := fmt.Sprintf("%d %s: %s = %s", int(u.At.Sub(since)/time.Minute), u.IP, u.Spread, u.NotListed)
	if u.Refused {
		text += ", refused"
	}
	return text
}

func briefs(report Report) []string {
	out := []string{}
	for _, u := range report.Unlisted {
		out = append(out, brief(u))
	}
	return out
}

func shorts(report Report) []string {
	out := []string{}
	for _, line := range report.Lines {
		out = append(out, short(line))
	}
	return out
}

// Every operation on the list of those that spread an attack, done after
// the incident began by the build's account from the build's address: it
// does not stand out, is no line and makes nothing suspicious, as before.
// It is kept apart with its kind. From an address the account never
// used, the same action is a line and is not kept apart.
func TestAnActionOfAKindThatIsNotListedIsKeptApart(t *testing.T) {
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	names := 0
	for src, byKind := range spreading {
		for kind, operations := range byKind {
			for _, name := range operations {
				names++
				for _, refused := range []bool{false, true} {
					report, err := Of(stolen(src, name, runner, refused), opts)
					if err != nil {
						t.Fatal(err)
					}
					if s := source(t, report, src); len(report.Lines) != 0 || report.State != AsBefore || s.State != AsBefore || s.AsBefore != 1 || s.Suspicious != 0 || s.Judged != 1 {
						t.Errorf("%s %s from the build's own address: %d lines, the report is %s and the source %+v", src, name, len(report.Lines), report.State, s)
					}
					if len(report.Unlisted) != 1 {
						t.Errorf("%s %s from the build's own address: %d actions are kept apart", src, name, len(report.Unlisted))
						continue
					}
					want := Unlisted{At: after(10), Source: src, Action: name, Account: actor[src], IP: runner, Resource: "account 123456789012",
						Refused: refused, Spread: kind, NotListed: LikeBefore}
					if got := report.Unlisted[0]; got != want || got.MayHaveSpread() == refused {
						t.Errorf("%s %s is kept apart as %+v (may have spread: %v), expected %+v", src, name, got, got.MayHaveSpread(), want)
					}

					// What stands out is a line, and only a line.
					out, err := Of(stolen(src, name, thief, refused), opts)
					if err != nil {
						t.Fatal(err)
					}
					if len(out.Lines) != 1 || out.Lines[0].Spread != kind || len(out.Unlisted) != 0 {
						t.Errorf("%s %s from a new address: %d lines, and %d actions kept apart", src, name, len(out.Lines), len(out.Unlisted))
					}
				}
			}
		}
	}
	if names < 60 {
		t.Errorf("%d operations were tried: the test shows little", names)
	}
}

// Each case is a small made-up record of the cloud account, with the
// lines of its timeline and what is kept apart from them. Times are
// minutes from the start of the incident.
func TestWhyAnActionIsKeptApart(t *testing.T) {
	const newKey, newUser = "iam:CreateAccessKey", "iam:CreateUser"
	before := made{at: -600, ip: runner}
	for _, c := range []struct {
		name   string
		events []made
		extra  []activity.Event
		own    []string
		want   State
		lines  []string
		apart  []string
	}{
		{name: "by the account and from the address of before",
			events: []made{before, {at: 10, ip: runner, action: newKey}},
			want:   AsBefore, apart: []string{"10 198.51.100.7: new key = as before"}},
		{name: "refused, by the account and from the address of before",
			events: []made{before, {at: 10, ip: runner, action: newKey, refused: true}},
			want:   AsBefore, apart: []string{"10 198.51.100.7: new key = as before, refused"}},
		{name: "at the moment the incident began",
			events: []made{before, {at: 0, ip: runner, action: newKey}},
			want:   AsBefore, apart: []string{"0 198.51.100.7: new key = as before"}},
		{name: "the minute before the incident began: it is what was usual, and is in neither",
			events: []made{before, {at: -1, ip: runner, action: newKey}},
			want:   AsBefore},
		{name: "an action of no kind, as before: in neither",
			events: []made{before, {at: 10, ip: runner, action: "iam:ListAccessKeys"}, {at: 11, ip: runner, action: "iam:DeleteAccessKey"}},
			want:   AsBefore},
		{name: "from a new address: a line, and not apart",
			events: []made{before, {at: 10, ip: thief, action: newKey}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
		{name: "by a new account from the address of before: a line, and not apart",
			events: []made{before, {at: 10, ip: runner, account: other, action: newUser}},
			want:   Suspicious, lines: []string{"10 198.51.100.7: new account"}},
		{name: "the same action four times, and one of them from a new address",
			events: []made{before, {at: 10, ip: runner, action: newKey}, {at: 11, ip: thief, action: newKey}, {at: 12, ip: runner, action: newKey}, {at: 13, ip: runner, action: newUser}},
			want:   Suspicious, lines: []string{"11 203.0.113.66: new address"},
			apart: []string{"10 198.51.100.7: new key = as before", "12 198.51.100.7: new key = as before", "13 198.51.100.7: new member = as before"}},
		{name: "from the team's own address, which the log does not show before",
			events: []made{before, {at: 10, ip: office, action: newKey}}, own: []string{office + "/32"},
			want: AsBefore, apart: []string{"10 198.51.100.31: new key = as before"}},
		{name: "from the team's own address, with nothing earlier",
			events: []made{{at: 10, ip: office, action: newKey}}, own: []string{"198.51.100.0/24"},
			want: AsBefore, apart: []string{"10 198.51.100.31: new key = as before"}},
		{name: "nothing earlier to compare with",
			events: []made{{at: 10, ip: runner, action: newKey}, {at: 11, ip: runner}},
			want:   Unknown, apart: []string{"10 198.51.100.7: new key = nothing earlier to compare with"}},
		{name: "only refused actions earlier is nothing to compare with",
			events: []made{{at: -600, ip: runner, refused: true}, {at: 10, ip: runner, action: newKey}},
			want:   Unknown, apart: []string{"10 198.51.100.7: new key = nothing earlier to compare with"}},
		{name: "no address, and the account did the same without one before",
			events: []made{before, {at: -500, action: newUser}, {at: 10, action: newUser}},
			want:   AsBefore, apart: []string{"10 : new member = as before, by account only"}},
		{name: "no address, and the account did nothing like it before: a line, and not apart",
			events: []made{before, {at: 10, action: newUser}},
			want:   Unknown, lines: []string{"10 : no address"}},
		{name: "from an address that used a trap key: a line, and not apart",
			events: []made{before, {at: 10, ip: runner, action: newKey}}, extra: []activity.Event{trapUse(5, runner)},
			want: Suspicious, lines: []string{"5 198.51.100.7: trap key used", "10 198.51.100.7: address used a trap key"}},
		{name: "from an address that used a trap key later: a line, and not apart",
			events: []made{before, {at: 3, ip: runner, action: newKey}}, extra: []activity.Event{trapUse(5, runner)},
			want: Suspicious, lines: []string{"3 198.51.100.7: address used a trap key", "5 198.51.100.7: trap key used"}},
		{name: "another source is judged by its own log",
			events: []made{before, {at: -590, ip: runner, source: activity.GitHub, account: "acme-build-bot", action: "git.clone"},
				{at: 10, ip: runner, source: activity.GitHub, account: "acme-build-bot", action: "git.push"},
				{at: 20, ip: runner, source: activity.GitHub, account: "acme-build-bot", action: "packages.package_published"},
				// An operation of GitHub is of no kind in the log of the cloud.
				{at: 30, ip: runner, action: "git.push"}},
			want:  AsBefore,
			apart: []string{"10 198.51.100.7: code push = as before", "20 198.51.100.7: package release = as before"}},
	} {
		var events []activity.Event
		for _, m := range c.events {
			events = append(events, m.event())
		}
		events = append(events, c.extra...)
		opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
		for _, own := range c.own {
			opts.Own = append(opts.Own, netip.MustParsePrefix(own))
		}
		report, err := Of(events, opts)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.lines == nil {
			c.lines = []string{}
		}
		if c.apart == nil {
			c.apart = []string{}
		}
		if got := shorts(report); !reflect.DeepEqual(got, c.lines) {
			t.Errorf("%s: the lines are %q, expected %q", c.name, got, c.lines)
		}
		if got := briefs(report); !reflect.DeepEqual(got, c.apart) {
			t.Errorf("%s: apart from them are %q, expected %q", c.name, got, c.apart)
		}
		if report.State != c.want {
			t.Errorf("%s: the report is %s, expected %s", c.name, report.State, c.want)
		}
	}
}

// The finding is a separate one. A record gives the same lines, the same
// counts and states of its sources and the same state when its actions
// of a kind that spreads an attack are replaced by harmless ones, and
// then nothing is kept apart; every action of such a kind since the
// incident began is a line or is kept apart, and none is both; and the
// check of the exposed keys says of the record what it said.
func TestWhatIsKeptApartChangesNothingElse(t *testing.T) {
	opts := keyuse.Options{Since: since, Until: until, Logs: sampleLogs()}
	events := sampleRecord(t)
	// The build makes a key, a member and a release from its own machine
	// after the incident began, beside what the record holds.
	events = append(events,
		made{at: 30, ip: runner, action: "iam:CreateAccessKey"}.event(),
		made{at: 31, ip: runner, action: "iam:CreateUser", refused: true}.event(),
		made{at: 32, ip: runner, action: "ecr:PutImage"}.event(),
		made{at: 33, ip: runner, source: activity.GitHub, account: "acme-build-bot", action: "git.push"}.event())
	given := append([]activity.Event(nil), events...)
	with, err := Of(events, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, given) {
		t.Errorf("the timeline changed the record")
	}
	if got, want := briefs(with), []string{
		"18 198.51.100.7: code push = as before",
		"30 198.51.100.7: new key = as before",
		"31 198.51.100.7: new member = as before, refused",
		"32 198.51.100.7: package release = as before",
		"33 198.51.100.7: code push = as before",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("apart from the timeline:\n got %q\nwant %q", got, want)
	}

	// Each action of such a kind since the incident began is in one of
	// the two, once.
	in := map[string]int{}
	say := func(at time.Time, source, action, account, ip string) string {
		return strings.Join([]string{at.Format(time.RFC3339Nano), source, action, account, ip}, " ")
	}
	for _, line := range with.Lines {
		if line.Spread != "" {
			in[say(line.At, line.Source, line.Action, line.Account, line.IP)]++
		}
	}
	listed := len(in)
	for _, u := range with.Unlisted {
		in[say(u.At, u.Source, u.Action, u.Account, u.IP)]++
	}
	such := 0
	for _, e := range events {
		if e.At.Before(since) || SpreadOf(e.Source, e.Action) == "" {
			continue
		}
		such++
		if n := in[say(e.At, e.Source, e.Action, e.Account, e.IP)]; n != 1 {
			t.Errorf("%s %s at %s is %d times among the lines and what is kept apart", e.Source, e.Action, e.At.Format("15:04:05"), n)
		}
	}
	if such != 8 || listed != 3 || len(in) != such {
		t.Errorf("%d actions of such a kind since the incident began, %d of them lines, %d in the two together", such, listed, len(in))
	}

	// The same record with harmless actions in the places of those that
	// are kept apart: nothing is kept apart, and all else is the same.
	harmless := map[string]string{activity.GitHub: "git.fetch", activity.AWS: "iam:ListUsers"}
	plain := append([]activity.Event(nil), events...)
	changed := 0
	for i, e := range plain {
		if !e.At.Before(since) && (e.IP == runner) && SpreadOf(e.Source, e.Action) != "" {
			plain[i].Action = harmless[e.Source]
			changed++
		}
	}
	without, err := Of(plain, opts)
	if err != nil {
		t.Fatal(err)
	}
	if changed != 5 || len(without.Unlisted) != 0 {
		t.Fatalf("%d actions were changed, and %d are still kept apart", changed, len(without.Unlisted))
	}
	with.Unlisted = without.Unlisted
	if !reflect.DeepEqual(with, without) {
		t.Errorf("but for what is kept apart, the two timelines differ:\n%+v\n%+v", with, without)
	}

	// And the timeline of the record alone has the lines, the sources and
	// the state it had before anything was kept apart.
	sample := sampleReport(t)
	if len(sample.Lines) != 17 || sample.State != Suspicious || sample.TrapUses != 1 || !reflect.DeepEqual(briefs(sample), []string{"18 198.51.100.7: code push = as before"}) {
		t.Errorf("the made-up record: %d lines, %s, apart %q", len(sample.Lines), sample.State, briefs(sample))
	}
	if aws := source(t, sample, activity.AWS); aws.Judged != 14 || aws.Suspicious != 10 || aws.AsBefore != 4 || aws.Refused != 2 {
		t.Errorf("the source of the cloud account: %+v", aws)
	}
	if github := source(t, sample, activity.GitHub); github.Judged != 5 || github.Suspicious != 3 || github.AsBefore != 1 || github.NotCompared != 1 {
		t.Errorf("the source of GitHub: %+v", github)
	}
}

// What is kept apart is traced to its event as a line is, the timeline
// is the same whichever way it is made, and what is kept apart comes in
// the order it happened whatever order the record is in.
func TestEachActionKeptApartIsTracedToItsEvent(t *testing.T) {
	events := sampleRecord(t)
	// Two actions of one moment that differ only in what the timeline
	// does not read.
	twin := made{at: 40, ip: runner, action: "iam:CreateAccessKey"}.event()
	second := twin
	twin.ID, second.ID = "made-up-twin-1", "made-up-twin-2"
	events = append(events, twin, second, made{at: 50, ip: runner, action: "ecr:PutImage", refused: true}.event())
	opts := keyuse.Options{Since: since, Until: until, Logs: sampleLogs()}
	want, err := Of(events, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(want.Unlisted) != 4 {
		t.Fatalf("%d actions are kept apart", len(want.Unlisted))
	}

	random := rand.New(rand.NewSource(7))
	for round := 0; round < 20; round++ {
		random.Shuffle(len(events), func(i, j int) { events[i], events[j] = events[j], events[i] })
		got, from, aside, err := TracedWhole(events, opts)
		if err != nil {
			t.Fatal(err)
		}
		lines, traced, err := Traced(events, opts)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(lines, want) || !reflect.DeepEqual(traced, from) {
			t.Fatalf("the timeline differs with how it is made")
		}
		if len(aside) != len(got.Unlisted) || len(from) != len(got.Lines) {
			t.Fatalf("%d actions apart and %d events, %d lines and %d events", len(got.Unlisted), len(aside), len(got.Lines), len(from))
		}
		used := map[int]bool{}
		for _, event := range from {
			used[event] = true
		}
		for i, u := range got.Unlisted {
			if aside[i] < 0 || aside[i] >= len(events) || used[aside[i]] {
				t.Fatalf("action %d apart is traced to event %d, which is a line or is traced to twice", i+1, aside[i])
			}
			used[aside[i]] = true
			e := events[aside[i]]
			resource, _ := place(e.Resource)
			if !u.At.Equal(e.At) || u.Source != e.Source || u.IP != e.IP || u.Refused != e.Refused ||
				u.Action != operation(e.Action) || u.Account != identity(e.Account) || u.Resource != resource || u.Spread != SpreadOf(e.Source, e.Action) {
				t.Fatalf("action %d apart, %+v, is traced to %+v", i+1, u, e)
			}
			if i > 0 && u.At.Before(got.Unlisted[i-1].At) {
				t.Fatalf("action %d apart is earlier than the one before it", i+1)
			}
		}
	}

	// What cannot be put in a timeline is traced to nothing.
	events[3].Source = "somewhere"
	if got, from, aside, err := TracedWhole(events, opts); err == nil || from != nil || aside != nil || !reflect.DeepEqual(got, Report{}) {
		t.Errorf("an event of no source gave %v, %v, %v and %+v", err, from, aside, got)
	}
	got, from, aside, err := TracedWhole(nil, keyuse.Options{Since: since, Until: until})
	if err != nil || len(from) != 0 || len(aside) != 0 || got.Unlisted == nil || len(got.Unlisted) != 0 {
		t.Errorf("no events gave %v, %v, %v and %+v", err, from, aside, got)
	}
}

// What is kept apart is held to what a line is held to: it has a place
// for what a line says of an action, for its kind and for why it is not
// listed, and for nothing else; the name of a secret or a key is left
// out of its texts; and a record that holds something shaped like a
// secret gives nothing.
func TestWhatIsKeptApartHoldsNoKeyAndNoSecret(t *testing.T) {
	var got []string
	kept := reflect.TypeOf(Unlisted{})
	for i := 0; i < kept.NumField(); i++ {
		got = append(got, strings.Split(kept.Field(i).Tag.Get("json"), ",")[0])
	}
	want := []string{"at", "source", "action", "account", "ip", "resource", "secret_or_key_name_left_out", "refused", "could_spread", "not_listed"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("an action that is kept apart holds %v", got)
	}

	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	usual := made{at: -600, ip: runner}.event()
	push := made{at: 10, ip: runner, action: "lambda:UpdateFunctionCode20150331v2 " + accessKey}.event()
	push.Resource = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/payments-db"
	push.KeyID, push.Agent, push.ID = accessKey, "made-up-tool/1.0", "made-up-entry-1"
	report, err := Of([]activity.Event{usual, push}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Lines) != 0 || len(report.Unlisted) != 1 {
		t.Fatalf("%d lines, and %d actions kept apart", len(report.Lines), len(report.Unlisted))
	}
	u := report.Unlisted[0]
	if u.Action != "lambda:UpdateFunctionCode20150331v2 [removed]" || u.Spread != CodePushed || !u.NameLeftOut || u.Resource != "arn:aws:secretsmanager:eu-west-1:123456789012" {
		t.Errorf("kept apart: %+v", u)
	}
	if text := fmt.Sprintf("%+v", report); strings.Contains(text, accessKey) || strings.Contains(text, "payments-db") || strings.Contains(text, "made-up-tool") || strings.Contains(text, "made-up-entry") {
		t.Errorf("the report holds a key, the name of a secret, a program or an entry: %s", text)
	}

	// The key, the program and the entry of the event are not read.
	bare := push
	bare.KeyID, bare.Agent, bare.ID = "", "", ""
	without, err := Of([]activity.Event{usual, bare}, opts)
	if err != nil || !reflect.DeepEqual(without, report) {
		t.Errorf("without the key, the program and the entry the timeline differs (%v):\n%+v\n%+v", err, without, report)
	}

	// An event that holds a token gives no timeline, and nothing apart.
	token := "ghp_" + strings.Repeat("q7RtY2uWx9ZaB4cD", 2) + "1234"
	push.Agent = "curl/8.4.0 " + token
	refused, err := Of([]activity.Event{usual, push}, opts)
	if err == nil || strings.Contains(err.Error(), token) || !reflect.DeepEqual(refused, Report{}) {
		t.Errorf("an event with a token gave %v and %+v", err, refused)
	}
}
