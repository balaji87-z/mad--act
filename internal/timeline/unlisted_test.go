package timeline

import (
	"encoding/json"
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
						Refused: refused, Spread: kind, NotListed: LikeBefore, Operation: FirstTime}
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

// What is kept apart was done since the incident began. An action of
// such a kind from before it is what is usual, and is nowhere. The one
// action from before it that is judged is an action from an address
// that had used a trap key: it stands out by that alone, so it is a
// line, marked as early, and is never kept apart.
func TestWhatIsKeptApartWasDoneSinceTheIncidentBegan(t *testing.T) {
	const newKey = "iam:CreateAccessKey"
	events := []activity.Event{
		made{at: -600, ip: runner}.event(),
		// By the build, before the incident began, to the minute before.
		made{at: -100, ip: runner, action: newKey}.event(),
		made{at: -1, ip: runner, action: newKey}.event(),
		// By the build, at the moment it began.
		made{at: 0, ip: runner, action: newKey}.event(),
		// An address that used a trap key five hours before the time
		// given: what it did before that, at that moment and after it.
		made{at: -400, ip: thief, action: newKey}.event(),
		trapUse(-300, thief),
		made{at: -300, ip: thief, action: newKey}.event(),
		made{at: -200, ip: thief, action: newKey, refused: true}.event(),
	}
	report := kept(t, "actions from before the incident began", events, keyuse.Options{Since: since, Until: until, Logs: whole()})

	if got, want := briefs(report), []string{"0 198.51.100.7: new key = as before"}; !reflect.DeepEqual(got, want) {
		t.Errorf("apart from the lines are %q, expected %q", got, want)
	}
	want := []string{
		"-300 203.0.113.66: address used a trap key, early",
		"-300 203.0.113.66: trap key used, early",
		"-200 203.0.113.66: address used a trap key, refused, early",
	}
	if got := shorts(report); !reflect.DeepEqual(got, want) {
		t.Fatalf("the lines are %q, expected %q", got, want)
	}
	if done, tried := report.Lines[0], report.Lines[2]; done.Spread != KeyMade || !done.MayHaveSpread() || tried.Spread != KeyMade || tried.MayHaveSpread() {
		t.Errorf("the early lines: %+v and %+v", done, tried)
	}
	if aws := source(t, report, activity.AWS); aws.Judged != 3 || aws.Suspicious != 2 || aws.Refused != 1 || aws.AsBefore != 1 || aws.Before.Events != 4 {
		t.Errorf("the source: %+v", aws)
	}
}

// "As before" is said of the account and the address. Each action that
// is kept apart also says whether the log shows the same operation by
// the same account before the incident began, from any address: a
// build's account that made its first key after the incident is not
// doing what it did before. Each case is a small made-up record of the
// cloud account with one or two such actions after the incident began.
func TestAnActionKeptApartSaysWhetherItsAccountDidTheSameBefore(t *testing.T) {
	const newKey = "iam:CreateAccessKey"
	before := made{at: -600, ip: runner}
	own := []string{"192.0.2.0/24"}
	for _, c := range []struct {
		name   string
		events []made
		extra  []activity.Event
		own    []string
		want   []string
	}{
		{name: "the account did the same before, from the same address",
			events: []made{before, {at: -500, ip: runner, action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: done before"}},
		{name: "the account did other things before, and never this",
			events: []made{before, {at: -500, ip: runner, action: "iam:CreateUser"}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: not done before"}},
		{name: "the account did the same before, from another of its addresses",
			events: []made{before, {at: -500, ip: office, action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: done before"}},
		{name: "the account did the same before, and the log gave no address for it",
			events: []made{before, {at: -500, action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: done before"}},
		{name: "another account did the same before, and this one did not",
			events: []made{before, {at: -500, ip: runner, account: other, action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: not done before"}},
		{name: "the account only tried the same before, and was refused",
			events: []made{before, {at: -500, ip: runner, action: newKey, refused: true}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: not done before"}},
		{name: "a refused try of what the account did before",
			events: []made{before, {at: -500, ip: runner, action: newKey}, {at: 10, ip: runner, action: newKey, refused: true}},
			want:   []string{"10 as before: done before, refused"}},
		{name: "a refused try of what the account never did",
			events: []made{before, {at: 10, ip: runner, action: newKey, refused: true}},
			want:   []string{"10 as before: not done before, refused"}},
		{name: "the minute before the incident began is before it",
			events: []made{before, {at: -1, ip: runner, action: newKey}, {at: 0, ip: runner, action: newKey}},
			want:   []string{"0 as before: done before"}},
		{name: "what was done since the incident began is not what was done before it",
			events: []made{before, {at: 0, ip: runner, action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"0 as before: not done before", "10 as before: not done before"}},
		{name: "the same account in other capitals",
			events: []made{before, {at: -500, ip: runner, account: strings.ToUpper(user), action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: done before"}},
		{name: "the same operation in other capitals, as one log writes it both ways",
			events: []made{before, {at: -500, ip: runner, action: "IAM:createaccesskey"}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: done before"}},
		{name: "a role under another session name is the same account",
			events: []made{{at: -600, ip: runner, account: role + "build-4411", action: newKey}, {at: 10, ip: runner, account: role + "build-4502", action: newKey}},
			want:   []string{"10 as before: done before"}},
		{name: "another role is another account",
			events: []made{{at: -600, ip: runner, account: role + "build-4411"}, {at: -590, ip: runner, account: strings.Replace(role, "release-publisher", "admin", 1) + "build-1", action: newKey},
				{at: 10, ip: runner, account: role + "build-4502", action: newKey}},
			want: []string{"10 as before: not done before"}},
		{name: "a name that only reads like the operation is another operation",
			events: []made{before, {at: -500, ip: runner, action: newKey + "s"}, {at: -499, ip: runner, action: "CreateAccessKey"}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: not done before"}},
		{name: "the same operation in the log of another source",
			events: []made{before, {at: -500, ip: runner, source: activity.GitHub, action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: not done before"}},

		{name: "an action that names no account, and someone did the same before",
			events: []made{before, {at: -500, ip: office, account: other, action: newKey}, {at: 10, ip: runner, account: "-", action: newKey}},
			want:   []string{"10 as before: done before"}},
		{name: "an action that names no account, and no one did the same before",
			events: []made{before, {at: 10, ip: runner, account: "-", action: newKey}},
			want:   []string{"10 as before: not done before"}},
		{name: "an account is not compared with what was done by no account",
			events: []made{before, {at: -500, ip: runner, account: "-", action: newKey}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 as before: not done before"}},

		{name: "no address, and the account did the same without one before",
			events: []made{before, {at: -500, action: newKey}, {at: 10, action: newKey}},
			want:   []string{"10 as before, by account only: done before"}},
		{name: "nothing earlier to compare with",
			events: []made{{at: 10, ip: runner, action: newKey}},
			want:   []string{"10 nothing earlier to compare with: nothing earlier to compare with"}},
		{name: "only refused actions earlier is nothing to compare with",
			events: []made{{at: -500, ip: runner, action: newKey, refused: true}, {at: 10, ip: runner, action: newKey}},
			want:   []string{"10 nothing earlier to compare with: nothing earlier to compare with"}},
		{name: "the team's own address, with nothing earlier",
			events: []made{{at: 10, ip: "192.0.2.44", action: newKey}}, own: own,
			want: []string{"10 as before: nothing earlier to compare with"}},
		{name: "the team's own address, and the account never did it",
			events: []made{before, {at: 10, ip: "192.0.2.44", action: newKey}}, own: own,
			want: []string{"10 as before: not done before"}},

		// What an address did from the moment it used a trap key is not
		// what was usual, also before the time given: it is a line, and
		// makes the operation no usual one for the account.
		{name: "the account did the same before only from an address that had used a trap key",
			events: []made{before, {at: -200, ip: thief, action: newKey}, {at: 10, ip: runner, action: newKey}},
			extra:  []activity.Event{trapUse(-300, thief)},
			want:   []string{"10 as before: not done before"}},
		{name: "the account did the same from an address before that address used a trap key",
			events: []made{before, {at: -400, ip: thief, action: newKey}, {at: 10, ip: runner, action: newKey}},
			extra:  []activity.Event{trapUse(-300, thief)},
			want:   []string{"10 as before: done before"}},
	} {
		events := append([]activity.Event(nil), c.extra...)
		for _, m := range c.events {
			events = append(events, m.event())
		}
		opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
		for _, prefix := range c.own {
			opts.Own = append(opts.Own, netip.MustParsePrefix(prefix))
		}
		report := kept(t, c.name, events, opts)
		got := []string{}
		for _, u := range report.Unlisted {
			text := fmt.Sprintf("%d %s: %s", int(u.At.Sub(since)/time.Minute), u.NotListed, u.Operation)
			if u.Refused {
				text += ", refused"
			}
			got = append(got, text)
			if u.Spread != KeyMade || u.FirstOfItsAccount() != (u.Operation == FirstTime) {
				t.Errorf("%s: kept apart is %+v", c.name, u)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: apart from the lines are %q, expected %q", c.name, got, c.want)
		}
	}
}

// Whether the operation was done before is said of what is kept apart
// and of nothing else. The same record with the earlier operation taken
// out of it, and another harmless one in its place, gives the same
// lines, the same counts and states and the same actions kept apart,
// but for that one word.
func TestWhetherTheOperationWasDoneBeforeChangesNothingElse(t *testing.T) {
	record := func(earlier string) []activity.Event {
		return []activity.Event{
			made{at: -600, ip: runner}.event(),
			made{at: -500, ip: runner, action: earlier}.event(),
			made{at: -400, action: earlier}.event(),
			made{at: 10, ip: runner, action: "iam:CreateAccessKey"}.event(),
			made{at: 11, ip: runner, action: "iam:CreateAccessKey", refused: true}.event(),
			made{at: 12, ip: runner, action: "ecr:PutImage"}.event(),
			made{at: 20, ip: thief, action: "iam:CreateAccessKey"}.event(),
			made{at: 30, action: "iam:CreateUser"}.event(),
		}
	}
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	done := kept(t, "the operation was done before", record("iam:CreateAccessKey"), opts)
	first := kept(t, "the operation was not done before", record("s3:PutObject"), opts)

	said := func(report Report) string {
		var out []string
		for _, u := range report.Unlisted {
			out = append(out, string(u.Operation))
		}
		return strings.Join(out, ", ")
	}
	if got, want := said(done), "done before, done before, not done before"; got != want {
		t.Errorf("with the operation done before: %s, expected %s", got, want)
	}
	if got, want := said(first), "not done before, not done before, not done before"; got != want {
		t.Errorf("with the operation not done before: %s, expected %s", got, want)
	}
	if len(done.Lines) != 2 || done.State != Suspicious {
		t.Fatalf("the record gives %d lines and is %s: the test shows little", len(done.Lines), done.State)
	}
	for i := range first.Unlisted {
		first.Unlisted[i].Operation = done.Unlisted[i].Operation
	}
	if !reflect.DeepEqual(done, first) {
		t.Errorf("but for whether the operation was done before, the two timelines differ:\n%+v\n%+v", done, first)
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
	if such != 9 || listed != 4 || len(in) != such {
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
	with.Unlisted, with.Followed = without.Unlisted, without.Followed
	if !reflect.DeepEqual(with, without) {
		t.Errorf("but for what is kept apart, the two timelines differ:\n%+v\n%+v", with, without)
	}

	// And the timeline of the record alone has the lines, the sources and
	// the state it had before anything was kept apart.
	sample := sampleReport(t)
	if len(sample.Lines) != 20 || sample.State != Suspicious || sample.TrapUses != 1 || !reflect.DeepEqual(briefs(sample), []string{"18 198.51.100.7: code push = as before"}) {
		t.Errorf("the made-up record: %d lines, %s, apart %q", len(sample.Lines), sample.State, briefs(sample))
	}
	if aws := source(t, sample, activity.AWS); aws.Judged != 14 || aws.Suspicious != 10 || aws.AsBefore != 4 || aws.Refused != 2 {
		t.Errorf("the source of the cloud account: %+v", aws)
	}
	if github := source(t, sample, activity.GitHub); github.Judged != 8 || github.Suspicious != 6 || github.AsBefore != 1 || github.NotCompared != 1 {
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
// for what a line says of an action, for its kind, for why it is not
// listed and for whether its operation was done before, and for nothing
// else; the name of a secret or a key is left
// out of its texts; and a record that holds something shaped like a
// secret gives nothing.
func TestWhatIsKeptApartHoldsNoKeyAndNoSecret(t *testing.T) {
	var got []string
	kept := reflect.TypeOf(Unlisted{})
	for i := 0; i < kept.NumField(); i++ {
		got = append(got, strings.Split(kept.Field(i).Tag.Get("json"), ",")[0])
	}
	want := []string{"at", "source", "action", "account", "ip", "resource", "secret_or_key_name_left_out", "refused", "could_spread", "not_listed", "operation_before_the_incident"}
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

	// Whether the operation was done before is told from its name, and
	// is one of three words: nothing of the log is in it. The same
	// operation before the incident, with the ID of another key after its
	// name and done with another key, is the same operation.
	if u.Operation != FirstTime {
		t.Errorf("the operation was %q", u.Operation)
	}
	otherKey := "AKIA" + "I44QH8DHBEXAMPLE"
	once := made{at: -500, ip: runner, action: "lambda:UpdateFunctionCode20150331v2 " + otherKey}.event()
	once.KeyID, once.Agent, once.ID = otherKey, "another-made-up-tool/2.0", "made-up-entry-0"
	again, err := Of([]activity.Event{usual, once, push}, opts)
	if err != nil || len(again.Lines) != 0 || len(again.Unlisted) != 1 {
		t.Fatalf("with the same operation before: %v, %+v", err, again)
	}
	if was := again.Unlisted[0]; was.Operation != DoneBefore || was.Action != u.Action || was.Resource != u.Resource {
		t.Errorf("with the same operation before, kept apart: %+v", was)
	}
	asJSON, err := json.Marshal(again)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{accessKey, otherKey, "payments-db", "made-up-tool", "made-up-entry"} {
		if strings.Contains(string(asJSON), secret) || strings.Contains(fmt.Sprintf("%+v", again), secret) {
			t.Errorf("the report holds a key, the name of a secret, a program or an entry: %s", asJSON)
		}
	}
	for _, earlier := range []Earlier{DoneBefore, FirstTime, NoEarlier} {
		if NamesKey(string(earlier)) || activity.Clean(string(earlier)) != string(earlier) {
			t.Errorf("%q reads like a key or a secret", earlier)
		}
	}

	// An event that holds a token gives no timeline, and nothing apart.
	token := "ghp_" + strings.Repeat("q7RtY2uWx9ZaB4cD", 2) + "1234"
	push.Agent = "curl/8.4.0 " + token
	refused, err := Of([]activity.Event{usual, push}, opts)
	if err == nil || strings.Contains(err.Error(), token) || !reflect.DeepEqual(refused, Report{}) {
		t.Errorf("an event with a token gave %v and %+v", err, refused)
	}
}

// kept makes the timeline of a small made-up record, and checks what
// holds of every timeline: each action that is kept apart is of a kind,
// may have spread an attack unless it was refused, and is no line.
func kept(t *testing.T, name string, events []activity.Event, opts keyuse.Options) Report {
	t.Helper()
	report, err := Of(events, opts)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if report.Unlisted == nil || report.Lines == nil {
		t.Errorf("%s: the lines or what is kept apart are no list", name)
	}
	listed := map[Unlisted]bool{}
	for _, line := range report.Lines {
		listed[Unlisted{At: line.At, Source: line.Source, Action: line.Action, Account: line.Account, IP: line.IP, Resource: line.Resource, Refused: line.Refused}] = true
	}
	for _, u := range report.Unlisted {
		if u.Spread == "" || u.NotListed == "" || u.MayHaveSpread() == u.Refused || u.At.Before(since) {
			t.Errorf("%s: kept apart is %+v", name, u)
		}
		// Whether the operation was done before is said of each, and
		// agrees with why the action is not listed: with nothing earlier
		// it cannot be said, and an action that is as before by its
		// account only is the same operation by the same account.
		switch earlier := u.Operation; {
		case earlier != DoneBefore && earlier != FirstTime && earlier != NoEarlier,
			u.FirstOfItsAccount() != (earlier == FirstTime),
			u.NotListed == NothingEarlier && earlier != NoEarlier,
			u.NotListed == LikeBeforeByAccount && earlier != DoneBefore:
			t.Errorf("%s: kept apart %s, with its operation %q", name, u.NotListed, earlier)
		}
		u.Spread, u.NotListed, u.Operation = "", "", ""
		if listed[u] {
			t.Errorf("%s: an action is a line and is kept apart too: %+v", name, u)
		}
	}
	return report
}

// Previously excluded actions. What the timeline leaves out is left out
// for more than one reason: the account is the same under another
// spelling or another session, the action names no account, or the logs
// are not whole. In each case the action of a kind that spreads an
// attack is found, and the lines, the counts and the state of the source
// are what they are without it.
func TestWhatIsLeftOutIsLookedThroughWhateverItWasLeftOutFor(t *testing.T) {
	const end = 505
	const newKey, release = "iam:CreateAccessKey", "ecr:PutImage"
	const bot = "acme-build-bot"
	before := made{at: -600, ip: runner}
	secondBefore := made{at: 0, ip: runner, action: release}.event()
	secondBefore.At = secondBefore.At.Add(-time.Second)
	for _, c := range []struct {
		name    string
		events  []made
		extra   []activity.Event
		logs    []keyuse.Log
		source  string
		want    State
		why     string
		lines   []string
		apart   []string
		account string
	}{
		{name: "a role taken on for another session, from the address of before",
			events: []made{{at: -600, ip: runner, account: role + "build-4711"}, {at: 10, ip: runner, account: role + "build-4712", action: release}},
			want:   AsBefore, apart: []string{"10 198.51.100.7: package release = as before"}, account: role + "build-4712"},
		{name: "the same role from a new address: a line, and not apart",
			events: []made{{at: -600, ip: runner, account: role + "build-4711"}, {at: 10, ip: thief, account: role + "build-4712", action: release}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
		{name: "a login written in other capitals",
			events: []made{{at: -600, ip: runner, source: activity.GitHub, account: bot, action: "git.clone"},
				{at: 10, ip: runner, source: activity.GitHub, account: "Acme-Build-Bot", action: "git.push"}},
			source: activity.GitHub, want: AsBefore, apart: []string{"10 198.51.100.7: code push = as before"}, account: "Acme-Build-Bot"},
		{name: "an action that names no account, from an address of before",
			events: []made{before, {at: 10, ip: runner, account: "-", action: newKey}},
			want:   AsBefore, apart: []string{"10 198.51.100.7: new key = as before"}},
		{name: "an action that names no account, from a new address: a line, and not apart",
			events: []made{before, {at: 10, ip: thief, account: "-", action: newKey}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
		{name: "an address of the newer kind",
			events: []made{{at: -600, ip: "2001:db8::7"}, {at: 10, ip: "2001:db8::7", action: newKey}},
			want:   AsBefore, apart: []string{"10 2001:db8::7: new key = as before"}},
		{name: "another address of the same network is not the address of before",
			events: []made{{at: -600, ip: "2001:db8::7"}, {at: 10, ip: "2001:db8::8", action: newKey}},
			want:   Suspicious, lines: []string{"10 2001:db8::8: new address"}},

		// What the logs lack changes what the source can say, and not
		// what is kept apart.
		{name: "a log that stops early",
			events: []made{before, {at: 10, ip: runner, action: newKey}}, logs: []keyuse.Log{awsLog(-900, 300)},
			want: Unknown, why: PartLog, apart: []string{"10 198.51.100.7: new key = as before"}},
		{name: "an entry of the log that could not be read",
			events: []made{before, {at: 10, ip: runner, action: newKey}}, logs: []keyuse.Log{awsLog(-900, end, after(20))},
			want: Unknown, why: UnreadEntries, apart: []string{"10 198.51.100.7: new key = as before"}},
		{name: "no log that says what it covers",
			events: []made{before, {at: 10, ip: runner, action: newKey}}, logs: []keyuse.Log{},
			want: Unknown, why: NoLog, apart: []string{"10 198.51.100.7: new key = as before"}},
		{name: "a log that stops early, and nothing earlier",
			events: []made{{at: 10, ip: runner, action: newKey}}, logs: []keyuse.Log{awsLog(-900, 300)},
			want: Unknown, why: PartLog, apart: []string{"10 198.51.100.7: new key = nothing earlier to compare with"}},

		// The record is judged to its last event.
		{name: "at the end of the time to check, and after it",
			events: []made{before, {at: end, ip: runner, action: newKey}, {at: end + 30, ip: runner, action: release}, {at: end + 31, ip: thief, action: release}},
			want:   Suspicious, lines: []string{"536 203.0.113.66: new address"},
			apart: []string{"505 198.51.100.7: new key = as before", "535 198.51.100.7: package release = as before"}},
		{name: "a second before the incident began is before it",
			events: []made{before, {at: 0, ip: runner, action: newKey}}, extra: []activity.Event{secondBefore},
			want: AsBefore, apart: []string{"0 198.51.100.7: new key = as before"}},
	} {
		var events []activity.Event
		for _, m := range c.events {
			events = append(events, m.event())
		}
		events = append(events, c.extra...)
		opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
		if c.logs != nil {
			opts.Logs = c.logs
		}
		if c.source == "" {
			c.source = activity.AWS
		}
		report := kept(t, c.name, events, opts)
		_, _, aside, err := TracedWhole(events, opts)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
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
		if s := source(t, report, c.source); s.State != c.want || s.Why != c.why {
			t.Errorf("%s: the source is %s (%s), expected %s (%s)", c.name, s.State, s.Why, c.want, c.why)
		}
		if c.account != "" && (len(report.Unlisted) != 1 || report.Unlisted[0].Account != c.account) {
			t.Errorf("%s: the account is not kept as the log writes it: %+v", c.name, report.Unlisted)
		}

		// The same record with an action of no kind in the place of each
		// one that is kept apart says the same of everything else.
		plain := append([]activity.Event(nil), events...)
		for _, event := range aside {
			plain[event].Action = usualAction[plain[event].Source]
		}
		without := kept(t, c.name, plain, opts)
		if len(without.Unlisted) != 0 {
			t.Errorf("%s: with harmless actions, %d are still kept apart", c.name, len(without.Unlisted))
		}
		report.Unlisted, report.Followed = without.Unlisted, without.Followed
		if !reflect.DeepEqual(report, without) {
			t.Errorf("%s: but for what is kept apart, the two timelines differ:\n%+v\n%+v", c.name, report, without)
		}
	}
}

// Refused operations. An action that the source turned down is kept
// apart like one that went through, and is said to be refused: it was
// tried, and made nothing. A refusal before the incident makes nothing
// usual: an address, an account or an action that was only ever turned
// away is still new afterwards, so what comes from it is a line and is
// not kept apart.
func TestARefusedActionIsKeptApartAsTriedAndMakesNothingUsual(t *testing.T) {
	const newKey, newUser = "iam:CreateAccessKey", "iam:CreateUser"
	before := made{at: -600, ip: runner}
	for _, c := range []struct {
		name    string
		events  []made
		own     []string
		want    State
		lines   []string
		apart   []string
		refused int // how many lines were refused
	}{
		{name: "refused, from the team's own address",
			events: []made{before, {at: 10, ip: office, action: newKey, refused: true}}, own: []string{office + "/32"},
			want: AsBefore, apart: []string{"10 198.51.100.31: new key = as before, refused"}},
		{name: "refused, with nothing earlier",
			events: []made{{at: 10, ip: runner, action: newKey, refused: true}, {at: 11, ip: runner}},
			want:   Unknown, apart: []string{"10 198.51.100.7: new key = nothing earlier to compare with, refused"}},
		{name: "refused, without an address, as the account did before",
			events: []made{before, {at: -500, action: newUser}, {at: 10, action: newUser, refused: true}},
			want:   AsBefore, apart: []string{"10 : new member = as before, by account only, refused"}},
		{name: "refused and gone through at one moment: both, the one that went through first",
			events: []made{before, {at: 10, ip: runner, action: newKey, refused: true}, {at: 10, ip: runner, action: newKey}},
			want:   AsBefore, apart: []string{"10 198.51.100.7: new key = as before", "10 198.51.100.7: new key = as before, refused"}},
		{name: "every try refused, and one of them from a new address",
			events: []made{before, {at: 10, ip: runner, action: newKey, refused: true}, {at: 11, ip: thief, action: newKey, refused: true}, {at: 12, ip: runner, action: newUser, refused: true}},
			want:   Suspicious, lines: []string{"11 203.0.113.66: new address, refused"}, refused: 1,
			apart: []string{"10 198.51.100.7: new key = as before, refused", "12 198.51.100.7: new member = as before, refused"}},
		{name: "a refused action of no kind is in neither",
			events: []made{before, {at: 10, ip: runner, action: "iam:DeleteAccessKey", refused: true}, {at: 11, ip: runner, action: "iam:ListUsers", refused: true}},
			want:   AsBefore},

		// What was only ever refused before the incident is not usual.
		{name: "an address that was turned away before is still new",
			events: []made{before, {at: -300, ip: thief, action: newKey, refused: true}, {at: 10, ip: thief, action: newKey}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
		{name: "an account that was turned away before is still new",
			events: []made{before, {at: -300, ip: runner, account: other, action: newUser, refused: true}, {at: 10, ip: runner, account: other, action: newUser}},
			want:   Suspicious, lines: []string{"10 198.51.100.7: new account"}},
		{name: "an action without an address that was turned away before is still not usual",
			events: []made{before, {at: -500, action: newUser, refused: true}, {at: 10, action: newUser}},
			want:   Unknown, lines: []string{"10 : no address"}},
		{name: "nothing but refusals earlier, and a refused try",
			events: []made{{at: -600, ip: runner, refused: true}, {at: 10, ip: runner, action: newKey, refused: true}},
			want:   Unknown, apart: []string{"10 198.51.100.7: new key = nothing earlier to compare with, refused"}},
		// The same that went through before makes it usual, so the
		// refusal is what decided the three cases above.
		{name: "an address that got through before is the address of before",
			events: []made{before, {at: -300, ip: thief, action: newKey}, {at: 10, ip: thief, action: newKey, refused: true}},
			want:   AsBefore, apart: []string{"10 203.0.113.66: new key = as before, refused"}},
	} {
		var events []activity.Event
		for _, m := range c.events {
			events = append(events, m.event())
		}
		opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
		for _, own := range c.own {
			opts.Own = append(opts.Own, netip.MustParsePrefix(own))
		}
		report := kept(t, c.name, events, opts)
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
		// A refusal that is kept apart is not counted with the refusals
		// of what stands out.
		if s := source(t, report, activity.AWS); report.State != c.want || s.Refused != c.refused || s.Suspicious != len(c.lines)-noAddress(report) {
			t.Errorf("%s: the report is %s, expected %s; the source counts %d refused of %d that stand out", c.name, report.State, c.want, s.Refused, s.Suspicious)
		}
	}

	// Whether an action that is kept apart was refused decides nothing
	// else: the made-up record, with the build's own actions after the
	// incident, gives the same timeline when one of them is turned from
	// gone through to refused or back, but for that word.
	events := append(sampleRecord(t),
		made{at: 30, ip: runner, action: "iam:CreateAccessKey"}.event(),
		made{at: 31, ip: runner, action: "iam:CreateUser", refused: true}.event(),
		made{at: 32, ip: runner, action: "ecr:PutImage"}.event())
	opts := keyuse.Options{Since: since, Until: until, Logs: sampleLogs()}
	want, _, aside, err := TracedWhole(events, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(want.Unlisted) != 4 || len(want.Lines) != 20 {
		t.Fatalf("%d lines, and %d actions kept apart", len(want.Lines), len(want.Unlisted))
	}
	for i := range want.Unlisted {
		turned := append([]activity.Event(nil), events...)
		turned[aside[i]].Refused = !turned[aside[i]].Refused
		got, err := Of(turned, opts)
		if err != nil {
			t.Fatal(err)
		}
		if got.Unlisted[i].Refused == want.Unlisted[i].Refused {
			t.Errorf("action %d apart: the refusal is not said", i+1)
		}
		got.Unlisted[i].Refused = want.Unlisted[i].Refused
		// A refused action made nothing, so nothing is followed from it.
		got.Followed = want.Followed
		if !reflect.DeepEqual(got, want) {
			t.Errorf("action %d apart: refused or not, the timelines differ in more than that:\n%+v\n%+v", i+1, got, want)
		}
	}
}

// noAddress is how many lines of a report could not be compared.
func noAddress(report Report) int {
	n := 0
	for _, line := range report.Lines {
		if !line.Compared() {
			n++
		}
	}
	return n
}

// lookalikes are names that read like the name of an operation and are
// not it: a letter more or less, a part more or less, or other marks
// between its parts. All are names the timeline keeps whole.
func lookalikes(name string) []string {
	out := []string{
		name + "s", name + "2", name + "d", name + "_v2", name + ".done", name + "/action", name + ":x", name + "-x",
		name + ".", name + "/", name + ":", name + "-", name + "_",
		"x" + name, "x." + name, "x:" + name, "x/" + name, "my-" + name,
		name[:len(name)-1], name[1:], name + name,
		strings.ReplaceAll(name, ":", "."), strings.ReplaceAll(name, ".", ":"), strings.ReplaceAll(name, "/", "."),
		strings.ReplaceAll(name, "_", "-"), strings.ReplaceAll(name, "_", ""), strings.ReplaceAll(name, ".", ""),
	}
	// Without its first part, and its first part alone.
	if at := strings.IndexAny(name, ".:/"); at > 0 {
		out = append(out, name[at+1:], name[:at])
	}
	// Without its last part, and its last part alone.
	if at := strings.LastIndexAny(name, ".:/"); at > 0 {
		out = append(out, name[:at], name[at+1:])
	}
	return out
}

// undone are operations each log does write, whose names read like one
// of the list: they read, list or take away what an operation of the
// list makes.
var undone = map[string][]string{
	activity.GitHub: {
		"git.clone", "git.fetch", "pull_request.close", "public_key.delete", "public_key.verify",
		"personal_access_token.access_revoked", "org_credential_authorization.revoke", "ssh_certificate_authority.destroy",
		"org.remove_member", "org.cancel_invitation", "org.remove_outside_collaborator", "repo.remove_member", "team.remove_member",
		"integration_installation.destroy", "org.oauth_app_access_denied", "packages.package_deleted", "packages.package_version_deleted",
	},
	activity.AWS: {
		"iam:DeleteAccessKey", "iam:ListAccessKeys", "iam:GetAccessKeyLastUsed", "iam:DeleteServiceSpecificCredential", "iam:ListSSHPublicKeys",
		"iam:DeleteSSHPublicKey", "iam:DeleteSigningCertificate", "iam:GetLoginProfile", "iam:DeleteLoginProfile",
		"ec2:DeleteKeyPair", "ec2:DescribeKeyPairs", "iam:DeleteUser", "iam:GetUser", "iam:ListUsers", "iam:DeleteRole", "iam:GetRole",
		"codecommit:GitPull", "lambda:GetFunction20150331v2", "lambda:DeleteFunction20150331", "lambda:ListFunctions20150331",
		"codeartifact:DescribePackageVersion", "codeartifact:DeletePackageVersions", "ecr:BatchGetImage", "ecr:BatchDeleteImage", "ecr:DescribeImages",
	},
	activity.GCP: {
		"google.iam.admin.v1.DeleteServiceAccountKey", "google.iam.admin.v1.ListServiceAccountKeys", "google.iam.admin.v1.GetServiceAccountKey",
		"google.api.apikeys.v2.ApiKeys.DeleteKey", "google.api.apikeys.v2.ApiKeys.GetKey", "google.api.apikeys.v2.ApiKeys.ListKeys",
		"google.iam.admin.v1.DeleteServiceAccount", "google.iam.admin.v1.GetServiceAccount", "cloudresourcemanager:GetIamPolicy",
		"google.iam.admin.v1.GetIAMPolicy", "google.cloud.run.v1.Services.GetService", "google.cloud.run.v1.Services.DeleteService",
		"google.cloud.run.v2.Services.GetService", "google.cloud.run.v2.Services.DeleteService", "artifactregistry:Docker-GetManifest",
		"artifactregistry:Docker-DeleteManifest",
	},
	activity.Azure: {
		"Microsoft.Storage/storageAccounts/listKeys/action", "Microsoft.Storage/storageAccounts/read",
		"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read",
		"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/delete",
		"Microsoft.Compute/sshPublicKeys/read", "Microsoft.Compute/sshPublicKeys/delete",
		"Microsoft.ContainerRegistry/registries/tokens/read", "Microsoft.ContainerRegistry/registries/tokens/delete",
		"Microsoft.Authorization/roleAssignments/read", "Microsoft.Authorization/roleAssignments/delete",
		"Microsoft.ManagedIdentity/userAssignedIdentities/read", "Microsoft.ManagedIdentity/userAssignedIdentities/delete",
		"Microsoft.Web/sites/read", "Microsoft.Web/sites/extensions/read", "Microsoft.Web/sites/extensions/delete",
		"Microsoft.Web/sites/deployments/read", "Microsoft.Web/sites/deployments/delete", "Microsoft.Web/sites/sourcecontrols/read",
		"Microsoft.Web/sites/functions/read", "Microsoft.Web/sites/functions/delete",
		"Microsoft.ContainerRegistry/registries/pull/read", "Microsoft.ContainerRegistry/registries/read",
	},
}

// Similar but unrelated operation names. An action is kept apart for the
// whole name of an operation of its own log, and for nothing that only
// reads like one: a name with a letter or a part more or less, the
// operation that undoes it, or an operation of another log. Done by the
// build from its own address such an action is in neither list, as it
// was; from a new address it is a line of no kind.
func TestANameThatOnlyReadsLikeAnOperationIsNotKeptApart(t *testing.T) {
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	tried, refused := 0, 0
	neither := func(src, name, why string) {
		t.Helper()
		tried++
		// A made-up name can read like a name and its value: "public_key"
		// with a colon and something after it. The record takes no such
		// action, and no timeline is made of it.
		if e := stolen(src, name, runner, false)[1]; e.Check() != nil {
			refused++
			if report, err := Of(stolen(src, name, runner, false), opts); err == nil || !reflect.DeepEqual(report, Report{}) {
				t.Errorf("%s %q (%s) is refused by the record, and gave %v and %+v", src, name, why, err, report)
			}
			return
		}
		if kind := SpreadOf(src, name); kind != "" {
			t.Errorf("%s %q (%s) is said to be a %s", src, name, why, kind)
		}
		report := kept(t, name, stolen(src, name, runner, false), opts)
		if s := source(t, report, src); len(report.Lines) != 0 || len(report.Unlisted) != 0 || report.State != AsBefore || s.AsBefore != 1 || s.Judged != 1 {
			t.Errorf("%s %q (%s) from the build's own address: %d lines, %d kept apart, the source %+v", src, name, why, len(report.Lines), len(report.Unlisted), s)
		}
		out := kept(t, name, stolen(src, name, thief, true), opts)
		if len(out.Lines) != 1 || out.Lines[0].Action != name || out.Lines[0].Spread != "" || len(out.Unlisted) != 0 {
			t.Errorf("%s %q (%s) from a new address: lines %+v, and %d kept apart", src, name, why, out.Lines, len(out.Unlisted))
		}
	}

	names, own := 0, 0
	for src, byKind := range spreading {
		for _, operations := range byKind {
			for _, name := range operations {
				names++
				for _, like := range lookalikes(name) {
					// A name without the mark that would be changed is
					// the name itself.
					if like == name {
						continue
					}
					// Two operations of the list differ in a part: one
					// is then no look-alike of the other.
					if _, listed := kinds[src][strings.ToLower(like)]; listed {
						own++
						continue
					}
					neither(src, like, "like "+name)
				}
				// An operation of this log is none in another.
				for _, elsewhere := range logged {
					if _, listed := kinds[elsewhere][strings.ToLower(name)]; !listed {
						neither(elsewhere, name, "an operation of "+src)
					}
				}
			}
		}
		for _, name := range undone[src] {
			neither(src, name, "reads, lists or takes away")
		}
		if len(undone[src]) < 15 {
			t.Errorf("%s: %d operations that undo one of the list were tried", src, len(undone[src]))
		}
	}
	if names < 60 || tried < 25*names || own > 5 || refused*50 > tried {
		t.Errorf("%d names were tried for %d operations, %d were left out as operations of the list and %d were refused by the record: the test shows little", tried, names, own, refused)
	}

	// The use of a trap key, and what is done in the trap-key listener's
	// record under the name of an operation, is of no kind.
	for _, name := range []string{activity.TrapKeyUsed, "git.push", "iam:CreateAccessKey"} {
		if kind := SpreadOf(activity.Trap, name); kind != "" {
			t.Errorf("%q in the record of the trap keys is said to be a %s", name, kind)
		}
	}

	// What is the same name stays the same operation: written in other
	// capitals, as Azure writes one operation in two ways, or with
	// something after it that the timeline removes.
	for src, byKind := range spreading {
		for kind, operations := range byKind {
			for _, name := range operations {
				for written, keptAs := range map[string]string{
					strings.ToUpper(name): strings.ToUpper(name),
					strings.ToLower(name): strings.ToLower(name),
					name + " (again)":     name + " " + removed,
				} {
					report := kept(t, written, stolen(src, written, runner, false), opts)
					if len(report.Lines) != 0 || len(report.Unlisted) != 1 || report.Unlisted[0].Spread != kind || report.Unlisted[0].Action != keptAs {
						t.Errorf("%s %q: %d lines, kept apart %+v, expected one %s written %q", src, written, len(report.Lines), report.Unlisted, kind, keptAs)
					}
				}
			}
		}
	}
}

// Duplicate events. An event that the record holds twice, as when two
// exports of a log overlap, is two actions to the timeline, so it is
// kept apart twice, and each of the two is traced to an event of its
// own. A record made of each event once (activity.Unique) gives each
// action once, and the timeline of the record without the copies. A
// copy never moves an action from the lines to what is kept apart or
// back, and changes no state.
func TestAnEventThatIsThereTwiceIsKeptApartTwiceUnlessTheRecordHoldsItOnce(t *testing.T) {
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	once := []activity.Event{
		made{at: -600, ip: runner}.event(),
		made{at: 10, ip: runner, action: "iam:CreateAccessKey"}.event(),
		made{at: 11, ip: runner, action: "ecr:PutImage", refused: true}.event(),
		made{at: 12, ip: thief, action: "iam:CreateUser"}.event(),
		made{at: 13, ip: runner, action: "s3:PutObject"}.event(),
	}
	want := kept(t, "each event once", once, opts)
	if got := briefs(want); !reflect.DeepEqual(got, []string{"10 198.51.100.7: new key = as before", "11 198.51.100.7: package release = as before, refused"}) || len(want.Lines) != 1 {
		t.Fatalf("each event once: %d lines, apart %q", len(want.Lines), got)
	}

	// Every event twice, as it stands.
	twice := append(append([]activity.Event(nil), once...), once...)
	both, from, aside, err := TracedWhole(twice, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := briefs(both); !reflect.DeepEqual(got, []string{
		"10 198.51.100.7: new key = as before", "10 198.51.100.7: new key = as before",
		"11 198.51.100.7: package release = as before, refused", "11 198.51.100.7: package release = as before, refused",
	}) {
		t.Errorf("every event twice: apart %q", got)
	}
	if got := shorts(both); !reflect.DeepEqual(got, []string{"12 203.0.113.66: new address", "12 203.0.113.66: new address"}) {
		t.Errorf("every event twice: the lines are %q", got)
	}
	traced := map[int]bool{}
	for _, event := range append(append([]int(nil), from...), aside...) {
		if traced[event] {
			t.Errorf("two actions are traced to event %d", event+1)
		}
		traced[event] = true
	}
	if len(traced) != 6 || both.State != want.State {
		t.Errorf("every event twice: %d events are traced to, and the report is %s", len(traced), both.State)
	}
	if s, w := source(t, both, activity.AWS), source(t, want, activity.AWS); s.State != w.State || s.Judged != 2*w.Judged || s.Suspicious != 2*w.Suspicious || s.AsBefore != 2*w.AsBefore || s.Before.Events != 2*w.Before.Events {
		t.Errorf("every event twice: the source is %+v, and once %+v", s, w)
	}

	// The record made of each event once: the copies are gone, in
	// whatever order they came and whatever zone a copy tells its time in.
	random := rand.New(rand.NewSource(5))
	for round := 0; round < 20; round++ {
		copies := append([]activity.Event(nil), once...)
		for _, e := range once {
			for n := random.Intn(3); n > 0; n-- {
				e.At = e.At.In(time.FixedZone("", 3600*(random.Intn(25)-12)))
				copies = append(copies, e)
			}
		}
		random.Shuffle(len(copies), func(i, j int) { copies[i], copies[j] = copies[j], copies[i] })
		if got := kept(t, "copies", activity.Unique(copies), opts); !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d: the record of each event once gives\n%+v\nand without the copies\n%+v", round, got, want)
		}
	}

	// Two entries of a log with the same ID are one event, whatever else
	// the second export says of it; with IDs of their own, two actions
	// that say the same are two.
	entry := func(id string) activity.Event {
		e := made{at: 10, ip: runner, action: "iam:CreateAccessKey"}.event()
		e.ID = id
		return e
	}
	again := entry("made-up-entry-1")
	again.Agent = "made-up-tool/2.0"
	// The build's push in the log of GitHub, under an ID that the log of
	// the cloud account uses too.
	cloned := made{at: -590, ip: runner, source: activity.GitHub, account: "acme-build-bot", action: "git.clone"}.event()
	pushed := made{at: 10, ip: runner, source: activity.GitHub, account: "acme-build-bot", action: "git.push"}.event()
	pushed.ID = "made-up-entry-1"
	for _, c := range []struct {
		name   string
		events []activity.Event
		want   int
	}{
		{"the same entry in two exports", []activity.Event{entry("made-up-entry-1"), again}, 1},
		{"two entries that say the same", []activity.Event{entry("made-up-entry-1"), entry("made-up-entry-2")}, 2},
		{"the same entry three times and another once", []activity.Event{entry("made-up-entry-1"), entry("made-up-entry-2"), again, entry("made-up-entry-1")}, 2},
		{"the same ID in the logs of two sources", []activity.Event{entry("made-up-entry-1"), pushed, again, pushed}, 2},
	} {
		record := activity.Unique(append([]activity.Event{once[0], cloned}, c.events...))
		report := kept(t, c.name, record, opts)
		if len(report.Unlisted) != c.want || len(report.Lines) != 0 || report.State != AsBefore {
			t.Errorf("%s: %d actions are kept apart, expected %d; %d lines, %s", c.name, len(report.Unlisted), c.want, len(report.Lines), report.State)
		}
	}

	// The made-up record, given twice and made of each event once, has
	// the timeline it has given once.
	sample := sampleRecord(t)
	doubled := activity.Unique(append(append([]activity.Event(nil), sample...), sample...))
	if got := kept(t, "the made-up record twice", doubled, keyuse.Options{Since: since, Until: until, Logs: sampleLogs()}); len(doubled) != len(sample) || !reflect.DeepEqual(got, sampleReport(t)) {
		t.Errorf("the made-up record twice: %d events for %d, and the timeline differs", len(doubled), len(sample))
	}
}
