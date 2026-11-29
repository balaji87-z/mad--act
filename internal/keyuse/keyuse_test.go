package keyuse

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
)

var update = flag.Bool("update", false, "rewrite testdata/keyuse/expected-findings.json from the current output")

const (
	record   = "../../testdata/keyuse/activity.jsonl"
	expected = "../../testdata/keyuse/expected-findings.json"
)

// Everything below is made up: the organisation, the keys, the addresses
// (from the ranges kept for examples) and what was done.
const (
	awsKey = "AKIAIOSFODNN7EXAMPLE"
	user   = "arn:aws:iam::123456789012:user/ci-deploy"
	runner = "198.51.100.7"
	thief  = "203.0.113.66"
)

// since is when the made-up incident began.
var since = time.Date(2026, 1, 12, 9, 35, 0, 0, time.UTC)

// The six exposed keys of the made-up record, with the state each one
// must come out in.
var exposed = []struct {
	key  Key
	want State
}{
	{Key{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: awsKey}, Unfamiliar},
	{Key{Name: "RELEASE_BOT_TOKEN", Source: activity.GitHub, KeyID: "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=", Account: "acme-build-bot"}, Unfamiliar},
	{Key{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: "3f2a1b0c-0000-4000-8000-0000000000aa"}, Tried},
	// The log names this token by its SHA-256 in base64; here it is in
	// hexadecimal.
	{Key{Name: "DOCS_TOKEN", Source: activity.GitHub, KeyID: "sha256:f1fc421f9c24e4c55dd2cbc7abdc0459fde29afdc56a1406886d2c3798291d02"}, Unknown},
	{Key{Name: "GCP_DEPLOY_KEY", Source: activity.GCP, KeyID: "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com/keys/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"}, Familiar},
	{Key{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: "AKIAI44QH8DHBEXAMPLE"}, NotUsed},
}

func sampleRecord(t *testing.T) []activity.Event {
	t.Helper()
	in, err := os.Open(record)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	events, err := activity.Read(in)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func sampleReport(t *testing.T) Report {
	t.Helper()
	var keys []Key
	for _, e := range exposed {
		keys = append(keys, e.key)
	}
	report, err := Check(sampleRecord(t), keys, Options{Since: since})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func find(t *testing.T, report Report, name string) Finding {
	t.Helper()
	for _, f := range report.Findings {
		if f.Key.Name == name {
			return f
		}
	}
	t.Fatalf("the report has no key %s", name)
	return Finding{}
}

// TestTheMadeUpRecord compares what the check says about the record in
// testdata/keyuse with expected-findings.json. Run "go test
// ./internal/keyuse -update" after an intended change, and read the
// difference.
func TestTheMadeUpRecord(t *testing.T) {
	report := sampleReport(t)
	got, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(expected, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(expected)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the findings differ from %s; run the tests with -update and read the difference\n%s", expected, got)
	}

	var order []string
	for _, f := range report.Findings {
		order = append(order, f.Key.Name+" "+f.State.String())
	}
	if got, want := strings.Join(order, ", "), "AWS_DEPLOY_KEY UNFAMILIAR, RELEASE_BOT_TOKEN UNFAMILIAR, AZURE_CREDENTIALS TRIED, DOCS_TOKEN UNKNOWN, GCP_DEPLOY_KEY FAMILIAR, AWS_BACKUP_KEY NOT USED"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, e := range exposed {
		if f := find(t, report, e.key.Name); f.State != e.want {
			t.Errorf("%s is %s, expected %s", e.key.Name, f.State, e.want)
		}
	}
	if report.Worst() != Unfamiliar {
		t.Errorf("the worst state is %s", report.Worst())
	}
}

// The key of the cloud account: the build used it as ever at 09:53, and
// from 10:31 it was used from an address it was never used from, which had
// used the trap key of the same build half a minute before. One of the
// four actions from there was refused. Hours later it was tried from a
// third address, and refused.
func TestAKeyUsedFromAnUnfamiliarAddress(t *testing.T) {
	f := find(t, sampleReport(t), "AWS_DEPLOY_KEY")
	if f.Before.Events != 8 || !reflect.DeepEqual(f.Before.Addresses, []string{runner, "198.51.100.8"}) || !reflect.DeepEqual(f.Before.Accounts, []string{user}) {
		t.Errorf("before: %+v", f.Before)
	}
	if f.Uses != 7 || f.AsBefore != 2 || len(f.Uncompared) != 0 || len(f.Unfamiliar) != 2 {
		t.Fatalf("got %+v", f)
	}
	first := f.Unfamiliar[0]
	want := Place{
		IP: thief, Account: user, NewIP: true, Trap: true, Refused: 1,
		Span:      Span{Events: 4, First: time.Date(2026, 1, 12, 10, 31, 7, 0, time.UTC), Last: time.Date(2026, 1, 12, 10, 36, 15, 0, time.UTC)},
		Actions:   []string{"sts:GetCallerIdentity", "iam:ListUsers", "secretsmanager:GetSecretValue", "s3:GetObject"},
		Resources: []string{"account 123456789012", "secret prod/payments-db", "arn:aws:s3:::acme-builds/releases/checkout-api.tgz"},
		Agents:    []string{"TruffleHog", "aws-sdk-go-v2/1.24.0 os/linux lang/go#1.21.5"},
	}
	if !reflect.DeepEqual(first, want) {
		t.Errorf("the first place:\n got %+v\nwant %+v", first, want)
	}
	if first.Through() != 3 {
		t.Errorf("%d actions went through", first.Through())
	}
	second := f.Unfamiliar[1]
	if second.IP != "192.0.2.44" || !second.NewIP || second.Trap || second.Events != 1 || second.Refused != 1 || second.Through() != 0 {
		t.Errorf("the second place: %+v", second)
	}
}

// A token on GitHub: two actions from the thief's address, and one for
// which GitHub gives no address. That one cannot be compared, and is not
// counted as usual.
func TestAUseWithoutAnAddressIsNotCountedAsUsual(t *testing.T) {
	f := find(t, sampleReport(t), "RELEASE_BOT_TOKEN")
	if f.State != Unfamiliar || f.Uses != 4 || f.AsBefore != 1 || len(f.Unfamiliar) != 1 || len(f.Uncompared) != 1 {
		t.Fatalf("got %+v", f)
	}
	if place := f.Uncompared[0]; place.IP != "" || place.NewIP || place.NewAccount || !reflect.DeepEqual(place.Actions, []string{"org.add_member"}) {
		t.Errorf("got %+v", place)
	}
}

// Every action with the Azure credentials from the unfamiliar address was
// refused: the key was tried, and nothing shows that it worked.
func TestRefusedRequestsFromAnUnfamiliarAddressAreTried(t *testing.T) {
	f := find(t, sampleReport(t), "AZURE_CREDENTIALS")
	if f.State != Tried || len(f.Unfamiliar) != 1 {
		t.Fatalf("got %+v", f)
	}
	if place := f.Unfamiliar[0]; place.Events != 2 || place.Refused != 2 || place.Through() != 0 || !place.NewIP || !place.Trap {
		t.Errorf("got %+v", place)
	}
}

func TestNothingToCompareWithIsUnknown(t *testing.T) {
	f := find(t, sampleReport(t), "DOCS_TOKEN")
	if f.State != Unknown || f.Why != NoBefore || f.Before.Events != 0 || len(f.Uncompared) != 1 || len(f.Unfamiliar) != 0 {
		t.Fatalf("got %+v", f)
	}
	if place := f.Uncompared[0]; place.IP != "192.0.2.80" || place.NewIP {
		t.Errorf("got %+v", place)
	}
}

// The made-up record builder of the cases below.
type made struct {
	at      string // minutes from the start of the incident, or a time
	source  string
	key     string
	account string
	ip      string
	refused bool
	action  string
}

func (m made) event(t *testing.T, n int) activity.Event {
	t.Helper()
	var minutes int
	if _, err := fmt.Sscanf(m.at, "%d", &minutes); err != nil {
		t.Fatalf("%q is not a number of minutes", m.at)
	}
	e := activity.Event{
		At: since.Add(time.Duration(minutes) * time.Minute), Source: m.source, Action: m.action, Account: m.account,
		IP: m.ip, Resource: "account 123456789012", ID: fmt.Sprintf("made-up-%d", n), KeyID: m.key, Refused: m.refused,
	}
	if e.Source == "" {
		e.Source = activity.AWS
	}
	if e.Action == "" {
		e.Action = "sts:GetCallerIdentity"
	}
	if e.Source == activity.AWS && e.KeyID == "" && e.Account == "" {
		e.KeyID, e.Account = awsKey, user
	}
	if err := e.Check(); err != nil {
		t.Fatalf("event %d: %v", n, err)
	}
	return e
}

func trapUse(at int, ip string) activity.Event {
	return activity.Event{
		At: since.Add(time.Duration(at) * time.Minute), Source: activity.Trap, Action: activity.TrapKeyUsed, IP: ip,
		Resource: "acme/checkout-api, secret DEPLOY_WEBHOOK_URL", KeyID: "sha256:" + strings.Repeat("ab", 32),
	}
}

var theKey = Key{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: awsKey}

// Each case is a small made-up record and the state the key of the cloud
// account must come out in. Times are minutes from the start of the
// incident: a time below 0 is before it.
func TestCases(t *testing.T) {
	before := made{at: "-600", ip: runner}
	for _, c := range []struct {
		name   string
		events []made
		extra  []activity.Event
		key    Key
		opts   Options
		want   State
		why    string
		// unfamiliar, uncompared and asBefore count events, and refused
		// counts the refused ones among the unfamiliar.
		unfamiliar, refused, uncompared, asBefore int
	}{
		{name: "used only from the address it was used from before",
			events: []made{before, {at: "10", ip: runner}, {at: "90", ip: runner}},
			want:   Familiar, asBefore: 2},
		{name: "an action from a new address that went through",
			events: []made{before, {at: "10", ip: thief}},
			want:   Unfamiliar, unfamiliar: 1},
		{name: "only refused requests from a new address",
			events: []made{before, {at: "10", ip: thief, refused: true}, {at: "11", ip: thief, refused: true, action: "iam:ListUsers"}},
			want:   Tried, unfamiliar: 2, refused: 2},
		{name: "refused requests and one that went through, from a new address",
			events: []made{before, {at: "10", ip: thief, refused: true}, {at: "11", ip: thief}, {at: "12", ip: thief, refused: true}},
			want:   Unfamiliar, unfamiliar: 3, refused: 2},
		{name: "refused at one new address, through at another",
			events: []made{before, {at: "10", ip: thief, refused: true}, {at: "11", ip: "192.0.2.44"}},
			want:   Unfamiliar, unfamiliar: 2, refused: 1},
		{name: "a refused request from the usual address is as before",
			events: []made{before, {at: "10", ip: runner, refused: true}},
			want:   Familiar, asBefore: 1},
		{name: "an address that was only ever refused before has not become familiar",
			events: []made{before, {at: "-300", ip: thief, refused: true}, {at: "10", ip: thief}},
			want:   Unfamiliar, unfamiliar: 1},
		{name: "an address that got through before is familiar",
			events: []made{before, {at: "-300", ip: "198.51.100.8"}, {at: "10", ip: "198.51.100.8"}},
			want:   Familiar, asBefore: 1},
		{name: "the moment the incident began is after it",
			events: []made{before, {at: "0", ip: thief}},
			want:   Unfamiliar, unfamiliar: 1},
		{name: "a minute before the incident began is before it",
			events: []made{before, {at: "-1", ip: thief}, {at: "5", ip: thief}},
			want:   Familiar, asBefore: 1},
		{name: "not used after the incident began, with a log that covers the time",
			events: []made{before, {at: "10", ip: thief, key: "AKIAI44QH8DHBEXAMPLE", account: user}},
			want:   NotUsed},
		{name: "no log of the source after the incident began",
			events: []made{before, {at: "10", source: activity.GitHub, account: "dana-dev", ip: thief, action: "git.push"}},
			want:   Unknown, why: NoLog},
		{name: "an empty record",
			want: Unknown, why: NoLog},
		{name: "used after the incident began and never before",
			events: []made{{at: "10", ip: thief}, {at: "11", ip: thief, refused: true}},
			want:   Unknown, why: NoBefore, uncompared: 2},
		{name: "only refused before: nothing to compare with",
			events: []made{{at: "-300", ip: runner, refused: true}, {at: "10", ip: runner}},
			want:   Unknown, why: NoBefore, uncompared: 1},
		{name: "another key of the same account is another key",
			events: []made{before, {at: "10", ip: runner}, {at: "11", ip: thief, key: "AKIAI44QH8DHBEXAMPLE", account: user}},
			want:   Familiar, asBefore: 1},
		{name: "a new account with the same key, from the usual address",
			events: []made{before, {at: "10", ip: runner, key: awsKey, account: "arn:aws:iam::123456789012:user/someone-else"}},
			want:   Unfamiliar, unfamiliar: 1},
		{name: "an account differs only in capitals",
			events: []made{before, {at: "10", ip: runner, key: awsKey, account: strings.ToUpper(user)}},
			want:   Familiar, asBefore: 1},
		{name: "the team's own addresses are as before, also without anything before",
			events: []made{{at: "10", ip: "198.51.100.99"}, {at: "11", ip: "2001:db8:5::9"}},
			opts:   Options{Own: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:5::/48")}},
			want:   Familiar, asBefore: 2},
		{name: "an address outside the team's own is still new",
			events: []made{before, {at: "10", ip: thief}},
			opts:   Options{Own: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
			want:   Unfamiliar, unfamiliar: 1},
		{name: "a new account from the team's own address is still new",
			events: []made{before, {at: "10", ip: "198.51.100.99", key: awsKey, account: "arn:aws:iam::123456789012:user/someone-else"}},
			opts:   Options{Own: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
			want:   Unfamiliar, unfamiliar: 1},
		// Trap keys: an address that used one is never familiar.
		{name: "the usual address used a trap key",
			events: []made{before, {at: "10", ip: runner}},
			extra:  []activity.Event{trapUse(9, runner)},
			want:   Unfamiliar, unfamiliar: 1},
		{name: "an address that used a trap key, with nothing before to compare with",
			events: []made{{at: "10", ip: thief, refused: true}},
			extra:  []activity.Event{trapUse(9, thief)},
			want:   Tried, unfamiliar: 1, refused: 1},
		{name: "a use before the time given, from an address that used a trap key",
			events: []made{before, {at: "-120", ip: thief}, {at: "20", source: activity.GitHub, account: "dana-dev", ip: runner, action: "git.push"}},
			extra:  []activity.Event{trapUse(-121, thief)},
			want:   Unfamiliar, unfamiliar: 1},
		{name: "a trap key used from an address the key was not used from",
			events: []made{before, {at: "10", ip: runner}},
			extra:  []activity.Event{trapUse(9, thief)},
			want:   Familiar, asBefore: 1},
		// A key found by its account, where the log names no key.
		{name: "found by its account, tried from a new address",
			key: Key{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: "app-1"},
			events: []made{{at: "-60", source: activity.Azure, account: "app-1", ip: runner, action: "Microsoft.Web/sites/write"},
				{at: "10", source: activity.Azure, account: "APP-1", ip: thief, refused: true, action: "Microsoft.Storage/storageAccounts/listKeys/action"},
				{at: "11", source: activity.Azure, account: "app-2", ip: thief, action: "Microsoft.Web/sites/write"}},
			want: Tried, unfamiliar: 1, refused: 1},
		{name: "the same account in another source is not the key",
			key: Key{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: "app-1"},
			events: []made{{at: "-60", source: activity.Azure, account: "app-1", ip: runner, action: "Microsoft.Web/sites/write"},
				{at: "5", source: activity.Azure, account: "app-1", ip: runner, action: "Microsoft.Web/sites/write"},
				{at: "10", source: activity.GitHub, account: "app-1", ip: thief, action: "git.push"}},
			want: Familiar, asBefore: 1},
		{name: "no address in the log, and the usual account",
			key: Key{Name: "RELEASE_BOT_TOKEN", Source: activity.GitHub, Account: "acme-build-bot"},
			events: []made{{at: "-60", source: activity.GitHub, account: "acme-build-bot", action: "git.push"},
				{at: "10", source: activity.GitHub, account: "acme-build-bot", action: "git.push"}},
			want: Unknown, why: NoAddresses, uncompared: 1},
		{name: "a token named in base64 by the log and in hexadecimal by the team",
			key: Key{Name: "DOCS_TOKEN", Source: activity.GitHub, KeyID: "sha256:f1fc421f9c24e4c55dd2cbc7abdc0459fde29afdc56a1406886d2c3798291d02"},
			events: []made{{at: "-60", source: activity.GitHub, key: "sha256:8fxCH5wk5MVd0svHq9wEWf3imv3FahQGiG0sN5gpHQI=", account: "docs-bot", ip: runner, action: "git.clone"},
				{at: "10", source: activity.GitHub, key: "sha256:8fxCH5wk5MVd0svHq9wEWf3imv3FahQGiG0sN5gpHQI", account: "docs-bot", ip: thief, action: "git.clone"}},
			want: Unfamiliar, unfamiliar: 1},
		{name: "a key with an ID and an account also finds the events that name no key",
			key: Key{Name: "RELEASE_BOT_TOKEN", Source: activity.GitHub, KeyID: "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=", Account: "acme-build-bot"},
			events: []made{{at: "-60", source: activity.GitHub, key: "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=", account: "acme-build-bot", ip: runner, action: "git.push"},
				{at: "10", source: activity.GitHub, account: "acme-build-bot", ip: thief, action: "repo.create"},
				// Another token of the same account is not this key.
				{at: "11", source: activity.GitHub, key: "sha256:8fxCH5wk5MVd0svHq9wEWf3imv3FahQGiG0sN5gpHQI=", account: "acme-build-bot", ip: "192.0.2.44", action: "git.push"}},
			want: Unfamiliar, unfamiliar: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var events []activity.Event
			for i, m := range c.events {
				events = append(events, m.event(t, i+1))
			}
			events = append(events, c.extra...)
			key := c.key
			if key.Name == "" {
				key = theKey
			}
			opts := c.opts
			opts.Since = since
			report, err := Check(events, []Key{key}, opts)
			if err != nil {
				t.Fatal(err)
			}
			f := report.Findings[0]
			count := func(places []Place) (events, refused int) {
				for _, p := range places {
					events, refused = events+p.Events, refused+p.Refused
				}
				return
			}
			unfamiliar, refused := count(f.Unfamiliar)
			uncompared, _ := count(f.Uncompared)
			if f.State != c.want || f.Why != c.why || unfamiliar != c.unfamiliar || refused != c.refused || uncompared != c.uncompared || f.AsBefore != c.asBefore {
				t.Errorf("got %s (%q): %d unfamiliar with %d refused, %d not compared, %d as before\nwant %s (%q): %d unfamiliar with %d refused, %d not compared, %d as before\n%+v",
					f.State, f.Why, unfamiliar, refused, uncompared, f.AsBefore, c.want, c.why, c.unfamiliar, c.refused, c.uncompared, c.asBefore, f)
			}
			if f.Uses != unfamiliar+uncompared+f.AsBefore {
				t.Errorf("%d uses, and %d unfamiliar, %d not compared, %d as before", f.Uses, unfamiliar, uncompared, f.AsBefore)
			}
		})
	}
}

// A use before the time given for the incident, from an address that used
// a trap key, is marked as early: the theft began before that time.
func TestAnEarlyUseFromATrapAddressIsMarked(t *testing.T) {
	events := []activity.Event{
		made{at: "-600", ip: runner}.event(t, 1),
		trapUse(-121, thief),
		made{at: "-120", ip: thief}.event(t, 2),
		made{at: "30", ip: thief, refused: true}.event(t, 3),
	}
	report, err := Check(events, []Key{theKey}, Options{Since: since})
	if err != nil {
		t.Fatal(err)
	}
	f := report.Findings[0]
	if f.State != Unfamiliar || len(f.Unfamiliar) != 1 || f.Before.Events != 1 {
		t.Fatalf("got %+v", f)
	}
	if place := f.Unfamiliar[0]; place.Events != 2 || place.Early != 1 || place.Refused != 1 || !place.Trap || !place.First.Before(since) {
		t.Errorf("got %+v", place)
	}
}

func TestTheReportSaysWhatWasRead(t *testing.T) {
	events := sampleRecord(t)
	backwards := make([]activity.Event, len(events))
	for i, e := range events {
		backwards[len(events)-1-i] = e
	}
	was := append([]activity.Event(nil), backwards...)
	keys := []Key{exposed[5].key, exposed[0].key}
	report, err := Check(backwards, keys, Options{Since: since.In(time.FixedZone("", 19800)), Unread: map[string]int{activity.AWS: 3}})
	if err != nil {
		t.Fatal(err)
	}
	// The events are not put in order in place, and the order they came
	// in does not change the answer.
	if !reflect.DeepEqual(backwards, was) {
		t.Error("Check changed the events it was given")
	}
	if f := find(t, report, "AWS_DEPLOY_KEY"); !reflect.DeepEqual(f.Unfamiliar, find(t, sampleReport(t), "AWS_DEPLOY_KEY").Unfamiliar) || f.Unread != 3 {
		t.Errorf("got %+v", f)
	}
	if report.Findings[0].Key.Name != "AWS_DEPLOY_KEY" || report.Findings[1].Unread != 3 {
		t.Errorf("got %+v", report.Findings)
	}
	if !report.Since.Equal(since) || report.Since.Location() != time.UTC {
		t.Errorf("since is %v", report.Since)
	}
	aws := report.Read[activity.AWS]
	if aws.Events != 15 || !aws.First.Equal(time.Date(2026, 1, 5, 9, 10, 10, 0, time.UTC)) || !aws.Last.Equal(time.Date(2026, 1, 12, 12, 20, 0, 0, time.UTC)) {
		t.Errorf("read from aws: %+v", aws)
	}
	if len(report.Read) != 5 || report.Read[activity.Trap].Events != 1 {
		t.Errorf("read: %+v", report.Read)
	}

	if empty, err := Check(nil, nil, Options{Since: since}); err != nil || len(empty.Findings) != 0 || empty.Worst() != NotUsed {
		t.Errorf("got %+v, %v", empty, err)
	}
}

// A key is looked for by its name in the logs. What is given in its place
// may be the key itself, so it is refused and not repeated.
func TestWhatCannotBeLookedForIsRefused(t *testing.T) {
	token := "ghp_" + strings.Repeat("q7RtY2uWx9ZaB4cD", 2) + "1234"
	for why, key := range map[string]Key{
		"a token as the key_id":             {Name: "RELEASE_BOT_TOKEN", Source: activity.GitHub, KeyID: token},
		"a token as the account":            {Name: "RELEASE_BOT_TOKEN", Source: activity.GitHub, Account: token},
		"a token as the name":               {Name: token, Source: activity.GitHub, Account: "acme-build-bot"},
		"a hash without sha256:":            {Name: "RELEASE_BOT_TOKEN", Source: activity.GitHub, KeyID: "KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ="},
		"neither an ID nor account":         {Name: "AWS_DEPLOY_KEY", Source: activity.AWS},
		"no name":                           {Source: activity.AWS, KeyID: awsKey},
		"a source without a log":            {Name: "NPM_TOKEN", Source: "npm", Account: "acme"},
		"a trap key":                        {Name: "DEPLOY_WEBHOOK_URL", Source: activity.Trap, KeyID: "sha256:" + strings.Repeat("ab", 32)},
		"an account that is not plain text": {Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: "app\x1b[2J"},
	} {
		report, err := Check(nil, []Key{theKey, key}, Options{Since: since})
		switch {
		case err == nil:
			t.Errorf("%s was looked for: %+v", why, report)
		case strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "exposed key 2"):
			t.Errorf("%s: the message is %q", why, err)
		case len(report.Findings) != 0:
			t.Errorf("%s: findings came with the mistake", why)
		}
	}
	if _, err := Check(nil, []Key{theKey}, Options{}); err == nil {
		t.Error("a check without the time the incident began was run")
	}
}

// The findings name keys and never hold one: nothing in them is shaped
// like a secret, and they are made only of what the record holds.
func TestTheFindingsHoldNoSecret(t *testing.T) {
	out, err := json.Marshal(sampleReport(t))
	if err != nil {
		t.Fatal(err)
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, inner := range v {
				walk(inner)
			}
		case []any:
			for _, inner := range v {
				walk(inner)
			}
		case string:
			if activity.KeyName(v) == "" && activity.Clean(v) != v {
				t.Errorf("the findings hold a text the record would not keep: %q", v)
			}
		}
	}
	var all any
	if err := json.Unmarshal(out, &all); err != nil {
		t.Fatal(err)
	}
	walk(all)
}
