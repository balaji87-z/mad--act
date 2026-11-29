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

// since is when the made-up incident began, and until is when its keys
// were replaced: the end of the time that has to be checked.
var (
	since = time.Date(2026, 1, 12, 9, 35, 0, 0, time.UTC)
	until = time.Date(2026, 1, 12, 18, 0, 0, 0, time.UTC)
)

// whole are logs of every source that cover the two weeks up to the end,
// as exports that were asked for by time do.
func whole() []Log {
	var logs []Log
	for _, source := range sources() {
		logs = append(logs, Log{Source: source, From: until.AddDate(0, 0, -14), To: until})
	}
	return logs
}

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
	report, err := Check(sampleRecord(t), keys, Options{Since: since, Until: until, Logs: whole()})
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
		{name: "no use in the record, and a log that covers the time: the last hours were quiet",
			events: []made{before},
			want:   NotUsed},
		{name: "an empty record, and logs that cover the time",
			want: NotUsed},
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
			opts.Since, opts.Until, opts.Logs = since, until, whole()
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
	report, err := Check(events, []Key{theKey}, Options{Since: since, Until: until, Logs: whole()})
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
	zone := time.FixedZone("", 19800)
	report, err := Check(backwards, keys, Options{Since: since.In(zone), Until: until.In(zone), Logs: whole()})
	if err != nil {
		t.Fatal(err)
	}
	// The events are not put in order in place, and the order they came
	// in does not change the answer.
	if !reflect.DeepEqual(backwards, was) {
		t.Error("Check changed the events it was given")
	}
	if f := find(t, report, "AWS_DEPLOY_KEY"); !reflect.DeepEqual(f.Unfamiliar, find(t, sampleReport(t), "AWS_DEPLOY_KEY").Unfamiliar) {
		t.Errorf("got %+v", f)
	}
	if report.Findings[0].Key.Name != "AWS_DEPLOY_KEY" || report.Findings[1].State != NotUsed {
		t.Errorf("got %+v", report.Findings)
	}
	if !report.Since.Equal(since) || report.Since.Location() != time.UTC || !report.Until.Equal(until) || report.Until.Location() != time.UTC {
		t.Errorf("from %v to %v", report.Since, report.Until)
	}
	aws := report.Read[activity.AWS]
	if aws.Events != 15 || !aws.First.Equal(time.Date(2026, 1, 5, 9, 10, 10, 0, time.UTC)) || !aws.Last.Equal(time.Date(2026, 1, 12, 12, 20, 0, 0, time.UTC)) {
		t.Errorf("read from aws: %+v", aws)
	}
	if len(report.Read) != 5 || report.Read[activity.Trap].Events != 1 {
		t.Errorf("read: %+v", report.Read)
	}

	if empty, err := Check(nil, nil, Options{Since: since, Until: until}); err != nil || len(empty.Findings) != 0 || empty.Worst() != NotUsed {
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
		report, err := Check(nil, []Key{theKey, key}, Options{Since: since, Until: until, Logs: whole()})
		switch {
		case err == nil:
			t.Errorf("%s was looked for: %+v", why, report)
		case strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "exposed key 2"):
			t.Errorf("%s: the message is %q", why, err)
		case len(report.Findings) != 0:
			t.Errorf("%s: findings came with the mistake", why)
		}
	}
	for why, opts := range map[string]Options{
		"no time the incident began":       {Until: until},
		"no end of the time to check":      {Since: since},
		"an end before the beginning":      {Since: since, Until: since.Add(-time.Hour)},
		"an end at the beginning":          {Since: since, Until: since},
		"a log of a source without a log":  {Since: since, Until: until, Logs: []Log{{Source: "npm", From: since, To: until}}},
		"a log of the trap-key listener":   {Since: since, Until: until, Logs: []Log{{Source: activity.Trap, From: since, To: until}}},
		"a log that ends before it begins": {Since: since, Until: until, Logs: []Log{{Source: activity.AWS, From: until, To: since}}},
		"a log with one of its two times":  {Since: since, Until: until, Logs: []Log{{Source: activity.AWS, To: until}}},
	} {
		if report, err := Check(nil, []Key{theKey}, opts); err == nil {
			t.Errorf("a check with %s was run: %+v", why, report)
		}
	}
}

// Did is how the check tells which events are uses of a key, and a
// report can ask it the same: an event that names a key is a use of that
// key only, an event that names none is found by its account, and the
// uses a finding counts are the events Did says yes to.
func TestWhichEventsAreUsesOfAKey(t *testing.T) {
	event := func(source, keyID, account string) activity.Event {
		return activity.Event{At: since, Source: source, Action: "sts:GetCallerIdentity", Account: account, KeyID: keyID}
	}
	hex := "sha256:f1fc421f9c24e4c55dd2cbc7abdc0459fde29afdc56a1406886d2c3798291d02"
	byID := Key{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: awsKey}
	byBoth := Key{Name: "DOCS_TOKEN", Source: activity.GitHub, KeyID: hex, Account: "acme-docs-bot"}
	byAccount := Key{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: "3f2a1b0c-0000-4000-8000-0000000000aa"}
	for _, c := range []struct {
		what string
		key  Key
		e    activity.Event
		want bool
	}{
		{"the key the event names", byID, event(activity.AWS, awsKey, user), true},
		{"the same, by another account", byID, event(activity.AWS, awsKey, "someone-else"), true},
		{"another key of the same account", byID, event(activity.AWS, "AKIAI44QH8DHBEXAMPLE", user), false},
		{"no key named, and the key has no account", byID, event(activity.AWS, "", user), false},
		{"the same ID in another log", byID, event(activity.GCP, awsKey, user), false},
		{"a token named by its SHA-256 in base64", byBoth, event(activity.GitHub, "sha256:8fxCH5wk5MVd0svHq9wEWf3imv3FahQGiG0sN5gpHQI=", "x"), true},
		{"no key named, by the account of the key", byBoth, event(activity.GitHub, "", "Acme-Docs-Bot"), true},
		{"another key named, by the account of the key", byBoth, event(activity.GitHub, "sha256:"+strings.Repeat("ab", 32), "acme-docs-bot"), false},
		{"a log that names no key", byAccount, event(activity.Azure, "", "3F2A1B0C-0000-4000-8000-0000000000AA"), true},
		{"another account", byAccount, event(activity.Azure, "", "someone-else"), false},
	} {
		if got := c.key.Did(c.e); got != c.want {
			t.Errorf("%s: %v, expected %v", c.what, got, c.want)
		}
	}

	events := sampleRecord(t)
	for _, f := range sampleReport(t).Findings {
		uses := 0
		for _, e := range events {
			if f.Key.Did(e) && !e.At.Before(since) {
				uses++
			}
		}
		if uses != f.Uses {
			t.Errorf("%s: %d events since the incident began are uses of it, and the finding counts %d", f.Key.Name, uses, f.Uses)
		}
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

// after is a time so many minutes after the made-up incident began.
func after(minutes int) time.Time { return since.Add(time.Duration(minutes) * time.Minute) }

func awsLog(from, to int, unread ...time.Time) Log {
	return Log{Source: activity.AWS, From: after(from), To: after(to), Unread: unread}
}

// The end of the time to check is 505 minutes after the incident began.
// A key is said not to have been used, or used only as before, only when
// the logs of its source cover all of that time and hold no entry that
// was not read and may fall in it. Times are minutes from the start of
// the incident.
func TestOnlyLogsThatCoverTheWholeTimeProveAKeyWasNotUsed(t *testing.T) {
	const end = 505
	if !after(end).Equal(until) {
		t.Fatalf("the end is %v", until)
	}
	unknownTime := time.Time{}
	type gap [2]int
	for _, c := range []struct {
		name string
		// use is what the key did after the incident began: nothing, a
		// use from its usual address, one from a new address that went
		// through, or one that was refused.
		use     string
		logs    []Log
		want    State
		why     string
		missing []gap
		unread  int
	}{
		// Partial logs.
		{name: "one log that covers all of the time", logs: []Log{awsLog(-20000, end)}, want: NotUsed},
		{name: "a log that covers exactly the time", logs: []Log{awsLog(0, end)}, want: NotUsed},
		{name: "a log that covers more than the time", logs: []Log{awsLog(-5, end+5)}, want: NotUsed},
		{name: "no log at all", want: Unknown, why: NoLog, missing: []gap{{0, end}}},
		{name: "only a log of another source",
			logs: []Log{{Source: activity.GitHub, From: after(-20000), To: after(end)}},
			want: Unknown, why: NoLog, missing: []gap{{0, end}}},
		{name: "a log that ends before the end",
			logs: []Log{awsLog(-20000, 120)},
			want: Unknown, why: PartLog, missing: []gap{{120, end}}},
		{name: "a log that ends a minute before the end",
			logs: []Log{awsLog(-20000, end-1)},
			want: Unknown, why: PartLog, missing: []gap{{end - 1, end}}},
		{name: "a log that begins after the incident began",
			logs: []Log{awsLog(30, end)},
			want: Unknown, why: PartLog, missing: []gap{{0, 30}}},
		{name: "a log of the middle",
			logs: []Log{awsLog(30, 120)},
			want: Unknown, why: PartLog, missing: []gap{{0, 30}, {120, end}}},
		{name: "two logs with a gap between them",
			logs: []Log{awsLog(-20000, 100), awsLog(160, end)},
			want: Unknown, why: PartLog, missing: []gap{{100, 160}}},
		{name: "three logs, out of order, with two gaps",
			logs: []Log{awsLog(400, end), awsLog(-10, 50), awsLog(200, 300)},
			want: Unknown, why: PartLog, missing: []gap{{50, 200}, {300, 400}}},
		{name: "two logs, the second beginning where the first ends",
			logs: []Log{awsLog(-20000, 100), awsLog(100, end)}, want: NotUsed},
		{name: "two logs that overlap, the later one first",
			logs: []Log{awsLog(90, end), awsLog(-20000, 100)}, want: NotUsed},
		{name: "a short log inside a long one",
			logs: []Log{awsLog(-20000, end), awsLog(50, 60)}, want: NotUsed},
		{name: "a log of the time before the incident only",
			logs: []Log{awsLog(-20000, -1)},
			want: Unknown, why: NoLog, missing: []gap{{0, end}}},
		{name: "a log of the time after the end only",
			logs: []Log{awsLog(end+1, end+600)},
			want: Unknown, why: NoLog, missing: []gap{{0, end}}},
		{name: "a log that does not say what time it covers",
			logs: []Log{{Source: activity.AWS}},
			want: Unknown, why: NoLog, missing: []gap{{0, end}}},

		// Entries that were not read.
		{name: "an unread entry without a time",
			logs: []Log{awsLog(-20000, end, unknownTime)},
			want: Unknown, why: UnreadEntries, unread: 1},
		{name: "an unread entry of the time to check",
			logs: []Log{awsLog(-20000, end, after(77))},
			want: Unknown, why: UnreadEntries, unread: 1},
		{name: "unread entries of the first and the last moment",
			logs: []Log{awsLog(-20000, end, after(0), after(end))},
			want: Unknown, why: UnreadEntries, unread: 2},
		{name: "an unread entry of before the incident hides no later use",
			logs: []Log{awsLog(-20000, end, after(-1), after(-9000))}, want: NotUsed},
		{name: "an unread entry of after the end hides no use of the time",
			logs: []Log{awsLog(-20000, end+600, after(end+1))}, want: NotUsed},
		{name: "an unread entry in the log of another source",
			logs: []Log{awsLog(-20000, end), {Source: activity.GitHub, From: after(-20000), To: after(end), Unread: []time.Time{unknownTime}}},
			want: NotUsed},
		{name: "an unread entry in a log that covers no time",
			logs: []Log{awsLog(-20000, end), {Source: activity.AWS, Unread: []time.Time{unknownTime}}},
			want: Unknown, why: UnreadEntries, unread: 1},
		{name: "a partial log with unread entries",
			logs: []Log{awsLog(-20000, 120, unknownTime, after(10), after(-10))},
			want: Unknown, why: PartLog, missing: []gap{{120, end}}, unread: 2},

		// A key that was used only as before: the same proof is needed.
		{name: "used as before, and the logs cover the time", use: "usual",
			logs: []Log{awsLog(-20000, end)}, want: Familiar},
		{name: "used as before, and the log ends early", use: "usual",
			logs: []Log{awsLog(-20000, 120)},
			want: Unknown, why: PartLog, missing: []gap{{120, end}}},
		{name: "used as before, and an entry was not read", use: "usual",
			logs: []Log{awsLog(-20000, end, unknownTime)},
			want: Unknown, why: UnreadEntries, unread: 1},
		{name: "used as before, and no log was named", use: "usual",
			want: Unknown, why: NoLog, missing: []gap{{0, end}}},

		// What was found stands, and says what the logs lack.
		{name: "used from a new address, and the log ends early", use: "new",
			logs: []Log{awsLog(-20000, 120)},
			want: Unfamiliar, missing: []gap{{120, end}}},
		{name: "refused from a new address, and no log was named", use: "refused",
			want: Tried, missing: []gap{{0, end}}},
		{name: "refused from a new address, and an entry was not read", use: "refused",
			logs: []Log{awsLog(-20000, end, unknownTime)},
			want: Tried, unread: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			events := []activity.Event{made{at: "-600", ip: runner}.event(t, 1)}
			switch c.use {
			case "usual":
				events = append(events, made{at: "10", ip: runner}.event(t, 2))
			case "new":
				events = append(events, made{at: "10", ip: thief}.event(t, 2))
			case "refused":
				events = append(events, made{at: "10", ip: thief, refused: true}.event(t, 2))
			}
			report, err := Check(events, []Key{theKey}, Options{Since: since, Until: until, Logs: c.logs})
			if err != nil {
				t.Fatal(err)
			}
			f := report.Findings[0]
			var missing []gap
			for _, period := range f.Missing {
				missing = append(missing, gap{int(period.From.Sub(since).Minutes()), int(period.To.Sub(since).Minutes())})
			}
			if f.State != c.want || f.Why != c.why || !reflect.DeepEqual(missing, c.missing) || f.Unread != c.unread {
				t.Errorf("got %s (%q), not covered %v, %d unread\nwant %s (%q), not covered %v, %d unread", f.State, f.Why, missing, f.Unread, c.want, c.why, c.missing, c.unread)
			}
			if complete := len(c.missing) == 0 && c.unread == 0; f.Complete() != complete {
				t.Errorf("complete: %v", f.Complete())
			}
			if (f.State == NotUsed || f.State == Familiar) && !f.Complete() {
				t.Errorf("%s is said of logs that do not prove it", f.State)
			}
		})
	}
}

// Nothing to compare with stays the reason when the logs are partial too,
// and the finding says both.
func TestAnUnknownKeySaysWhatTheLogsLack(t *testing.T) {
	events := []activity.Event{made{at: "10", ip: thief}.event(t, 1)}
	report, err := Check(events, []Key{theKey}, Options{Since: since, Until: until, Logs: []Log{awsLog(0, 120, time.Time{})}})
	if err != nil {
		t.Fatal(err)
	}
	if f := report.Findings[0]; f.State != Unknown || f.Why != NoBefore || len(f.Missing) != 1 || f.Unread != 1 || len(f.Uncompared) != 1 {
		t.Errorf("got %+v", f)
	}
}

// Each key is held to the logs of its own source.
func TestEachSourceNeedsItsOwnLogs(t *testing.T) {
	var keys []Key
	for _, e := range exposed {
		keys = append(keys, e.key)
	}
	// The AWS export stops at noon, and one entry of the Google log was
	// not read. GitHub and Azure are whole.
	logs := whole()
	for i := range logs {
		switch logs[i].Source {
		case activity.AWS:
			logs[i].To = time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC)
		case activity.GCP:
			logs[i].Unread = []time.Time{{}}
		}
	}
	report, err := Check(sampleRecord(t), keys, Options{Since: since, Until: until, Logs: logs})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		state State
		why   string
	}{
		"AWS_DEPLOY_KEY":    {Unfamiliar, ""},
		"RELEASE_BOT_TOKEN": {Unfamiliar, ""},
		"AZURE_CREDENTIALS": {Tried, ""},
		"DOCS_TOKEN":        {Unknown, NoBefore},
		// These two were FAMILIAR and NOT USED with whole logs.
		"GCP_DEPLOY_KEY": {Unknown, UnreadEntries},
		"AWS_BACKUP_KEY": {Unknown, PartLog},
	} {
		if f := find(t, report, name); f.State != want.state || f.Why != want.why {
			t.Errorf("%s is %s (%q), expected %s (%q)", name, f.State, f.Why, want.state, want.why)
		}
	}
	backup := find(t, report, "AWS_BACKUP_KEY")
	if len(backup.Missing) != 1 || !backup.Missing[0].From.Equal(time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC)) || !backup.Missing[0].To.Equal(until) {
		t.Errorf("not covered: %+v", backup.Missing)
	}
	if order := report.Findings; order[3].State != Unknown || order[4].State != Unknown || order[5].State != Unknown || order[3].Key.Name != "AWS_BACKUP_KEY" {
		t.Errorf("the unknown keys are not together, by name: %+v", order)
	}
}

// LogOf says what a log proves by itself. The logs here are the made-up
// ones of testdata/activity, read by the readers of package activity.
func TestWhatALogProvesByItself(t *testing.T) {
	read := func(file, source string) activity.Batch {
		t.Helper()
		in, err := os.Open("../../testdata/activity/" + file)
		if err != nil {
			t.Fatal(err)
		}
		defer in.Close()
		batch, err := activity.From(source, in)
		if err != nil {
			t.Fatal(err)
		}
		return batch
	}
	day := func(hour, minute, second int) time.Time {
		return time.Date(2026, 1, 12, hour, minute, second, 0, time.UTC)
	}

	// From its first event to its last, and no further.
	aws := LogOf(activity.AWS, read("aws-cloudtrail.json", activity.AWS))
	if aws.Source != activity.AWS || !aws.From.Equal(day(9, 53, 10)) || !aws.To.Equal(day(10, 44, 0)) || len(aws.Unread) != 0 {
		t.Errorf("aws: %+v", aws)
	}
	// One entry of the GitHub log has no time: it may be of any time.
	github := LogOf(activity.GitHub, read("github-audit-log.json", activity.GitHub))
	if !github.From.Equal(day(9, 50, 11)) || !github.To.Equal(day(10, 40, 0)) || len(github.Unread) != 1 || !github.Unread[0].IsZero() {
		t.Errorf("github: %+v", github)
	}
	// The line of another log in the Google file is not an audit entry,
	// and hides nothing.
	gcpBatch := read("gcp-audit-log.json", activity.GCP)
	gcp := LogOf(activity.GCP, gcpBatch)
	if len(gcpBatch.Unread) != 1 || len(gcp.Unread) != 0 || gcp.From.IsZero() {
		t.Errorf("gcp: %+v from %+v", gcp, gcpBatch.Unread)
	}
	// An entry that says when and not what is unread at its time.
	batch, err := activity.FromAWS(strings.NewReader(`[
		{"eventTime":"2026-01-12T11:00:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity"},
		{"eventTime":"2026-01-12T09:00:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity"},
		{"eventTime":"2026-01-12T10:00:00Z"}, 17]`))
	if err != nil {
		t.Fatal(err)
	}
	if log := LogOf(activity.AWS, batch); !log.From.Equal(day(9, 0, 0)) || !log.To.Equal(day(11, 0, 0)) || len(log.Unread) != 2 || !log.Unread[0].Equal(day(10, 0, 0)) || !log.Unread[1].IsZero() {
		t.Errorf("got %+v", log)
	}
	if empty := LogOf(activity.AWS, activity.Batch{}); !empty.From.IsZero() || !empty.To.IsZero() || empty.Unread != nil {
		t.Errorf("an empty log: %+v", empty)
	}

	// A second key of the cloud account, which the made-up log never
	// shows. The log proves 09:53 to 10:44, and the time to check is
	// 09:35 to 18:00: not used as far as was read, and UNKNOWN.
	spare := Key{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: "AKIAI44QH8DHBEXAMPLE"}
	events := read("aws-cloudtrail.json", activity.AWS).Events
	report, err := Check(events, []Key{spare}, Options{Since: since, Until: until, Logs: []Log{aws}})
	if err != nil {
		t.Fatal(err)
	}
	f := report.Findings[0]
	if f.State != Unknown || f.Why != PartLog || f.Uses != 0 || len(f.Missing) != 2 ||
		!f.Missing[0].From.Equal(since) || !f.Missing[0].To.Equal(day(9, 53, 10)) || !f.Missing[1].From.Equal(day(10, 44, 0)) || !f.Missing[1].To.Equal(until) {
		t.Errorf("got %+v", f)
	}
	// Whoever exported the log knows what time was asked for. With that
	// said, the same log proves the key was not used.
	aws.From, aws.To = day(0, 0, 0), until
	report, err = Check(events, []Key{spare}, Options{Since: since, Until: until, Logs: []Log{aws}})
	if err != nil {
		t.Fatal(err)
	}
	if f := report.Findings[0]; f.State != NotUsed || !f.Complete() {
		t.Errorf("got %+v", f)
	}
	// The GitHub log has an entry that was not read and gives no time.
	// Saying what time was asked for does not make up for it.
	github.From, github.To = day(0, 0, 0), until
	other := Key{Name: "DOCS_TOKEN", Source: activity.GitHub, KeyID: "sha256:f1fc421f9c24e4c55dd2cbc7abdc0459fde29afdc56a1406886d2c3798291d02"}
	report, err = Check(read("github-audit-log.json", activity.GitHub).Events, []Key{other}, Options{Since: since, Until: until, Logs: []Log{github}})
	if err != nil {
		t.Fatal(err)
	}
	if f := report.Findings[0]; f.State != Unknown || f.Why != UnreadEntries || f.Unread != 1 || len(f.Missing) != 0 {
		t.Errorf("got %+v", f)
	}
}
