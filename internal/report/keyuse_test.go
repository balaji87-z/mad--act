package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
	"github.com/balaji87-z/mad-act/internal/timeline"
)

const (
	keyUseExpectedText = "../../testdata/keyuse-report/expected-report.txt"
	keyUseExpectedJSON = "../../testdata/keyuse-report/expected-report.json"
)

// Everything below is made up: the organisation, the keys, the accounts,
// the addresses and what was done. The IDs are put together here, so
// that no line of this file holds the form of one whole.
var (
	madeUpKeyID  = "AKIA" + "IOSFODNN7EXAMPLE"
	otherKeyID   = "AKIA" + "I44QH8DHBEXAMPLE"
	madeUpDigest = strings.Repeat("9c", 32)
)

const (
	buildUser    = "arn:aws:iam::123456789012:user/ci-deploy"
	buildMachine = "198.51.100.7"
	office       = "198.51.100.31"
	stranger     = "203.0.113.66"
)

// exposedKeys are the six exposed keys of the made-up record of
// testdata/timeline, as the logs name them.
func exposedKeys() []keyuse.Key {
	return []keyuse.Key{
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID},
		{Name: "RELEASE_BOT_TOKEN", Source: activity.GitHub, KeyID: "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=", Account: "acme-build-bot"},
		{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: "3f2a1b0c-0000-4000-8000-0000000000aa"},
		{Name: "DOCS_TOKEN", Source: activity.GitHub, KeyID: "sha256:f1fc421f9c24e4c55dd2cbc7abdc0459fde29afdc56a1406886d2c3798291d02"},
		{Name: "GCP_DEPLOY_KEY", Source: activity.GCP, KeyID: "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com/keys/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"},
		{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: otherKeyID},
	}
}

// keyUseOptions are the times of the made-up incident and a log of each
// source that covers the two weeks up to the end, or up to the time
// given for it in stops.
func keyUseOptions(stops map[string]time.Time) keyuse.Options {
	opts := keyuse.Options{Since: timelineSince, Until: timelineUntil}
	for _, source := range []string{activity.GitHub, activity.AWS, activity.GCP, activity.Azure} {
		log := keyuse.Log{Source: source, From: timelineUntil.AddDate(0, 0, -14), To: timelineUntil}
		if stop, ok := stops[source]; ok {
			log.To = stop
		}
		opts.Logs = append(opts.Logs, log)
	}
	return opts
}

func keyUseOf(t *testing.T, events []activity.Event, keys []keyuse.Key, stops map[string]time.Time) KeyUse {
	t.Helper()
	report, err := NewKeyUse(events, keys, keyUseOptions(stops))
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func keyUseText(r KeyUse) string {
	var out bytes.Buffer
	KeyUseText(&out, r)
	return out.String()
}

func keyUseJSON(t *testing.T, r KeyUse) string {
	t.Helper()
	var out bytes.Buffer
	if err := KeyUseJSON(&out, r); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// did is one made-up event of the cloud account, so many minutes after
// the incident began. keyID is the key the log names for it, or "".
func did(minutes int, action, account, ip, keyID string) activity.Event {
	return activity.Event{At: timelineSince.Add(time.Duration(minutes) * time.Minute), Source: activity.AWS, Action: action,
		Account: account, IP: ip, Resource: "account 123456789012", KeyID: keyID}
}

func findKey(t *testing.T, r KeyUse, name string) KeyFinding {
	t.Helper()
	for _, f := range r.Keys {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("the report has no key %s", name)
	return KeyFinding{}
}

// TestTheKeyUseReportOfTheMadeUpRecord compares the report on the record
// of testdata/timeline and its six exposed keys with the two files of
// testdata/keyuse-report. Run "go test ./internal/report -update" after
// an intended change, and read the difference.
func TestTheKeyUseReportOfTheMadeUpRecord(t *testing.T) {
	events := timelineEvents(t)
	report := keyUseOf(t, events, exposedKeys(), map[string]time.Time{activity.GCP: noon})
	text, asJSON := keyUseText(report), keyUseJSON(t, report)
	for file, got := range map[string]string{keyUseExpectedText: text, keyUseExpectedJSON: asJSON} {
		if *updateTimeline {
			if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("the report differs from %s; run the tests with -update and read the difference\n%s", file, got)
		}
	}

	lacking(t, text,
		// What was found, for the keys and in the logs, comes first.
		"Exposed keys since 2026-01-12 at 09:35 UTC: 2 of 6 were used from an address or by an account that is new for them. Checked to 2026-01-12 at 18:00 UTC.",
		"Of the 6 keys: 2 UNFAMILIAR, 1 TRIED, 2 UNKNOWN, 1 NOT USED.",
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 19 actions stand out, 4 of them refused.",
		"3 of the actions listed may have spread the attack: 1 new member and 2 code pushes.",
		"Besides the use of the trap key: 16 of the actions listed were done with an exposed key, and say which. 3 were done with none of the keys that were given: it may be a colleague, or a key that is not on the list.",
		"No key and no ID of a key is in this report",
		// Each key, with how much of it the timeline shows.
		"UNFAMILIAR AWS_DEPLOY_KEY (aws) Used 12 times since the incident began: 10 from an address or by an account that is new for it, 2 as before. Before the incident: 9 uses from 2 addresses, from 2026-01-05 on.",
		"- from 203.0.113.66 by arn:aws:iam::123456789012:user/ci-deploy: 9 actions, 1 refused, on 2026-01-12 from 10:31:07 to 10:36:25 UTC; new address for this key; this address used a trap key did: sts:GetCallerIdentity, iam:ListUsers, secretsmanager:GetSecretValue and 2 more",
		"- from 192.0.2.44 by arn:aws:iam::123456789012:user/ci-deploy: 1 action, refused, on 2026-01-12 at 12:20:00 UTC; new address for this key did: sts:GetCallerIdentity In the timeline: 10 of these 12 uses.",
		"UNFAMILIAR RELEASE_BOT_TOKEN (github)",
		"did: git.clone, git.push; of a kind that spreads an attack: code push",
		"- with no address by acme-build-bot: 1 action, on 2026-01-12 at 10:40:00 UTC; not compared: the log gives no address did: org.add_member; of a kind that spreads an attack: new member In the timeline: 3 of these 4 uses. MAY HAVE SPREAD: 1 new member and 1 code push.",
		"TRIED AZURE_CREDENTIALS (azure)",
		"Every action from there was refused. Whoever tried holds the key.",
		"In the timeline: all 2 uses. Tried, and refused: 1 new member.",
		"UNKNOWN DOCS_TOKEN (github) Used 1 time since the incident began: 1 that could not be compared. Before the incident, the record shows no use of this key. Not known: the record shows no use of this key before the incident began",
		"not compared: nothing earlier to compare with did: git.clone In the timeline: this use.",
		"UNKNOWN GCP_DEPLOY_KEY (gcp) Used 1 time since the incident began: 1 as before.",
		"No log covers: from 2026-01-12 at 12:00 UTC to 2026-01-12 at 18:00 UTC. A use of this key then would not show. In the timeline: not this use. It does not stand out there.",
		"NOT USED AWS_BACKUP_KEY (aws) The record shows no use of this key, before the incident or since. The logs of this source cover all of the time, so it was not used.",
		// The timeline, each action with its key.
		"10:30:55 trap the trap key of acme/checkout-api was used from 203.0.113.66 10:31:07 aws",
		"10:34:52 github git.push on acme/checkout-api by acme-build-bot from 203.0.113.66 this address used a trap key; new address for this account MAY HAVE SPREAD: code push exposed key: RELEASE_BOT_TOKEN",
		"tried, and refused: new member exposed key: AZURE_CREDENTIALS",
		"by acme-docs-bot from 192.0.2.80 new address; new account exposed key: DOCS_TOKEN",
		"(5 times, until 10:36:25) by arn:aws:iam::123456789012:user/ci-deploy from 203.0.113.66 this address used a trap key; new address for this account exposed key: AWS_DEPLOY_KEY",
		"UNKNOWN gcp The logs of this source that were read do not cover the whole time",
	)

	// The record says which key each action was done with, by which
	// program and under which entry name, and the keys are given by their
	// IDs. None of that is in the report, and neither are the names of
	// the secrets and keys that the record's resources hold.
	hidden := []string{"DEPLOY_WEBHOOK_URL", "payments-db", "0a1b2c3d-1111-4222-8333-444455556666", "key_id", "user_agent", "resources", "sha256", "AKIA"}
	for _, key := range exposedKeys() {
		if key.KeyID != "" {
			hidden = append(hidden, key.KeyID)
		}
	}
	named := 0
	for _, e := range events {
		for _, held := range []string{e.KeyID, e.Agent, e.ID} {
			if held != "" {
				hidden = append(hidden, held)
				named++
			}
		}
	}
	if named < 100 {
		t.Fatalf("the record names %d keys, programs and entries: the test shows nothing", named)
	}
	for _, out := range []string{text, asJSON} {
		for _, held := range hidden {
			if strings.Contains(out, held) {
				t.Errorf("the report holds %q", held)
			}
		}
	}
}

// The report holds the timeline as package timeline makes it, with every
// line, reason and kind, and what the key-use check says about each key:
// its state, its counts, and where it was used from.
func TestTheKeyUseReportHoldsBothAsTheyAre(t *testing.T) {
	events := timelineEvents(t)
	stops := map[string]time.Time{activity.GCP: noon}
	report := keyUseOf(t, events, exposedKeys(), stops)

	// The timeline.
	lines, err := timeline.Of(events, keyUseOptions(stops))
	if err != nil {
		t.Fatal(err)
	}
	if got := report.Activity.report(report.Since, report.Until); !reflect.DeepEqual(got, lines) {
		t.Errorf("the timeline of the report is not the timeline of the record:\n%+v\n%+v", got, lines)
	}
	kinds := 0
	for i, line := range report.Activity.Lines {
		if line.Spread != lines.Lines[i].Spread || line.MayHaveSpread() != lines.Lines[i].MayHaveSpread() {
			t.Errorf("line %d is said to be %q, and the timeline says %q", i+1, line.Spread, lines.Lines[i].Spread)
		}
		if line.Spread != "" {
			kinds++
		}
	}
	if kinds != 4 {
		t.Errorf("%d lines are of a kind that spreads an attack", kinds)
	}
	// As JSON too: without what the report adds, its timeline is the
	// timeline's own.
	var whole struct {
		Since, Until any
		Activity     map[string]any
	}
	if err := json.Unmarshal([]byte(keyUseJSON(t, report)), &whole); err != nil {
		t.Fatal(err)
	}
	delete(whole.Activity, "by_an_exposed_key")
	delete(whole.Activity, "by_no_exposed_key")
	for _, part := range []string{"timeline", "could_spread_not_listed"} {
		for _, line := range whole.Activity[part].([]any) {
			delete(line.(map[string]any), "exposed_keys")
		}
	}
	whole.Activity["since"], whole.Activity["until"] = whole.Since, whole.Until
	var own map[string]any
	var out bytes.Buffer
	if err := TimelineJSON(&out, lines); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &own); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(whole.Activity, own) {
		t.Errorf("as JSON, the timeline of the report differs from the timeline:\n%v\n%v", whole.Activity, own)
	}

	// The keys.
	found, err := keyuse.Check(events, exposedKeys(), keyUseOptions(stops))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Keys) != len(found.Findings) || len(report.Keys) != 6 {
		t.Fatalf("%d keys in the report, %d findings", len(report.Keys), len(found.Findings))
	}
	for i, f := range found.Findings {
		got := report.Keys[i]
		if got.Name != f.Key.Name || got.Source != f.Key.Source || got.State != f.State || got.Why != f.Why || got.Uses != f.Uses || got.AsBefore != f.AsBefore ||
			got.Unread != f.Unread || !reflect.DeepEqual(got.Missing, f.Missing) || got.Before.Span != f.Before.Span || !reflect.DeepEqual(got.Before.Addresses, f.Before.Addresses) {
			t.Errorf("%s: the report says %+v, and the check %+v", f.Key.Name, got, f)
		}
		for _, pair := range []struct {
			got  []KeyPlace
			want []keyuse.Place
		}{{got.Unfamiliar, f.Unfamiliar}, {got.Uncompared, f.Uncompared}} {
			if len(pair.got) != len(pair.want) {
				t.Fatalf("%s: %d places in the report, %d in the finding", f.Key.Name, len(pair.got), len(pair.want))
			}
			for j, want := range pair.want {
				place := pair.got[j]
				if place.IP != want.IP || place.Account != want.Account || place.NewIP != want.NewIP || place.NewAccount != want.NewAccount || place.Trap != want.Trap ||
					place.Span != want.Span || place.Refused != want.Refused || place.Early != want.Early || !reflect.DeepEqual(place.Actions, want.Actions) {
					t.Errorf("%s: the report says %+v, and the check %+v", f.Key.Name, place, want)
				}
				if place.Listed > place.Events {
					t.Errorf("%s: %d of %d events of a place are in the timeline", f.Key.Name, place.Listed, place.Events)
				}
			}
		}
		if got.Listed > got.Uses {
			t.Errorf("%s: %d of %d uses are in the timeline", f.Key.Name, got.Listed, got.Uses)
		}
	}

	// Where the two meet: every line names its key, and the lines of a
	// key are the ones that name it.
	byKey := map[string]int{}
	for _, line := range report.Activity.Lines {
		for _, name := range line.Keys {
			byKey[name]++
		}
	}
	want := map[string]int{"AWS_DEPLOY_KEY": 10, "RELEASE_BOT_TOKEN": 3, "AZURE_CREDENTIALS": 2, "DOCS_TOKEN": 1}
	if !reflect.DeepEqual(byKey, want) {
		t.Errorf("the lines name %v, expected %v", byKey, want)
	}
	for _, f := range report.Keys {
		if f.Listed != want[f.Name] {
			t.Errorf("%s: %d uses are said to be in the timeline, and %d lines name it", f.Name, f.Listed, want[f.Name])
		}
	}
	if report.Activity.WithKey != 16 || report.Activity.WithoutKey != 3 || report.Activity.TrapUses != 1 {
		t.Errorf("%d lines with a key, %d without", report.Activity.WithKey, report.Activity.WithoutKey)
	}
	bot := findKey(t, report, "RELEASE_BOT_TOKEN")
	if !reflect.DeepEqual(bot.Spread, map[timeline.Spread]int{timeline.CodePushed: 1, timeline.MemberAdded: 1}) || bot.Tried != nil {
		t.Errorf("RELEASE_BOT_TOKEN: may have spread %v, tried %v", bot.Spread, bot.Tried)
	}
	if azure := findKey(t, report, "AZURE_CREDENTIALS"); azure.Spread != nil || !reflect.DeepEqual(azure.Tried, map[timeline.Spread]int{timeline.MemberAdded: 1}) {
		t.Errorf("AZURE_CREDENTIALS: may have spread %v, tried %v", azure.Spread, azure.Tried)
	}
}

// A line is put with the key the log names for it; with the keys that
// sign in as its account when the log names none; and with no key when
// it is neither. Two actions of one moment, by one account from one
// address, are told apart.
func TestALineSaysWhichExposedKeyItWasDoneWith(t *testing.T) {
	const principal = "3f2a1b0c-0000-4000-8000-0000000000aa"
	keys := []keyuse.Key{
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID},
		{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: otherKeyID},
		{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: principal},
		{Name: "AZURE_BACKUP_LOGIN", Source: activity.Azure, Account: principal},
	}
	azure := func(minutes int, action, ip string) activity.Event {
		e := did(minutes, action, principal, ip, "")
		e.Source, e.Resource = activity.Azure, "/subscriptions/00000000-0000-4000-8000-000000000001"
		return e
	}
	events := []activity.Event{
		did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID),
		did(-590, "s3:ListBuckets", buildUser, buildMachine, otherKeyID),
		azure(-580, "Microsoft.Web/sites/read", buildMachine),
		{At: timelineSince.Add(5 * time.Minute), Source: activity.Trap, Action: activity.TrapKeyUsed, IP: stranger, Resource: "acme/checkout-api, secret DEPLOY_WEBHOOK_URL"},
		// One moment, one account, one address, two keys.
		did(10, "iam:ListUsers", buildUser, stranger, madeUpKeyID),
		did(10, "s3:ListBuckets", buildUser, stranger, otherKeyID),
		// The same action twice, once with a key that is not on the list;
		// and an action for which the log names no key.
		did(11, "s3:GetObject", buildUser, stranger, "AKIA"+"IOSFODNN7OTHER00"),
		did(12, "s3:GetObject", buildUser, stranger, madeUpKeyID),
		did(13, "sts:GetCallerIdentity", buildUser, stranger, ""),
		// The log of Azure names no key: the account is all there is.
		azure(14, "Microsoft.Storage/storageAccounts/listKeys/action", stranger),
	}
	report := keyUseOf(t, events, keys, nil)

	var got []string
	for _, line := range report.Activity.Lines {
		got = append(got, line.Action+" = "+strings.Join(line.Keys, " + "))
	}
	want := []string{
		"trap-key.used = ",
		"iam:ListUsers = AWS_DEPLOY_KEY",
		"s3:ListBuckets = AWS_BACKUP_KEY",
		"s3:GetObject = ",
		"s3:GetObject = AWS_DEPLOY_KEY",
		"sts:GetCallerIdentity = ",
		"Microsoft.Storage/storageAccounts/listKeys/action = AZURE_CREDENTIALS + AZURE_BACKUP_LOGIN",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the lines:\n got %q\nwant %q", got, want)
	}
	if report.Activity.WithKey != 4 || report.Activity.WithoutKey != 2 {
		t.Errorf("%d lines with a key, %d without", report.Activity.WithKey, report.Activity.WithoutKey)
	}

	text := keyUseText(report)
	lacking(t, text,
		"Besides the use of the trap key: 4 of the actions listed were done with an exposed key, and say which. 2 were done with none of the keys that were given: it may be a colleague, or a key that is not on the list.",
		"09:45:00 aws iam:ListUsers on account 123456789012 by "+buildUser+" from 203.0.113.66 this address used a trap key; new address for this account exposed key: AWS_DEPLOY_KEY",
		"09:45:00 aws s3:ListBuckets on account 123456789012 by "+buildUser+" from 203.0.113.66 this address used a trap key; new address for this account exposed key: AWS_BACKUP_KEY",
		"09:46:00 aws s3:GetObject on account 123456789012 by "+buildUser+" from 203.0.113.66 this address used a trap key; new address for this account none of the exposed keys",
		// Two actions that differ only in the key are two entries.
		"09:47:00 aws s3:GetObject on account 123456789012 by "+buildUser+" from 203.0.113.66 this address used a trap key; new address for this account exposed key: AWS_DEPLOY_KEY",
		"exposed key: AZURE_CREDENTIALS or AZURE_BACKUP_LOGIN",
		// The use of a trap key is done with no exposed key, and is not
		// said to be.
		"09:40:00 trap the trap key of acme/checkout-api was used from 203.0.113.66 09:45:00 aws",
	)
	if n := strings.Count(text, "none of the exposed keys"); n != 2 {
		t.Errorf("%d entries are said to be done with no exposed key", n)
	}

	if n := strings.Count(flat(text), " aws s3:GetObject on "); n != 2 {
		t.Errorf("s3:GetObject is %d entries", n)
	}

	// The order the events are given in changes nothing.
	events[4], events[5], events[9] = events[5], events[9], events[4]
	if again := keyUseOf(t, events, keys, nil); !reflect.DeepEqual(again, report) {
		t.Errorf("the report depends on the order of the events:\n%+v\n%+v", again, report)
	}

	// One action done with no key on the list, alone.
	lone := keyUseText(keyUseOf(t, []activity.Event{events[0], did(11, "s3:GetObject", buildUser, stranger, "")}, keys[:1], nil))
	lacking(t, lone, "The action listed was not done with an exposed key: it may be a colleague, or a key that is not on the list.")
}

// A key is compared with its own earlier uses, an action with what its
// account did before. So a key that is used from an address its account
// knows, and that the key was never used from, stands out for the key
// and is no line of the timeline: the report says so, and still says
// what kind of action it was.
func TestAUseCanStandOutForTheKeyAndNotForTheAccount(t *testing.T) {
	events := []activity.Event{
		did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID),
		// The same account from the office, with another key.
		did(-500, "s3:ListBuckets", buildUser, office, otherKeyID),
		did(10, "iam:CreateAccessKey", buildUser, office, madeUpKeyID),
		did(20, "sts:GetCallerIdentity", buildUser, stranger, madeUpKeyID),
	}
	report := keyUseOf(t, events, []keyuse.Key{{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID}}, nil)
	key := findKey(t, report, "AWS_DEPLOY_KEY")
	if key.State != keyuse.Unfamiliar || key.Uses != 2 || key.Listed != 1 || len(key.Unfamiliar) != 2 || key.Spread != nil {
		t.Fatalf("the key: %+v", key)
	}
	fromOffice, fromStranger := key.Unfamiliar[0], key.Unfamiliar[1]
	if fromOffice.IP != office || fromOffice.Listed != 0 || !fromOffice.NewIP || !reflect.DeepEqual(fromOffice.Spread, []timeline.Spread{timeline.KeyMade}) {
		t.Errorf("from the office: %+v", fromOffice)
	}
	if fromStranger.IP != stranger || fromStranger.Listed != 1 || fromStranger.Spread != nil {
		t.Errorf("from the stranger: %+v", fromStranger)
	}
	if len(report.Activity.Lines) != 1 || report.Activity.Lines[0].IP != stranger {
		t.Fatalf("the timeline: %+v", report.Activity.Lines)
	}
	lacking(t, keyUseText(report),
		"Exposed keys since 2026-01-12 at 09:35 UTC: the key was used from an address or by an account that is new for it.",
		"- from 198.51.100.31 by "+buildUser+": 1 action, on 2026-01-12 at 09:45:00 UTC; new address for this key; not in the timeline did: iam:CreateAccessKey; of a kind that spreads an attack: new key",
		"- from 203.0.113.66 by "+buildUser+": 1 action, on 2026-01-12 at 09:55:00 UTC; new address for this key did: sts:GetCallerIdentity In the timeline: 1 of these 2 uses.",
	)

	// The key-use check puts a use with a place by its address and its
	// account, without regard to capitals: a line is counted in the
	// place of its own account, also when two accounts share an address.
	places := findKey(t, keyUseOf(t, []activity.Event{
		events[0],
		did(20, "sts:GetCallerIdentity", buildUser, stranger, madeUpKeyID),
		did(21, "s3:ListBuckets", strings.ToUpper(buildUser), stranger, madeUpKeyID),
		did(22, "iam:ListUsers", "arn:aws:iam::123456789012:user/someone-else", stranger, madeUpKeyID),
	}, []keyuse.Key{{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID}}, nil), "AWS_DEPLOY_KEY")
	if places.Listed != 3 || len(places.Unfamiliar) != 2 {
		t.Fatalf("two accounts from one address: %+v", places)
	}
	if own, other := places.Unfamiliar[0], places.Unfamiliar[1]; own.Events != 2 || own.Listed != 2 || other.Events != 1 || other.Listed != 1 || !other.NewAccount {
		t.Errorf("two accounts from one address: %+v and %+v", own, other)
	}
}

// A use from before the time given for the incident is judged when it
// came from an address that had used a trap key, from the moment the
// address first did. Both parts say so of the same uses: the place the key was
// used from counts them, and the lines are marked and name the key. What
// the address did with the key before it used the trap key is what the
// key usually did, and the use at the moment the incident began is not
// an early one.
func TestAUseFromBeforeTheTimeGivenIsSaidSoInBothParts(t *testing.T) {
	trap := func(minutes int) activity.Event {
		return activity.Event{At: timelineSince.Add(time.Duration(minutes) * time.Minute), Source: activity.Trap, Action: activity.TrapKeyUsed, IP: stranger,
			Resource: "acme/checkout-api, secret DEPLOY_WEBHOOK_URL"}
	}
	events := []activity.Event{
		did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID),
		did(-400, "s3:ListBuckets", buildUser, stranger, madeUpKeyID),
		// The address used the trap key twice: the first time counts.
		trap(-100),
		trap(-300),
		did(-300, "iam:CreateAccessKey", buildUser, stranger, madeUpKeyID),
		did(0, "s3:GetObject", buildUser, stranger, madeUpKeyID),
		did(10, "iam:ListUsers", buildUser, stranger, madeUpKeyID),
	}
	report := keyUseOf(t, events, []keyuse.Key{{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID}}, nil)

	key := findKey(t, report, "AWS_DEPLOY_KEY")
	if key.State != keyuse.Unfamiliar || key.Uses != 3 || key.AsBefore != 0 || key.Listed != 3 || key.Before.Events != 2 ||
		!reflect.DeepEqual(key.Before.Addresses, []string{buildMachine, stranger}) || !reflect.DeepEqual(key.Spread, map[timeline.Spread]int{timeline.KeyMade: 1}) {
		t.Fatalf("the key: %+v", key)
	}
	if len(key.Unfamiliar) != 1 || len(key.Uncompared) != 0 {
		t.Fatalf("the places of the key: %+v", key)
	}
	if place := key.Unfamiliar[0]; place.IP != stranger || place.Events != 3 || place.Early != 1 || place.Listed != 3 || !place.Trap || place.NewIP ||
		!place.First.Equal(timelineSince.Add(-300*time.Minute)) || !place.Last.Equal(timelineSince.Add(10*time.Minute)) {
		t.Errorf("the place of the key: %+v", place)
	}

	var got []string
	for _, line := range report.Activity.Lines {
		got = append(got, fmt.Sprintf("%s early=%v %s", line.Action, line.Early, strings.Join(line.Keys, " + ")))
	}
	want := []string{
		"iam:CreateAccessKey early=true AWS_DEPLOY_KEY",
		"trap-key.used early=true ",
		"trap-key.used early=true ",
		"s3:GetObject early=false AWS_DEPLOY_KEY",
		"iam:ListUsers early=false AWS_DEPLOY_KEY",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the lines:\n got %q\nwant %q", got, want)
	}
	if report.Activity.WithKey != 3 || report.Activity.WithoutKey != 0 || len(report.Activity.Unlisted) != 0 {
		t.Errorf("%d lines with a key, %d without, %d actions kept apart", report.Activity.WithKey, report.Activity.WithoutKey, len(report.Activity.Unlisted))
	}

	text := keyUseText(report)
	lacking(t, text,
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 5 actions stand out.",
		"3 of them are from before 2026-01-12 at 09:35 UTC, the time given for the incident: they are the use of a trap key or came from an address that had used one, so the theft began earlier than that.",
		"Used 2 times since the incident began, and 1 time before the time given for it, from an address that had used a trap key: 3 from an address or by an account that is new for it. Its other uses before the incident: 2 uses from 2 addresses, from 2026-01-11 on.",
		"- from 203.0.113.66 by "+buildUser+": 3 actions, on 2026-01-12 from 04:35:00 to 09:45:00 UTC; this address used a trap key; 1 before the time given for the incident did: iam:CreateAccessKey, s3:GetObject, iam:ListUsers; of a kind that spreads an attack: new key In the timeline: all 3 uses. MAY HAVE SPREAD: 1 new key.",
		"04:35:00 aws iam:CreateAccessKey on account 123456789012 (before the time given for the incident) by "+buildUser+" from 203.0.113.66 this address used a trap key MAY HAVE SPREAD: new key exposed key: AWS_DEPLOY_KEY",
		"04:35:00 trap the trap key of acme/checkout-api was used (2 times, until 07:55:00; before the time given for the incident) from 203.0.113.66",
		"09:35:00 aws s3:GetObject on account 123456789012 by "+buildUser+" from 203.0.113.66 this address used a trap key exposed key: AWS_DEPLOY_KEY",
	)
	if n := strings.Count(flat(text), "before the time given for the incident)"); n != 2 {
		t.Errorf("%d entries are said to be from before the time given", n)
	}
	if asJSON := keyUseJSON(t, report); strings.Count(asJSON, `"before_the_incident": true`) != 3 || strings.Count(asJSON, `"before_the_incident": 1`) != 1 {
		t.Errorf("what is from before the time given, in the JSON:\n%s", asJSON)
	}

	// A key that was used only before the time given, and of which the
	// record shows nothing else: it is not said to be used since.
	only := keyUseText(keyUseOf(t, []activity.Event{trap(-300), did(-300, "iam:CreateAccessKey", buildUser, stranger, madeUpKeyID), did(-200, "s3:GetObject", buildUser, stranger, madeUpKeyID)},
		[]keyuse.Key{{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID}}, nil))
	lacking(t, only,
		"UNFAMILIAR AWS_DEPLOY_KEY (aws) Not used since the incident began, and used 2 times before the time given for it, from an address that had used a trap key: 2 from an address or by an account that is new for it. The record shows no other use of this key before the incident. - from 203.0.113.66",
		"All 3 are from before 2026-01-12 at 09:35 UTC, the time given for the incident: ",
	)
	if strings.Contains(flat(only), "Used ") {
		t.Errorf("a key that was used only before the time given is said to be used since:\n%s", only)
	}

	// Without such a use the words are as they were, and a use from after
	// the end of the time to check is a use since the incident began.
	end := int(timelineUntil.Sub(timelineSince) / time.Minute)
	later := keyUseText(keyUseOf(t, []activity.Event{events[0], did(10, "s3:GetObject", buildUser, stranger, madeUpKeyID), did(end+60, "iam:ListUsers", buildUser, stranger, madeUpKeyID)},
		[]keyuse.Key{{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID}}, nil))
	lacking(t, later,
		"Used 2 times since the incident began: 2 from an address or by an account that is new for it. Before the incident: 1 use from 1 address, from 2026-01-11 on.",
		"1 of the actions in this report was done after 2026-01-12 at 18:00 UTC, the end of the time to check, and is judged like the others.",
	)
	for _, absent := range []string{"before the time given", "other use"} {
		if strings.Contains(flat(later), absent) {
			t.Errorf("a report without a use from before the time given says %q:\n%s", absent, later)
		}
	}
}

// The end of the time to check says how far the logs have to reach, and
// nothing about an action. Wherever it is put, the record gives the same
// lines and the same actions kept apart, each with the same exposed
// keys, and the same uses of each key: an action after the end is
// judged, listed and put with its key like any other. What moves with
// it is what the logs prove.
func TestTheEndOfTheTimeToCheckDecidesNothingAboutAnAction(t *testing.T) {
	events := timelineEvents(t)
	whole := keyUseOf(t, events, exposedKeys(), nil)
	proven := 0
	for _, key := range whole.Keys {
		if key.State == keyuse.Familiar || key.State == keyuse.NotUsed {
			proven++
		}
	}
	quiet := 0
	for _, s := range whole.Activity.Sources {
		if s.State == timeline.AsBefore {
			quiet++
		}
	}
	if len(whole.Activity.Lines) < 10 || len(whole.Activity.Unlisted) == 0 || proven == 0 || quiet == 0 {
		t.Fatalf("%d lines, %d actions kept apart, %d keys and %d sources of which the logs prove something: the test shows little",
			len(whole.Activity.Lines), len(whole.Activity.Unlisted), proven, quiet)
	}

	soon, late := timelineSince.Add(time.Second), timelineUntil.AddDate(0, 0, 7)
	for _, end := range []time.Time{soon, timelineSince.Add(20 * time.Minute), late} {
		opts := keyUseOptions(nil)
		opts.Until = end
		got, err := NewKeyUse(events, exposedKeys(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Since.Equal(whole.Since) || !got.Until.Equal(end) {
			t.Errorf("the report is from %v to %v", got.Since, got.Until)
		}

		if !reflect.DeepEqual(got.Activity.Lines, whole.Activity.Lines) {
			t.Errorf("checked to %v, the lines are\n%+v\nand not\n%+v", end, got.Activity.Lines, whole.Activity.Lines)
		}
		if !reflect.DeepEqual(got.Activity.Unlisted, whole.Activity.Unlisted) {
			t.Errorf("checked to %v, kept apart are\n%+v\nand not\n%+v", end, got.Activity.Unlisted, whole.Activity.Unlisted)
		}
		if got.Activity.WithKey != whole.Activity.WithKey || got.Activity.WithoutKey != whole.Activity.WithoutKey || got.Activity.TrapUses != whole.Activity.TrapUses {
			t.Errorf("checked to %v: %d lines with a key, %d without, %d uses of a trap key", end, got.Activity.WithKey, got.Activity.WithoutKey, got.Activity.TrapUses)
		}
		for i, s := range got.Activity.Sources {
			was := whole.Activity.Sources[i]
			if s.Source != was.Source || s.Before != was.Before || s.Judged != was.Judged || s.Suspicious != was.Suspicious || s.Refused != was.Refused ||
				s.AsBefore != was.AsBefore || s.ByAccountOnly != was.ByAccountOnly || s.NotCompared != was.NotCompared {
				t.Errorf("checked to %v, the source is\n%+v\nand was\n%+v", end, s, was)
			}
			if end.Equal(late) && (s.State == timeline.AsBefore || !reflect.DeepEqual(s.Missing, []keyuse.Period{{From: timelineUntil, To: late}})) {
				t.Errorf("checked to a week after the logs end, the source is %+v", s)
			}
			if end.Equal(soon) && (len(s.Missing) != 0 || s.State == timeline.AsBefore != (s.Suspicious == 0)) {
				t.Errorf("checked to the second after the incident began, the source is %+v", s)
			}
		}
		for _, was := range whole.Keys {
			key := findKey(t, got, was.Name)
			if key.Uses != was.Uses || key.AsBefore != was.AsBefore || key.Listed != was.Listed || !reflect.DeepEqual(key.Before, was.Before) ||
				!reflect.DeepEqual(key.Unfamiliar, was.Unfamiliar) || !reflect.DeepEqual(key.Uncompared, was.Uncompared) ||
				!reflect.DeepEqual(key.Spread, was.Spread) || !reflect.DeepEqual(key.Tried, was.Tried) {
				t.Errorf("checked to %v, the key is\n%+v\nand was\n%+v", end, key, was)
			}
			found := was.State == keyuse.Unfamiliar || was.State == keyuse.Tried
			if found && key.State != was.State {
				t.Errorf("checked to %v, %s is %s and was %s", end, key.Name, key.State, was.State)
			}
			if end.Equal(late) && (key.State > keyuse.Unknown || !reflect.DeepEqual(key.Missing, []keyuse.Period{{From: timelineUntil, To: late}})) {
				t.Errorf("checked to a week after the logs end, the key is %+v", key)
			}
		}
	}
}

// The two times are moments. Told as the time of another place, they
// give the report they give in UTC, and a report says its times in UTC
// however it holds them.
func TestTheKeyUseReportSaysItsTimesInUTC(t *testing.T) {
	events := timelineEvents(t)
	stops := map[string]time.Time{activity.GCP: noon}
	want := keyUseOf(t, events, exposedKeys(), stops)

	zone := time.FixedZone("", 5*3600+1800)
	opts := keyUseOptions(stops)
	opts.Since, opts.Until = opts.Since.In(zone), opts.Until.In(zone)
	got, err := NewKeyUse(events, exposedKeys(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got.Since.Location() != time.UTC || got.Until.Location() != time.UTC {
		t.Errorf("the report is from %v to %v", got.Since, got.Until)
	}
	if keyUseJSON(t, got) != keyUseJSON(t, want) || keyUseText(got) != keyUseText(want) {
		t.Errorf("the times told as those of another place give another report:\n%s", keyUseJSON(t, got))
	}

	moved := want
	moved.Since, moved.Until = want.Since.In(zone), want.Until.In(zone)
	if text := keyUseText(moved); text != keyUseText(want) {
		t.Errorf("a report that holds its times as those of another place prints them so:\n%s", text)
	}
}

// What a timeline keeps out of its texts is kept out of the whole
// report: the ID of a key, a digest, what a word says is a secret, the
// names of secrets, the programs and the entry names. Each event here
// passes the record's check, so it is the report that has to leave them
// out.
func TestTheKeyUseReportKeepsWhatATimelineKeeps(t *testing.T) {
	keys := []keyuse.Key{
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID},
		{Name: "OPS_LOGIN", Source: activity.AWS, Account: "dana password PLANTED-hunter2"},
	}
	events := []activity.Event{
		did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID),
		did(-590, "sts:GetCallerIdentity", "dana password PLANTED-hunter2", buildMachine, ""),
		{At: timelineSince.Add(time.Minute), Source: activity.AWS, Action: "iam:CreateAccessKey " + otherKeyID, Account: buildUser, IP: stranger,
			Resource: "user ci-deploy, AccessKey " + otherKeyID, KeyID: madeUpKeyID, Agent: "PLANTED-program/1.0", ID: "PLANTED-entry"},
		{At: timelineSince.Add(2 * time.Minute), Source: activity.AWS, Action: "secretsmanager:GetSecretValue", Account: buildUser, IP: stranger,
			Resource: "SecretId prod/PLANTED-db", KeyID: madeUpKeyID, Agent: "PLANTED-program/1.0"},
		{At: timelineSince.Add(3 * time.Minute), Source: activity.AWS, Action: "s3:GetObject", Account: buildUser + " sha256:" + madeUpDigest, IP: stranger,
			Resource: "arn:aws:s3:::acme-builds/app.tgz, digest sha256:" + madeUpDigest, KeyID: madeUpKeyID},
		did(4, "sts:GetCallerIdentity", "dana password PLANTED-hunter2", stranger, ""),
	}
	for i, e := range events {
		if err := e.Check(); err != nil {
			t.Fatalf("event %d is refused by the record, and tries nothing here: %v", i+1, err)
		}
	}
	report := keyUseOf(t, events, keys, nil)
	if len(report.Activity.Lines) != 4 || findKey(t, report, "AWS_DEPLOY_KEY").Listed != 3 || findKey(t, report, "OPS_LOGIN").Listed != 1 {
		t.Fatalf("the report: %+v", report)
	}
	text, asJSON := keyUseText(report), keyUseJSON(t, report)
	for _, out := range []string{text, asJSON} {
		for _, hidden := range []string{"PLANTED", "hunter2", madeUpKeyID, otherKeyID, "AKIA", madeUpDigest, "prod/", ", AccessKey"} {
			if strings.Contains(out, hidden) {
				t.Errorf("the report holds %q:\n%s", hidden, out)
			}
		}
	}
	lacking(t, text,
		"UNFAMILIAR AWS_DEPLOY_KEY (aws)",
		"did: iam:CreateAccessKey [removed], secretsmanager:GetSecretValue; of a kind that spreads an attack: new key",
		"- from 203.0.113.66 by "+buildUser+" [removed]: 1 action",
		"UNFAMILIAR OPS_LOGIN (aws)",
		"- from 203.0.113.66 by dana password [removed]: 1 action",
		"iam:CreateAccessKey [removed] on a secret or key of user ci-deploy (name left out) by "+buildUser+" from 203.0.113.66 new address for this account MAY HAVE SPREAD: new key exposed key: AWS_DEPLOY_KEY",
		"by dana password [removed] from 203.0.113.66 new address for this account exposed key: OPS_LOGIN",
	)

	// A record with a token in it gives no report, whichever field holds
	// it, and the message does not repeat the token.
	token := "gh" + "p_" + strings.Repeat("aB3dE6gH9", 4)
	for field, put := range map[string]func(e *activity.Event){
		"resource":   func(e *activity.Event) { e.Resource = "acme/checkout-api " + token },
		"account":    func(e *activity.Event) { e.Account += " " + token },
		"user_agent": func(e *activity.Event) { e.Agent = "curl/8.4.0 " + token },
		"key_id":     func(e *activity.Event) { e.KeyID = token },
	} {
		bad := append([]activity.Event(nil), events...)
		put(&bad[3])
		made, err := NewKeyUse(bad, keys, keyUseOptions(nil))
		if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "event 4") || !strings.Contains(err.Error(), field) {
			t.Errorf("a record with a token in the %s of an event gave %v", field, err)
		}
		if !reflect.DeepEqual(made, KeyUse{}) {
			t.Errorf("a record with a token in the %s of an event gave a report: %+v", field, made)
		}
		if out := keyUseText(made); strings.Contains(out, stranger) || strings.Contains(out, token) || strings.Contains(out, "AWS_DEPLOY_KEY") {
			t.Errorf("something of the record was printed:\n%s", out)
		}
	}

	// A key cannot be given a name that is its ID, a digest or a secret,
	// and two keys cannot have one name. The message repeats no name.
	for why, bad := range map[string][]keyuse.Key{
		"the ID of a key as its name":     {keys[0], {Name: otherKeyID, Source: activity.AWS, KeyID: otherKeyID}},
		"a digest as its name":            {keys[0], {Name: madeUpDigest, Source: activity.AWS, KeyID: otherKeyID}},
		"a token as its name":             {keys[0], {Name: token, Source: activity.AWS, KeyID: otherKeyID}},
		"the name of another key":         {keys[0], {Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: otherKeyID}},
		"a key in the place of its ID":    {keys[0], {Name: "AWS_OTHER_KEY", Source: activity.AWS, KeyID: "PLANTED-hunter2"}},
		"a token in the account it signs": {keys[0], {Name: "AWS_OTHER_KEY", Source: activity.AWS, Account: "dana " + token}},
	} {
		made, err := NewKeyUse(events, bad, keyUseOptions(nil))
		if err == nil || !strings.Contains(err.Error(), "2") {
			t.Errorf("a key with %s gave %v", why, err)
			continue
		}
		for _, hidden := range []string{otherKeyID, madeUpDigest, token, "PLANTED", "AWS_DEPLOY_KEY"} {
			if strings.Contains(err.Error(), hidden) {
				t.Errorf("a key with %s: the message repeats it: %v", why, err)
			}
		}
		if !reflect.DeepEqual(made, KeyUse{}) {
			t.Errorf("a key with %s gave a report: %+v", why, made)
		}
	}
}

// A value that stands behind a field named in one word, with more after
// the word that says a secret comes next, or behind an "@", is in no
// part of the report: not in a line, not in what is said of a key and
// not in what is kept apart. An address stays whole.
func TestTheKeyUseReportKeepsNoValueOfAFieldAndNoneBehindAnAt(t *testing.T) {
	const login = "dana apiToken@PLANTED-hunter2"
	const robot = "deploy-key@acme-prod.iam.gserviceaccount.com"
	keys := []keyuse.Key{
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID},
		{Name: "OPS_LOGIN", Source: activity.AWS, Account: login},
		{Name: "GCP_DEPLOY_KEY", Source: activity.GCP, Account: robot},
	}
	gcp := func(minutes int, ip, resource string) activity.Event {
		return activity.Event{At: timelineSince.Add(time.Duration(minutes) * time.Minute), Source: activity.GCP, Action: "storage.objects.get", Account: robot, IP: ip, Resource: resource}
	}
	events := []activity.Event{
		did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID),
		did(-590, "sts:GetCallerIdentity", login, buildMachine, ""),
		gcp(-580, buildMachine, "projects/_/buckets/acme-builds"),
		{At: timelineSince.Add(time.Minute), Source: activity.AWS, Action: "secretsmanager:PutSecretValue secretBinary PLANTED-hunter2", Account: buildUser, IP: stranger,
			Resource: "acme-vault, clientSecretBase64 PLANTED-hunter2", KeyID: madeUpKeyID},
		{At: timelineSince.Add(2 * time.Minute), Source: activity.AWS, Action: "sts:AssumeRole", Account: buildUser + " apiTokenV2 PLANTED-12", IP: stranger,
			Resource: "acme/checkout-api, accessTokenExpiresAt PLANTED-13", KeyID: madeUpKeyID},
		did(3, "sts:GetCallerIdentity", login, stranger, ""),
		{At: timelineSince.Add(4 * time.Minute), Source: activity.AWS, Action: "iam:CreateAccessKey", Account: buildUser, IP: buildMachine,
			Resource: "user ci-deploy, password@PLANTED-hunter2", KeyID: madeUpKeyID},
		gcp(5, stranger, "projects/-/serviceAccounts/"+robot),
	}
	for i, e := range events {
		if err := e.Check(); err != nil {
			t.Fatalf("event %d is refused by the record, and tries nothing here: %v", i+1, err)
		}
	}
	report := keyUseOf(t, events, keys, nil)
	if len(report.Activity.Lines) != 4 || len(report.Activity.Unlisted) != 1 {
		t.Fatalf("%d lines and %d actions kept apart", len(report.Activity.Lines), len(report.Activity.Unlisted))
	}
	if findKey(t, report, "AWS_DEPLOY_KEY").Listed != 2 || findKey(t, report, "OPS_LOGIN").Listed != 1 || findKey(t, report, "GCP_DEPLOY_KEY").Listed != 1 {
		t.Fatalf("the keys: %+v", report.Keys)
	}
	text, asJSON := keyUseText(report), keyUseJSON(t, report)
	for _, out := range []string{text, asJSON} {
		for _, hidden := range []string{"PLANTED", "hunter2", madeUpKeyID} {
			if strings.Contains(out, hidden) {
				t.Errorf("the report holds %q:\n%s", hidden, out)
			}
		}
	}
	lacking(t, text,
		"secretsmanager:PutSecretValue [removed] on a secret or key of acme-vault (name left out) by "+buildUser+" from 203.0.113.66",
		"sts:AssumeRole on a secret or key of acme/checkout-api (name left out) by "+buildUser+" apiTokenV2 [removed] from 203.0.113.66",
		"- from 203.0.113.66 by "+buildUser+" apiTokenV2 [removed]: 1 action",
		"- from 203.0.113.66 by dana apiToken [removed]: 1 action",
		"by dana apiToken [removed] from 203.0.113.66 new address for this account exposed key: OPS_LOGIN",
		"iam:CreateAccessKey on a secret or key of user ci-deploy (name left out) by "+buildUser+" from 198.51.100.7",
		"storage.objects.get on projects/-/serviceAccounts/"+robot+" by "+robot+" from 203.0.113.66 new address for this account exposed key: GCP_DEPLOY_KEY",
	)
}

// The first sentence says the state that needs attention soonest, for
// one key and for several, and a report without keys is the timeline.
func TestTheWordsForTheExposedKeys(t *testing.T) {
	usual := did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID)
	backup := did(-590, "s3:ListBuckets", "arn:aws:iam::123456789012:user/backup", buildMachine, otherKeyID)
	deploy := keyuse.Key{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID}
	other := keyuse.Key{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: otherKeyID}
	refused := did(10, "iam:CreateUser", buildUser, stranger, madeUpKeyID)
	refused.Refused = true

	for _, c := range []struct {
		name   string
		events []activity.Event
		keys   []keyuse.Key
		stops  map[string]time.Time
		wants  []string
	}{
		{name: "one key, used by a stranger",
			events: []activity.Event{usual, did(10, "sts:GetCallerIdentity", buildUser, stranger, madeUpKeyID)}, keys: []keyuse.Key{deploy},
			wants: []string{"Exposed keys since 2026-01-12 at 09:35 UTC: the key was used from an address or by an account that is new for it. Checked to 2026-01-12 at 18:00 UTC. Suspicious activity since",
				"The action listed was done with an exposed key, and says which.",
				"UNFAMILIAR AWS_DEPLOY_KEY (aws) Used 1 time since the incident began: 1 from an address or by an account that is new for it. Before the incident: 1 use from 1 address, from 2026-01-11 on.",
				"In the timeline: this use."}},
		{name: "two keys, both used by a stranger",
			events: []activity.Event{usual, backup, did(10, "sts:GetCallerIdentity", buildUser, stranger, madeUpKeyID), did(11, "s3:ListBuckets", "arn:aws:iam::123456789012:user/backup", stranger, otherKeyID)},
			keys:   []keyuse.Key{deploy, other},
			wants:  []string{"Exposed keys since 2026-01-12 at 09:35 UTC: all 2 were used from an address or by an account that is new for them.", "Of the 2 keys: 2 UNFAMILIAR."}},
		{name: "one of two tried, and refused",
			events: []activity.Event{usual, backup, refused}, keys: []keyuse.Key{deploy, other},
			wants: []string{"Exposed keys since 2026-01-12 at 09:35 UTC: 1 of 2 was tried from an address or by an account that is new for it, and every try was refused.",
				"Of the 2 keys: 1 TRIED, 1 NOT USED.",
				"TRIED AWS_DEPLOY_KEY (aws) Used 1 time since the incident began: 1 from an address or by an account that is new for it.",
				"- from 203.0.113.66 by " + buildUser + ": 1 action, refused, on 2026-01-12 at 09:45:00 UTC; new address for this key did: iam:CreateUser; of a kind that spreads an attack: new member In the timeline: this use. Tried, and refused: 1 new member.",
				"NOT USED AWS_BACKUP_KEY (aws) The record shows no use of it since the incident began. Before the incident: 1 use from 1 address, from 2026-01-11 on."}},
		{name: "used as before, on a log that stops at noon",
			events: []activity.Event{usual, did(10, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID)}, keys: []keyuse.Key{deploy},
			stops: map[string]time.Time{activity.AWS: noon},
			wants: []string{"Exposed keys since 2026-01-12 at 09:35 UTC: not known whether the key was used by someone else. The record does not show it, and does not show that it was not: see below.",
				"Not known whether anything suspicious was done since 2026-01-12 at 09:35 UTC.",
				"UNKNOWN AWS_DEPLOY_KEY (aws) Used 1 time since the incident began: 1 as before.",
				"No log covers: from 2026-01-12 at 12:00 UTC to 2026-01-12 at 18:00 UTC. A use of this key then would not show. In the timeline: not this use. It does not stand out there."}},
		{name: "two keys, one not settled",
			events: []activity.Event{usual, backup, did(10, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID), did(11, "s3:ListBuckets", "arn:aws:iam::123456789012:user/backup", "", otherKeyID)},
			keys:   []keyuse.Key{deploy, other},
			wants: []string{"Exposed keys since 2026-01-12 at 09:35 UTC: not known for 1 of 2 whether someone else used it.", "Of the 2 keys: 1 UNKNOWN, 1 FAMILIAR.",
				"FAMILIAR AWS_DEPLOY_KEY (aws) Used 1 time since the incident began: 1 as before. Before the incident: 1 use from 1 address, from 2026-01-11 on. The logs of this source cover all of the time, so nothing else was done with it."}},
		{name: "two keys, used as before and not used",
			events: []activity.Event{usual, backup, did(10, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID)}, keys: []keyuse.Key{deploy, other},
			wants: []string{"Exposed keys since 2026-01-12 at 09:35 UTC: none of the 2 was used from an address or by an account that is new for it, and the logs cover all of that time. Checked to 2026-01-12 at 18:00 UTC.",
				"No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC",
				"Of the 2 keys: 1 FAMILIAR, 1 NOT USED."}},
		{name: "one key, not used",
			events: []activity.Event{usual}, keys: []keyuse.Key{deploy},
			wants: []string{"Exposed keys since 2026-01-12 at 09:35 UTC: the key was not used from an address or by an account that is new for it, and the logs cover all of that time."}},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := keyUseText(keyUseOf(t, c.events, c.keys, c.stops))
			lacking(t, text, c.wants...)
			if len(c.keys) == 1 && strings.Contains(text, "Of the 1 keys") {
				t.Errorf("one key is counted by state:\n%s", text)
			}
		})
	}

	// Without keys, the report is the timeline: the same lines, with no
	// key under any of them.
	events := []activity.Event{usual, did(10, "sts:GetCallerIdentity", buildUser, stranger, madeUpKeyID)}
	none := keyUseOf(t, events, nil, nil)
	text := keyUseText(none)
	lacking(t, text, "Exposed keys since 2026-01-12 at 09:35 UTC: none was given, so no key was looked for. Checked to 2026-01-12 at 18:00 UTC. Suspicious activity since 2026-01-12 at 09:35 UTC: 1 action stands out.")
	for _, word := range []string{"exposed key:", "none of the exposed keys", "done with an exposed key", "Of the 0 keys"} {
		if strings.Contains(text, word) {
			t.Errorf("a report without keys says %q:\n%s", word, text)
		}
	}
	if asJSON := keyUseJSON(t, none); !strings.Contains(asJSON, `"keys": []`) || strings.Contains(asJSON, "exposed_keys") {
		t.Errorf("a report without keys, as JSON:\n%s", asJSON)
	}
	lines := timelineText(timelineOf(t, events, nil))
	if body := lines[strings.Index(lines, "SUSPICIOUS"):]; !strings.HasSuffix(text, body) {
		t.Errorf("a report without keys does not end in the timeline:\n%s\n%s", text, body)
	}
}

// The code of the report names no field that holds the ID of a key, the
// program that used it, the entry of the log or what an action was done
// to: which key an event was done with, it asks the key-use check.
func TestTheKeyUseReportReadsNoKey(t *testing.T) {
	tree, err := parser.ParseFile(token.NewFileSet(), "keyuse.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	selectors := 0
	ast.Inspect(tree, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			selectors++
			switch sel.Sel.Name {
			case "KeyID", "Agent", "ID", "Agents", "Resource", "Resources":
				t.Errorf("keyuse.go reads .%s", sel.Sel.Name)
			}
		}
		return true
	})
	if selectors < 100 {
		t.Fatalf("only %d names were read: the test shows nothing", selectors)
	}

	// A finding and a place of the report have no field for them either.
	for _, kind := range []reflect.Type{reflect.TypeOf(KeyFinding{}), reflect.TypeOf(KeyPlace{}), reflect.TypeOf(KeyLine{}), reflect.TypeOf(KeyBefore{})} {
		for i := 0; i < kind.NumField(); i++ {
			switch name := strings.Split(kind.Field(i).Tag.Get("json"), ",")[0]; name {
			case "key_id", "key", "user_agents", "user_agent", "resources", "id":
				t.Errorf("%s has a field %s", kind.Name(), name)
			}
		}
	}
}

// An action that the timeline keeps apart says which exposed key it was
// done with, as a line does. It is in no count of the report and in no
// finding about a key: the report on the same record with harmless
// actions in their places says the same of the keys and of the timeline.
func TestWhatIsKeptApartSaysWhichExposedKey(t *testing.T) {
	unlistedKeyID := "AKIA" + "IZ3MADEUPEXAMPLE"
	keys := []keyuse.Key{
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID},
		{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: otherKeyID},
	}
	record := func(key, release string) []activity.Event {
		return []activity.Event{
			did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID),
			did(-590, "s3:ListBuckets", buildUser, buildMachine, unlistedKeyID),
			// From the build's machine, after the incident began: with an
			// exposed key, and with a key that is not on the list.
			did(10, key, buildUser, buildMachine, madeUpKeyID),
			did(11, release, buildUser, buildMachine, unlistedKeyID),
			// From an address the key was never used from.
			did(12, "iam:CreateUser", buildUser, stranger, madeUpKeyID),
		}
	}
	report := keyUseOf(t, record("iam:CreateAccessKey", "ecr:PutImage"), keys, nil)
	plain := keyUseOf(t, record("iam:ListAccessKeys", "ecr:BatchGetImage"), keys, nil)

	apart := report.Activity.Unlisted
	if len(apart) != 2 || apart[0].Spread != timeline.KeyMade || apart[1].Spread != timeline.PackageReleased ||
		!reflect.DeepEqual(apart[0].Keys, []string{"AWS_DEPLOY_KEY"}) || apart[1].Keys != nil || apart[0].NotListed != timeline.LikeBefore {
		t.Fatalf("apart from the timeline: %+v", apart)
	}
	if len(plain.Activity.Unlisted) != 0 || plain.Activity.Unlisted == nil {
		t.Errorf("with harmless actions, apart from the timeline: %+v", plain.Activity.Unlisted)
	}

	// The counts and the findings are those of the lines.
	if len(report.Activity.Lines) != 1 || report.Activity.WithKey != 1 || report.Activity.WithoutKey != 0 {
		t.Errorf("%d lines, %d with an exposed key, %d with none", len(report.Activity.Lines), report.Activity.WithKey, report.Activity.WithoutKey)
	}
	deploy := findKey(t, report, "AWS_DEPLOY_KEY")
	if deploy.State != keyuse.Unfamiliar || deploy.Uses != 2 || deploy.AsBefore != 1 || deploy.Listed != 1 ||
		!reflect.DeepEqual(deploy.Spread, map[timeline.Spread]int{timeline.MemberAdded: 1}) || deploy.Tried != nil {
		t.Errorf("AWS_DEPLOY_KEY: %+v", deploy)
	}
	if !reflect.DeepEqual(report.Keys, plain.Keys) {
		t.Errorf("the findings about the keys differ with what is kept apart:\n%+v\n%+v", report.Keys, plain.Keys)
	}
	// The new key and the new member are followed by their kinds too.
	followed := report.Activity.Followed
	report.Activity.Unlisted, report.Activity.Followed = plain.Activity.Unlisted, plain.Activity.Followed
	if !reflect.DeepEqual(report.Activity, plain.Activity) {
		t.Errorf("but for what is kept apart, the two reports differ:\n%+v\n%+v", report.Activity, plain.Activity)
	}
	report.Activity.Unlisted, report.Activity.Followed = apart, followed

	text, asJSON := keyUseText(report), keyUseJSON(t, report)
	lacking(t, text,
		"Apart from the timeline: 2 actions of a kind that spreads an attack were done as before, and are listed at the end: 1 new key and 1 package release.",
		"The action listed was done with an exposed key, and says which.",
		"MAY HAVE SPREAD: new member exposed key: AWS_DEPLOY_KEY Of a kind that spreads an attack, and not in the timeline",
		"09:45:00 aws iam:CreateAccessKey on account 123456789012 by "+buildUser+" from "+buildMachine+" new key; as before "+firstTime+" exposed key: AWS_DEPLOY_KEY",
		"09:46:00 aws ecr:PutImage on account 123456789012 by "+buildUser+" from "+buildMachine+" package release; as before "+firstTime+" none of the exposed keys",
	)
	lacking(t, asJSON, `"could_spread_not_listed": [`, `"not_listed": "as before"`, `"could_spread": "package release"`)
	for _, out := range []string{text, asJSON} {
		for _, held := range []string{madeUpKeyID, otherKeyID, unlistedKeyID, "AKIA", "key_id"} {
			if strings.Contains(out, held) {
				t.Errorf("the report holds %q", held)
			}
		}
	}

	// Without keys, nothing stands under what is kept apart.
	alone := keyUseText(keyUseOf(t, record("iam:CreateAccessKey", "ecr:PutImage"), nil, nil))
	lacking(t, alone, "09:45:00 aws iam:CreateAccessKey on account 123456789012 by "+buildUser+" from "+buildMachine+" new key; as before "+firstTime+" 09:46:00 aws")
	if strings.Contains(alone, "exposed key:") || strings.Contains(alone, "none of the exposed keys") {
		t.Errorf("a report without keys says which key:\n%s", alone)
	}

	// What is kept apart has no place for a key, a program or an entry.
	for _, kind := range []reflect.Type{reflect.TypeOf(KeyUnlisted{}), reflect.TypeOf(timeline.Unlisted{})} {
		for i := 0; i < kind.NumField(); i++ {
			switch name := strings.Split(kind.Field(i).Tag.Get("json"), ",")[0]; name {
			case "key_id", "key", "user_agents", "user_agent", "resources", "id":
				t.Errorf("%s has a field %s", kind.Name(), name)
			}
		}
	}
}

// A refused action, a name that only reads like an operation and an
// event that is in the record twice, in the report on the exposed keys.
// What is kept apart is told from the timeline alone: it makes no
// finding about a key, and what the key-use check says of each key is
// what it says of the same record with a harmless action in its place.
func TestWhatIsKeptApartLeavesTheKeysAsTheyWere(t *testing.T) {
	const heading = "Of a kind that spreads an attack, and not in the timeline"
	keys := []keyuse.Key{
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID},
		{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: otherKeyID},
	}
	// The build's key was used from the build's machine before the
	// incident, and once after it for the action, from the address.
	record := func(action, ip string, refused bool) []activity.Event {
		after := did(10, action, buildUser, ip, madeUpKeyID)
		after.Refused = refused
		return []activity.Event{did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID), after}
	}

	// Refused. The key tried to make a key from the build's own machine,
	// and was turned down: the try is kept apart with the key, the key is
	// FAMILIAR as it is for any refused action from there, and is not
	// said to have been tried by someone else.
	report := keyUseOf(t, record("iam:CreateAccessKey", buildMachine, true), keys, nil)
	plain := keyUseOf(t, record("iam:ListAccessKeys", buildMachine, true), keys, nil)
	apart := report.Activity.Unlisted
	if len(apart) != 1 || !apart[0].Refused || apart[0].MayHaveSpread() || apart[0].Spread != timeline.KeyMade || !reflect.DeepEqual(apart[0].Keys, []string{"AWS_DEPLOY_KEY"}) {
		t.Fatalf("a refused try, apart from the timeline: %+v", apart)
	}
	deploy := findKey(t, report, "AWS_DEPLOY_KEY")
	if deploy.State != keyuse.Familiar || deploy.Uses != 1 || deploy.AsBefore != 1 || deploy.Listed != 0 || deploy.Spread != nil || deploy.Tried != nil || len(deploy.Unfamiliar) != 0 {
		t.Errorf("AWS_DEPLOY_KEY after a refused try from the build's machine: %+v", deploy)
	}
	if !reflect.DeepEqual(report.Keys, plain.Keys) || len(plain.Activity.Unlisted) != 0 || len(report.Activity.Lines) != 0 || report.Activity.State != timeline.AsBefore {
		t.Errorf("a refused try that is kept apart changes what is said of the keys:\n%+v\n%+v", report.Keys, plain.Keys)
	}
	text := keyUseText(report)
	lacking(t, text,
		"Apart from the timeline: 1 action of a kind that spreads an attack was done as before, and is listed at the end: 1 new key. It was refused.",
		"09:45:00 aws iam:CreateAccessKey on account 123456789012 (REFUSED) by "+buildUser+" from "+buildMachine+" tried, and refused: new key; as before "+firstTime+" exposed key: AWS_DEPLOY_KEY",
	)
	for _, absent := range []string{"TRIED", "Tried, and refused", "Whoever tried holds the key", "MAY HAVE SPREAD", "UNFAMILIAR"} {
		if strings.Contains(text, absent) {
			t.Errorf("a refused try from the build's machine: the report says %q", absent)
		}
	}
	// From an address the key was never used from, the same refused try
	// is a line and a finding about the key, and is not kept apart.
	report = keyUseOf(t, record("iam:CreateAccessKey", stranger, true), keys, nil)
	deploy = findKey(t, report, "AWS_DEPLOY_KEY")
	if deploy.State != keyuse.Tried || !reflect.DeepEqual(deploy.Tried, map[timeline.Spread]int{timeline.KeyMade: 1}) || deploy.Spread != nil ||
		len(report.Activity.Lines) != 1 || len(report.Activity.Unlisted) != 0 {
		t.Errorf("the same try from a new address: %+v, %d lines, %d kept apart", deploy, len(report.Activity.Lines), len(report.Activity.Unlisted))
	}

	// A name that only reads like an operation is of no kind wherever
	// the report says a kind: not apart, not under a line, not for the
	// key and not for the place it was used from.
	for _, like := range []string{"iam:CreateAccessKeys", "iam:DeleteAccessKey", "CreateAccessKey", "git.push", "sso:CreateAccessKey"} {
		usual := keyUseOf(t, record(like, buildMachine, false), keys, nil)
		if len(usual.Activity.Unlisted) != 0 || len(usual.Activity.Lines) != 0 || findKey(t, usual, "AWS_DEPLOY_KEY").State != keyuse.Familiar {
			t.Errorf("%s from the build's machine: %d kept apart, %d lines", like, len(usual.Activity.Unlisted), len(usual.Activity.Lines))
		}
		if text := keyUseText(usual); strings.Contains(text, heading) || strings.Contains(text, "Apart from the timeline") || strings.Contains(text, like) {
			t.Errorf("%s from the build's machine is printed:\n%s", like, text)
		}
		stolen := keyUseOf(t, record(like, stranger, false), keys, nil)
		deploy := findKey(t, stolen, "AWS_DEPLOY_KEY")
		if deploy.State != keyuse.Unfamiliar || deploy.Spread != nil || deploy.Tried != nil || len(deploy.Unfamiliar) != 1 || deploy.Unfamiliar[0].Spread != nil ||
			len(stolen.Activity.Lines) != 1 || stolen.Activity.Lines[0].Spread != "" || len(stolen.Activity.Unlisted) != 0 {
			t.Errorf("%s from a new address: %+v, lines %+v", like, deploy, stolen.Activity.Lines)
		}
		text, asJSON := keyUseText(stolen), keyUseJSON(t, stolen)
		for _, absent := range []string{"MAY HAVE SPREAD", "of a kind that spreads an attack", "new key", "code push", `"could_spread":`, `"may_have_spread"`} {
			if strings.Contains(text, absent) || strings.Contains(asJSON, absent) {
				t.Errorf("%s from a new address: the report says %q", like, absent)
			}
		}
	}

	// An event that is in the record twice is two actions: it is kept
	// apart twice, each time with its key. The record made of each event
	// once gives the report of the record without the copy.
	once := record("iam:CreateAccessKey", buildMachine, false)
	single := keyUseOf(t, once, keys, nil)
	twice := append(append([]activity.Event(nil), once...), once...)
	both := keyUseOf(t, twice, keys, nil)
	if apart := both.Activity.Unlisted; len(apart) != 2 || !reflect.DeepEqual(apart[0], apart[1]) || !reflect.DeepEqual(apart[0].Keys, []string{"AWS_DEPLOY_KEY"}) || len(both.Activity.Lines) != 0 {
		t.Errorf("an event that is there twice, apart from the timeline: %+v", apart)
	}
	if got := keyUseOf(t, activity.Unique(twice), keys, nil); !reflect.DeepEqual(got, single) || len(got.Activity.Unlisted) != 1 {
		t.Errorf("the record of each event once gives\n%+v\nand without the copy\n%+v", got, single)
	}

	// The made-up record, given twice and made of each event once, is
	// printed as the two files of testdata/keyuse-report have it.
	events := timelineEvents(t)
	doubled := activity.Unique(append(append([]activity.Event(nil), events...), events...))
	whole := keyUseOf(t, doubled, exposedKeys(), map[string]time.Time{activity.GCP: noon})
	for file, got := range map[string]string{keyUseExpectedText: keyUseText(whole), keyUseExpectedJSON: keyUseJSON(t, whole)} {
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("the made-up record given twice differs from %s:\n%s", file, got)
		}
	}
}

// An action that follows a new key or a new member says which exposed
// key it was done with, as a line does. An action by an account that was
// given a key, done with none of the exposed keys, is the one to look
// at. It is in no count of the report and in no finding about a key: the
// report on the same record with a making action that names no account
// says the same of the keys and of the timeline.
func TestWhatFollowsSaysWhichExposedKey(t *testing.T) {
	newKeyID := "AKIA" + "IZ3MADEUPEXAMPLE"
	keys := []keyuse.Key{
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: madeUpKeyID},
		{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: otherKeyID},
	}
	record := func(madeFor string) []activity.Event {
		making := did(10, "iam:CreateAccessKey", buildUser, buildMachine, madeUpKeyID)
		making.Resource = madeFor
		return []activity.Event{
			did(-600, "sts:GetCallerIdentity", buildUser, buildMachine, madeUpKeyID),
			making,
			// What the build's account did from then on: with the exposed
			// key, with a key that is not on the list, and from an address
			// the key was never used from.
			did(11, "s3:PutObject", buildUser, buildMachine, madeUpKeyID),
			did(12, "s3:GetObject", buildUser, buildMachine, newKeyID),
			did(13, "iam:ListUsers", buildUser, stranger, madeUpKeyID),
		}
	}
	report := keyUseOf(t, record("user ci-deploy"), keys, nil)
	plain := keyUseOf(t, record("account 123456789012"), keys, nil)

	if len(report.Activity.Followed) != 1 || len(plain.Activity.Followed) != 1 || plain.Activity.Followed[0].Trail != timeline.Unnamed || len(plain.Activity.Followed[0].Actions) != 0 {
		t.Fatalf("followed: %+v, and without a name %+v", report.Activity.Followed, plain.Activity.Followed)
	}
	f := report.Activity.Followed[0]
	if f.Source != activity.AWS || f.Account != "user ci-deploy" || f.Trail != timeline.Acted || f.Before != 1 || len(f.By) != 1 || f.By[0].Listed || len(f.Actions) != 3 {
		t.Fatalf("followed: %+v", f)
	}
	var got []string
	for _, action := range f.Actions {
		got = append(got, fmt.Sprintf("%s %v, line %v", action.Action, action.Keys, action.Listed))
	}
	if want := []string{"s3:PutObject [AWS_DEPLOY_KEY], line false", "s3:GetObject [], line false", "iam:ListUsers [AWS_DEPLOY_KEY], line true"}; !reflect.DeepEqual(got, want) {
		t.Errorf("afterwards:\n got %q\nwant %q", got, want)
	}

	// The counts and the findings are those of the lines.
	if len(report.Activity.Lines) != 1 || report.Activity.WithKey != 1 || report.Activity.WithoutKey != 0 || len(report.Activity.Unlisted) != 1 {
		t.Errorf("%d lines, %d with an exposed key, %d with none, %d apart", len(report.Activity.Lines), report.Activity.WithKey, report.Activity.WithoutKey, len(report.Activity.Unlisted))
	}
	if !reflect.DeepEqual(report.Keys, plain.Keys) {
		t.Errorf("the findings about the keys differ with what is followed:\n%+v\n%+v", report.Keys, plain.Keys)
	}
	followed := report.Activity.Followed
	report.Activity.Followed, report.Activity.Unlisted[0].Resource = plain.Activity.Followed, plain.Activity.Unlisted[0].Resource
	if !reflect.DeepEqual(report.Activity, plain.Activity) {
		t.Errorf("but for what is followed, the two reports differ:\n%+v\n%+v", report.Activity, plain.Activity)
	}
	report = keyUseOf(t, record("user ci-deploy"), keys, nil)
	if !reflect.DeepEqual(report.Activity.Followed, followed) {
		t.Errorf("the same record is followed in two ways")
	}

	// The timeline of the report is the timeline of the record, with what
	// is followed in it.
	lines, err := timeline.Of(record("user ci-deploy"), keyUseOptions(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := report.Activity.report(report.Since, report.Until); !reflect.DeepEqual(got, lines) || len(got.Followed) != 1 || len(got.Followed[0].Actions) != 3 {
		t.Errorf("the timeline of the report is not the timeline of the record:\n%+v\n%+v", got, lines)
	}

	text, asJSON := keyUseText(report), keyUseJSON(t, report)
	lacking(t, text,
		"New keys and members: 1 account was added or given a key since the incident began, and the record shows 3 actions by it afterwards, listed at the end. The action listed was done with an exposed key, and says which.",
		"What a new key or a new member did afterwards",
		"user ci-deploy (aws) Given a key by iam:CreateAccessKey on 2026-01-12 at 09:45:00 UTC, done by "+buildUser+" from "+buildMachine+". That action does not stand out, and is not in the timeline. The record shows 1 action by this account before that, so it was there already, and 3 actions from then on, 1 of them in the timeline.",
		"09:46:00 aws s3:PutObject on account 123456789012 by "+buildUser+" from "+buildMachine+" not in the timeline exposed key: AWS_DEPLOY_KEY 09:47:00 aws s3:GetObject on account 123456789012 by "+buildUser+" from "+buildMachine+
			" not in the timeline none of the exposed keys 09:48:00 aws iam:ListUsers on account 123456789012 by "+buildUser+" from "+stranger+" in the timeline exposed key: AWS_DEPLOY_KEY",
	)
	lacking(t, asJSON, `"new_keys_and_members": [`, `"afterwards": "acted afterwards"`, `"actions_before": 1`, `"made_by": [`)
	var read struct {
		Activity struct {
			Followed []struct {
				Actions []struct {
					Action string
					Listed bool     `json:"in_timeline"`
					Keys   []string `json:"exposed_keys"`
				}
			} `json:"new_keys_and_members"`
		}
	}
	if err := json.Unmarshal([]byte(asJSON), &read); err != nil {
		t.Fatal(err)
	}
	if len(read.Activity.Followed) != 1 || len(read.Activity.Followed[0].Actions) != 3 || fmt.Sprint(read.Activity.Followed[0].Actions) != "[{s3:PutObject false [AWS_DEPLOY_KEY]} {s3:GetObject false []} {iam:ListUsers true [AWS_DEPLOY_KEY]}]" {
		t.Errorf("as JSON, followed: %+v", read.Activity.Followed)
	}
	for _, out := range []string{text, asJSON} {
		for _, held := range []string{madeUpKeyID, otherKeyID, newKeyID, "AKIA", "key_id"} {
			if strings.Contains(out, held) {
				t.Errorf("the report holds %q", held)
			}
		}
	}

	// Two actions that differ only in the key are two entries.
	twice := append(record("user ci-deploy"), did(12, "s3:GetObject", buildUser, buildMachine, madeUpKeyID))
	lacking(t, keyUseText(keyUseOf(t, twice, keys, nil)),
		"09:47:00 aws s3:GetObject on account 123456789012 by "+buildUser+" from "+buildMachine+" not in the timeline none of the exposed keys 09:47:00 aws s3:GetObject on account 123456789012 by "+buildUser+" from "+buildMachine+" not in the timeline exposed key: AWS_DEPLOY_KEY")

	// Without keys, nothing stands under what follows.
	alone := keyUseOf(t, record("user ci-deploy"), nil, nil)
	lacking(t, keyUseText(alone), "09:46:00 aws s3:PutObject on account 123456789012 by "+buildUser+" from "+buildMachine+" not in the timeline 09:47:00 aws s3:GetObject")
	if out := keyUseText(alone); strings.Contains(out, "exposed key:") || strings.Contains(out, "none of the exposed keys") || alone.Activity.Followed[0].Actions[0].Keys != nil {
		t.Errorf("a report without keys says which key:\n%s", out)
	}
	empty := keyUseOf(t, nil, nil, nil)
	if empty.Activity.Followed == nil || len(empty.Activity.Followed) != 0 || !strings.Contains(keyUseJSON(t, empty), `"new_keys_and_members": []`) {
		t.Errorf("of no record, followed: %+v", empty.Activity.Followed)
	}

	// What follows has a place for the names of the exposed keys, and
	// for nothing else of a key, a program or an entry.
	for kind, want := range map[reflect.Type][]string{
		reflect.TypeOf(KeyFollowed{}):  {"source", "account", "made_by", "actions_before", "afterwards", "actions"},
		reflect.TypeOf(KeyFollowing{}): {"", "exposed_keys"},
	} {
		var got []string
		for i := 0; i < kind.NumField(); i++ {
			got = append(got, strings.Split(kind.Field(i).Tag.Get("json"), ",")[0])
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s holds %v", kind.Name(), got)
		}
	}
}
