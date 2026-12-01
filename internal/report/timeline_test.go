package report

import (
	"bytes"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
	"github.com/balaji87-z/mad-act/internal/timeline"
)

var updateTimeline = flag.Bool("update", false, "rewrite testdata/timeline/expected-timeline.txt and the two files of testdata/keyuse-report from the current output")

const (
	timelineRecord   = "../../testdata/timeline/activity.jsonl"
	timelineExpected = "../../testdata/timeline/expected-timeline.txt"
)

// The made-up incident of testdata/timeline began at 09:35, and the time
// to check ends at 18:00.
var (
	timelineSince = time.Date(2026, 1, 12, 9, 35, 0, 0, time.UTC)
	timelineUntil = time.Date(2026, 1, 12, 18, 0, 0, 0, time.UTC)
)

// What an action that is kept apart says of its operation: that the log
// does not show it by the same account before the incident, or does.
const (
	firstTime  = "FIRST TIME: the log does not show this operation by this account before the incident"
	doneBefore = "the log shows this operation by this account before the incident too"
)

func timelineText(t timeline.Report) string {
	var out bytes.Buffer
	TimelineText(&out, t)
	return out.String()
}

func timelineEvents(t *testing.T) []activity.Event {
	t.Helper()
	in, err := os.Open(timelineRecord)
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

// timelineOf makes a timeline with a log of each source that covers the
// two weeks up to the end, or up to the time given for it in stops.
func timelineOf(t *testing.T, events []activity.Event, stops map[string]time.Time) timeline.Report {
	t.Helper()
	opts := keyuse.Options{Since: timelineSince, Until: timelineUntil}
	for _, source := range []string{activity.GitHub, activity.AWS, activity.GCP, activity.Azure} {
		log := keyuse.Log{Source: source, From: timelineUntil.AddDate(0, 0, -14), To: timelineUntil}
		if stop, ok := stops[source]; ok {
			log.To = stop
		}
		opts.Logs = append(opts.Logs, log)
	}
	report, err := timeline.Of(events, opts)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

var noon = time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC)

// TestTheTimelineOfTheMadeUpRecord compares the report on the record in
// testdata/timeline with expected-timeline.txt. Run "go test
// ./internal/report -update" after an intended change, and read the
// difference.
func TestTheTimelineOfTheMadeUpRecord(t *testing.T) {
	events := timelineEvents(t)
	got := timelineText(timelineOf(t, events, map[string]time.Time{activity.GCP: noon}))
	if *updateTimeline {
		if err := os.WriteFile(timelineExpected, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(timelineExpected)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the report differs from %s; run the tests with -update and read the difference\n%s", timelineExpected, got)
	}

	lacking(t, got,
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 19 actions stand out, 4 of them refused.",
		"From 3 addresses, by 5 accounts. The first on 2026-01-12 at 10:30:55 UTC, the last on 2026-01-12 at 12:20:00 UTC.",
		"A trap key was used 1 time.",
		"1 action could not be compared, and is listed too",
		"3 of the actions listed may have spread the attack: 1 new member and 2 code pushes.",
		"1 more of such a kind was refused: 1 new member.",
		"10:34:52 github git.push on acme/checkout-api by acme-build-bot from 203.0.113.66 this address used a trap key; new address for this account MAY HAVE SPREAD: code push",
		"not compared: no address, and this account did nothing like it before MAY HAVE SPREAD: new member",
		"10:42:30 azure Microsoft.Authorization/roleAssignments/write on /subscriptions/00000000-0000-4000-8000-000000000001 (REFUSED) by 3f2a1b0c-0000-4000-8000-0000000000aa from 203.0.113.66 this address used a trap key; new address for this account tried, and refused: new member",
		"Which key an action was done with is not used and is not in it.",
		"a record that holds something shaped like a secret gives no timeline.",
		"10:30:55 trap the trap key of acme/checkout-api was used from 203.0.113.66",
		"10:32:12 aws secretsmanager:GetSecretValue on a secret or key (name left out)",
		"10:32:40 aws kms:Decrypt on a secret or key of arn:aws:kms:eu-west-1:123456789012 (name left out)",
		"12:20:00 aws sts:GetCallerIdentity on account 123456789012 (REFUSED) by arn:aws:iam::123456789012:user/ci-deploy from 192.0.2.44 new address for this account",
		"by acme-docs-bot from 192.0.2.80 new address; new account",
		"by acme-build-bot not compared: no address, and this account did nothing like it before",
		"UNKNOWN gcp The logs of this source that were read do not cover the whole time",
		"No log covers: from 2026-01-12 at 12:00 UTC to 2026-01-12 at 18:00 UTC.",
	)

	// The record says which key each action was done with, which program
	// did it and what the log calls the entry, and its resources name a
	// secret, a key and the secret a trap key is stored as. The report
	// holds none of that.
	named := 0
	hidden := []string{"DEPLOY_WEBHOOK_URL", "payments-db", "0a1b2c3d-1111-4222-8333-444455556666"}
	for _, e := range events {
		for _, text := range []string{e.KeyID, e.Agent, e.ID} {
			if text != "" {
				hidden = append(hidden, text)
				named++
			}
		}
	}
	if named < 100 {
		t.Fatalf("the record names %d keys, programs and entries: the test shows nothing", named)
	}
	for _, text := range hidden {
		if strings.Contains(got, text) {
			t.Errorf("the report holds %q", text)
		}
	}
}

// Five files fetched one after another by one account from one address
// are one entry, with the first three files named.
func TestActionsThatDifferOnlyInTimeAndResourceAreOneEntry(t *testing.T) {
	got := timelineText(timelineOf(t, timelineEvents(t), nil))
	lacking(t, got,
		"10:36:15 aws s3:GetObject on arn:aws:s3:::acme-builds/releases/checkout-api.tgz, arn:aws:s3:::acme-builds/releases/billing-api.tgz, arn:aws:s3:::acme-builds/releases/web-shop.tgz and 2 more (5 times, until 10:36:25)",
	)
	if n := strings.Count(got, "s3:GetObject"); n != 1 {
		t.Errorf("s3:GetObject is in the report %d times", n)
	}
	for _, file := range []string{"docs-site.tgz", "admin-panel.tgz"} {
		if strings.Contains(got, file) {
			t.Errorf("the report names %s", file)
		}
	}

	// A refused action and one that went through are not one entry, and
	// neither are the same action from two addresses or on two days.
	line := timeline.Line{At: timelineSince.Add(time.Hour), Source: activity.AWS, Action: "s3:GetObject", Account: "dana", IP: "203.0.113.66",
		Resource: "bucket acme-builds", Why: []timeline.Reason{timeline.NewAddress}}
	refused, elsewhere, nextDay, again := line, line, line, line
	refused.Refused = true
	elsewhere.IP = "192.0.2.44"
	nextDay.At = line.At.AddDate(0, 0, 1)
	again.At = nextDay.At.Add(time.Minute)
	got = timelineText(timeline.Report{Since: timelineSince, Until: timelineUntil.AddDate(0, 0, 2), Lines: []timeline.Line{line, line, refused, elsewhere, nextDay, again}})
	lacking(t, got,
		"2026-01-12, times in UTC 10:35:00 aws s3:GetObject on bucket acme-builds (2 times, until 10:35:00)",
		"10:35:00 aws s3:GetObject on bucket acme-builds (REFUSED)",
		"by dana from 192.0.2.44",
		"2026-01-13, times in UTC 10:35:00 aws s3:GetObject on bucket acme-builds (2 times, until 10:36:00)",
	)
	if n := strings.Count(got, "s3:GetObject"); n != 4 {
		t.Errorf("the report has %d entries", n)
	}
}

// "No suspicious activity" is said only when every log covers the whole
// time. Otherwise the report says that it is not known.
func TestAQuietTimelineSaysWhatItProves(t *testing.T) {
	var quiet []activity.Event
	for _, e := range timelineEvents(t) {
		if e.At.Before(timelineSince) || (e.IP == "198.51.100.7" || e.IP == "198.51.100.8") {
			quiet = append(quiet, e)
		}
	}

	whole := timelineOf(t, quiet, nil)
	got := timelineText(whole)
	if whole.State != timeline.AsBefore || len(whole.Lines) != 0 {
		t.Fatalf("the timeline is %s with %d lines", whole.State, len(whole.Lines))
	}
	lacking(t, got,
		"No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC: the logs cover all of that time",
		"AS BEFORE aws 3 actions, all by an account and from an address that the log shows before.",
		"AS BEFORE gcp 1 action, by an account and from an address that the log shows before. Compared with 2 actions before the incident, from 2026-01-06 on.",
		"AS BEFORE azure Nothing was done there from the start of the incident to its end.",
	)
	// The build pushed code after the incident began, from its own
	// machine: that is no line, and is kept apart from the timeline.
	timelinePart, apart, found := strings.Cut(got, "\nOf a kind that spreads an attack, and not in the timeline\n")
	if strings.Contains(timelinePart, "times in UTC") {
		t.Errorf("a timeline without lines has a day:\n%s", got)
	}
	if !found || strings.Count(apart, "times in UTC") != 1 {
		t.Errorf("the build's push is not kept apart under one day:\n%s", got)
	}

	part := timelineOf(t, quiet, map[string]time.Time{activity.Azure: noon})
	got = timelineText(part)
	if part.State != timeline.Unknown {
		t.Fatalf("the timeline is %s", part.State)
	}
	lacking(t, got,
		"Not known whether anything suspicious was done since 2026-01-12 at 09:35 UTC.",
		"UNKNOWN azure The logs of this source that were read do not cover the whole time from the start of the incident to its end: what was done in the rest would not show.",
		"No log covers: from 2026-01-12 at 12:00 UTC to 2026-01-12 at 18:00 UTC. What was done then would not show.",
	)
	if strings.Contains(got, "No suspicious activity") {
		t.Errorf("a timeline on a partial log says that there was no suspicious activity:\n%s", got)
	}

	// Without any log, nothing is said to be quiet either.
	none, err := timeline.Of(nil, keyuse.Options{Since: timelineSince, Until: timelineUntil})
	if err != nil {
		t.Fatal(err)
	}
	got = timelineText(none)
	lacking(t, got, "Not known whether anything suspicious was done", "No log was read.")
	if strings.Contains(got, "No suspicious activity") {
		t.Errorf("a timeline of nothing says that there was no suspicious activity:\n%s", got)
	}
}

// What was found is said first, and what the logs lack is said with it.
func TestASuspiciousTimelineOnPartialLogsSaysBoth(t *testing.T) {
	unread := keyuse.Log{Source: activity.AWS, From: timelineUntil.AddDate(0, 0, -14), To: noon, Unread: []time.Time{timelineSince.Add(time.Hour), {}}}
	report, err := timeline.Of(timelineEvents(t), keyuse.Options{Since: timelineSince, Until: timelineUntil, Logs: []keyuse.Log{unread}})
	if err != nil {
		t.Fatal(err)
	}
	got := timelineText(report)
	lacking(t, got,
		"Suspicious activity since 2026-01-12 at 09:35 UTC",
		"SUSPICIOUS aws 10 of 14 actions stand out, 2 refused.",
		"No log covers: from 2026-01-12 at 12:00 UTC to 2026-01-12 at 18:00 UTC.",
		"2 entries of its log could not be read and may be an action of that time.",
		"SUSPICIOUS github 6 of 8 actions stand out; 1 more could not be compared.",
		"No log covers: from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC.",
	)
}

// The words for one action, for a trap key used before the time given for
// the incident, and for a source with nothing earlier.
func TestTheWordsOfASmallTimeline(t *testing.T) {
	early := timelineSince.Add(-2 * time.Hour)
	events := []activity.Event{
		{At: early, Source: activity.Trap, Action: activity.TrapKeyUsed, IP: "203.0.113.66", Resource: "acme/checkout-api, secret DEPLOY_WEBHOOK_URL"},
		{At: early.Add(time.Minute), Source: activity.GitHub, Action: "git.clone", Account: "acme-build-bot", IP: "203.0.113.66", Resource: "acme/checkout-api", Refused: true},
	}
	got := timelineText(timelineOf(t, events, nil))
	lacking(t, got,
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 2 actions stand out, 1 of them refused.",
		"From 1 address, by 1 account.",
		"07:35:00 trap the trap key of acme/checkout-api was used (before the time given for the incident) from 203.0.113.66",
		"07:36:00 github git.clone on acme/checkout-api (REFUSED; before the time given for the incident) by acme-build-bot from 203.0.113.66 this address used a trap key",
		"SUSPICIOUS github 1 of 1 action stands out, 1 refused. Nothing earlier to compare with: only what came from an address that used a trap key is listed.",
	)

	got = timelineText(timelineOf(t, events[1:], nil))
	lacking(t, got,
		"No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC",
		"AS BEFORE github Nothing was done there from the start of the incident to its end.",
	)
}

// The words for whether an action that is kept apart is an operation
// its account did before the incident: under each such action, and in
// the first lines how many are not, by one, by some and by all. When all
// were done before, the first lines say nothing of it. Everything here
// is made up.
func TestTheWordsForAnOperationTheAccountNeverDid(t *testing.T) {
	const user, machine = "arn:aws:iam::123456789012:user/ci-deploy", "198.51.100.7"
	const unseen = "the log does not show by the same account before the incident"
	aws := func(minutes int, action, account string) activity.Event {
		return activity.Event{At: timelineSince.Add(time.Duration(minutes) * time.Minute), Source: activity.AWS, Action: action, Account: account, IP: machine, Resource: "account 123456789012"}
	}
	usual := []activity.Event{aws(-600, "sts:GetCallerIdentity", user), aws(-590, "ecr:PutImage", user), aws(-580, "lambda:UpdateFunctionCode20150331v2", user)}
	entry := func(clock, action, kind, said string) string {
		return clock + " aws " + action + " on account 123456789012 by " + user + " from " + machine + " " + kind + "; as before " + said
	}

	for _, c := range []struct {
		name   string
		events []activity.Event
		says   []string
		marked int
	}{
		{name: "every one was done before",
			events: []activity.Event{aws(1, "ecr:PutImage", user), aws(2, "lambda:UpdateFunctionCode20150331v2", user)},
			says: []string{"are listed at the end: 1 code push and 1 package release.", entry("09:36:00", "ecr:PutImage", "package release", doneBefore),
				entry("09:37:00", "lambda:UpdateFunctionCode20150331v2", "code push", doneBefore)}},
		{name: "one, never done before", marked: 1,
			events: []activity.Event{aws(1, "iam:CreateAccessKey", user)},
			says: []string{"is listed at the end: 1 new key. It is an operation that " + unseen + ", and is marked FIRST TIME.",
				entry("09:36:00", "iam:CreateAccessKey", "new key", firstTime)}},
		{name: "two, neither done before", marked: 2,
			events: []activity.Event{aws(1, "iam:CreateAccessKey", user), aws(2, "iam:CreateUser", user)},
			says:   []string{"are listed at the end: 1 new key and 1 new member. All 2 are operations that " + unseen + ", and are marked FIRST TIME."}},
		{name: "one of three never done before", marked: 1,
			events: []activity.Event{aws(1, "ecr:PutImage", user), aws(2, "iam:CreateAccessKey", user), aws(3, "lambda:UpdateFunctionCode20150331v2", user)},
			says: []string{"1 of them is an operation that " + unseen + ", and is marked FIRST TIME.", entry("09:36:00", "ecr:PutImage", "package release", doneBefore),
				entry("09:37:00", "iam:CreateAccessKey", "new key", firstTime)}},
		{name: "two of three never done before", marked: 2,
			events: []activity.Event{aws(1, "ecr:PutImage", user), aws(2, "iam:CreateAccessKey", user), aws(3, "iam:CreateUser", user)},
			says:   []string{"2 of them are operations that " + unseen + ", and are marked FIRST TIME."}},
		// The same action twice is one entry, said once.
		{name: "the same operation twice", marked: 2,
			events: []activity.Event{aws(1, "iam:CreateAccessKey", user), aws(2, "iam:CreateAccessKey", user)},
			says: []string{"are listed at the end: 2 new keys. All 2 are operations that " + unseen,
				"09:36:00 aws iam:CreateAccessKey on account 123456789012 (2 times, until 09:37:00) by " + user + " from " + machine + " new key; as before " + firstTime}},
		// An action that names no account is compared with what anyone
		// did, and its words name no account.
		{name: "no account, and no one did it before", marked: 1,
			events: []activity.Event{aws(1, "iam:CreateAccessKey", "")},
			says:   []string{"09:36:00 aws iam:CreateAccessKey on account 123456789012 from " + machine + " new key; as before FIRST TIME: the log does not show this operation before the incident"}},
		{name: "no account, and someone did it before",
			events: []activity.Event{aws(1, "ecr:PutImage", "")},
			says:   []string{"09:36:00 aws ecr:PutImage on account 123456789012 from " + machine + " package release; as before the log shows this operation before the incident too"}},
	} {
		report := timelineOf(t, append(usual[:3:3], c.events...), nil)
		if len(report.Lines) != 0 || len(report.Unlisted) != len(c.events) || report.State != timeline.AsBefore {
			t.Fatalf("%s: the timeline is %s with %d lines and %d actions apart", c.name, report.State, len(report.Lines), len(report.Unlisted))
		}
		// With an empty list of keys, the report on the exposed keys
		// prints the same about them.
		both, err := NewKeyUse(append(usual[:3:3], c.events...), nil, keyUseOptions(nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range []string{timelineText(report), keyUseText(both)} {
			for _, want := range c.says {
				if !strings.Contains(flat(got), flat(want)) {
					t.Errorf("%s: the report lacks %q\n%s", c.name, want, got)
				}
			}
			// Once where the words are explained, once in the first lines
			// when there is one, and once under each entry of one.
			entries, first := c.marked, map[bool]int{true: 1}[c.marked > 0]
			if c.name == "the same operation twice" {
				entries = 1
			}
			if n := strings.Count(got, "FIRST TIME"); n != 1+first+entries {
				t.Errorf("%s: FIRST TIME is said %d times\n%s", c.name, n, got)
			}
			if c.marked == 0 && strings.Contains(flat(got), unseen) {
				t.Errorf("%s: the first lines say that an operation was not done before\n%s", c.name, got)
			}
			if strings.Contains(got, "SUSPICIOUS") || strings.Contains(got, "MAY HAVE SPREAD") {
				t.Errorf("%s: what is kept apart is called suspicious\n%s", c.name, got)
			}
		}
		var asJSON bytes.Buffer
		if err := TimelineJSON(&asJSON, report); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(asJSON.String(), `"operation_before_the_incident": "not done before"`); n != c.marked {
			t.Errorf("%s: as JSON, %d operations were not done before\n%s", c.name, n, asJSON.String())
		}
		if n := strings.Count(asJSON.String(), `"operation_before_the_incident": "done before"`); n != len(c.events)-c.marked {
			t.Errorf("%s: as JSON, %d operations were done before\n%s", c.name, n, asJSON.String())
		}
	}

	// A timeline that keeps nothing apart says nothing of it.
	quiet := timelineText(timelineOf(t, append(usual[:3:3], aws(1, "sts:GetCallerIdentity", user)), nil))
	if strings.Contains(quiet, "FIRST TIME") || strings.Contains(flat(quiet), "this operation") {
		t.Errorf("a timeline that keeps nothing apart says:\n%s", quiet)
	}
}

// The first lines say "since" the time given for the incident and
// "checked to" the end of the time to check, and count every action that
// is listed. An action from before the first or from after the second
// is said to be, in a sentence of its own, and a report without one has
// no such sentence. Everything here is made up.
func TestTheWordsForWhatIsOutsideTheTimeGiven(t *testing.T) {
	const user, machine, thief = "arn:aws:iam::123456789012:user/ci-deploy", "198.51.100.7", "203.0.113.66"
	const begins = "from before 2026-01-12 at 09:35 UTC, the time given for the incident: "
	const ends = "after 2026-01-12 at 18:00 UTC, the end of the time to check, and "
	const open = "judged like the others. Whether the logs hold everything that was done after that time was not checked: that nothing else was done then is not shown."
	end := int(timelineUntil.Sub(timelineSince) / time.Minute)
	aws := func(minutes int, action, ip string) activity.Event {
		return activity.Event{At: timelineSince.Add(time.Duration(minutes) * time.Minute), Source: activity.AWS, Action: action, Account: user, IP: ip, Resource: "account 123456789012"}
	}
	trap := func(minutes int) activity.Event {
		return activity.Event{At: timelineSince.Add(time.Duration(minutes) * time.Minute), Source: activity.Trap, Action: activity.TrapKeyUsed, IP: thief,
			Resource: "acme/checkout-api, secret DEPLOY_WEBHOOK_URL"}
	}
	usual := aws(-600, "sts:GetCallerIdentity", machine)

	for _, c := range []struct {
		name   string
		events []activity.Event
		says   []string
		early  bool
		late   bool
	}{
		{name: "one action, from before the time given", early: true,
			events: []activity.Event{usual, trap(-120)},
			says: []string{"Suspicious activity since 2026-01-12 at 09:35 UTC: 1 action stands out.",
				"It is " + begins + "it is the use of a trap key or came from an address that had used one, so the theft began earlier than that."}},
		{name: "every action from before the time given", early: true,
			events: []activity.Event{usual, trap(-120), aws(-110, "s3:GetObject", thief), aws(-100, "iam:ListUsers", thief)},
			says: []string{"3 actions stand out.",
				"All 3 are " + begins + "they are the use of a trap key or came from an address that had used one, so the theft began earlier than that."}},
		{name: "one of two from before the time given", early: true,
			events: []activity.Event{usual, trap(-120), aws(10, "s3:GetObject", thief)},
			says:   []string{"2 actions stand out.", "1 of them is " + begins + "it is the use of a trap key or came"}},
		{name: "two of three from before the time given, and the moment the incident began is not before it", early: true,
			events: []activity.Event{usual, trap(-120), aws(-110, "s3:GetObject", thief), aws(0, "iam:ListUsers", thief)},
			says:   []string{"3 actions stand out.", "2 of them are " + begins + "they are the use of a trap key or came"}},
		{name: "a trap key used after the incident began",
			events: []activity.Event{usual, trap(5), aws(10, "s3:GetObject", thief)},
			says:   []string{"2 actions stand out.", "A trap key was used 1 time."}},

		{name: "one line from after the end, and the end itself is not after it", late: true,
			events: []activity.Event{usual, aws(end, "s3:GetObject", thief), aws(end+60, "iam:ListUsers", thief)},
			says: []string{"2 actions stand out.", "Checked to 2026-01-12 at 18:00 UTC.",
				"1 of the actions in this report was done " + ends + "is " + open}},
		{name: "a line and an action kept apart from after the end", late: true,
			events: []activity.Event{usual, aws(10, "s3:GetObject", thief), aws(end+30, "iam:CreateAccessKey", machine), aws(end+60, "iam:ListUsers", thief)},
			says: []string{"2 actions stand out.", "listed at the end: 1 new key.",
				"2 of the actions in this report were done " + ends + "are " + open}},
		{name: "nothing stands out, and what is kept apart is from the end and from after it", late: true,
			events: []activity.Event{usual, aws(end, "iam:CreateUser", machine), aws(end+30, "iam:CreateAccessKey", machine)},
			says: []string{"listed at the end: 1 new key and 1 new member.", "No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC",
				"1 of the actions in this report was done " + ends + "is " + open}},
		{name: "an action that is neither a line nor kept apart, from after the end",
			events: []activity.Event{usual, aws(10, "s3:GetObject", thief), aws(end+30, "s3:GetObject", machine)},
			says:   []string{"1 action stands out."}},

		{name: "both", early: true, late: true,
			events: []activity.Event{usual, trap(-120), aws(-110, "s3:GetObject", thief), aws(end+1, "iam:ListUsers", thief)},
			says: []string{"3 actions stand out.", "2 of them are " + begins, "1 of the actions in this report was done " + ends,
				"The first on 2026-01-12 at 07:35:00 UTC, the last on 2026-01-12 at 18:01:00 UTC. Checked to 2026-01-12 at 18:00 UTC."}},
	} {
		got := timelineText(timelineOf(t, c.events, nil))
		for _, want := range c.says {
			if !strings.Contains(flat(got), flat(want)) {
				t.Errorf("%s: the report lacks %q\n%s", c.name, want, got)
			}
		}
		if said := strings.Contains(flat(got), "the time given for the incident: "); said != c.early {
			t.Errorf("%s: that an action is from before the time given is said: %v\n%s", c.name, said, got)
		}
		if said := strings.Contains(flat(got), "the end of the time to check"); said != c.late {
			t.Errorf("%s: that an action is from after the end is said: %v\n%s", c.name, said, got)
		}
	}

	// The made-up record holds nothing from outside the time given.
	for _, text := range []string{
		timelineText(timelineOf(t, timelineEvents(t), map[string]time.Time{activity.GCP: noon})),
		keyUseText(keyUseOf(t, timelineEvents(t), exposedKeys(), map[string]time.Time{activity.GCP: noon})),
	} {
		for _, absent := range []string{"the time given for the incident: ", "the end of the time to check", "before the time given for it", "other use"} {
			if strings.Contains(flat(text), absent) {
				t.Errorf("the report on the made-up record says %q", absent)
			}
		}
	}
}

// The words for the actions that carry an attack further: how many of
// each kind went through, how many were refused, and the kind under each
// entry. An action of no kind has no such line, and a timeline without
// one says nothing about it. Everything here is made up.
func TestTheWordsForWhatMayHaveSpread(t *testing.T) {
	const bot, thief = "acme-build-bot", "203.0.113.66"
	at := func(minutes int) time.Time { return timelineSince.Add(time.Duration(minutes) * time.Minute) }
	did := func(minute int, source, account, action string, refused bool) activity.Event {
		return activity.Event{At: at(minute), Source: source, Action: action, Account: account, IP: thief, Resource: "acme/checkout-api", Refused: refused}
	}
	const user = "arn:aws:iam::123456789012:user/ci-deploy"
	usual := []activity.Event{
		{At: at(-600), Source: activity.GitHub, Action: "git.clone", Account: bot, IP: "198.51.100.7", Resource: "acme/checkout-api"},
		{At: at(-590), Source: activity.AWS, Action: "sts:GetCallerIdentity", Account: user, IP: "198.51.100.7", Resource: "account 123456789012"},
	}

	got := timelineText(timelineOf(t, append(usual,
		did(1, activity.GitHub, bot, "git.clone", false),
		did(2, activity.AWS, user, "iam:CreateAccessKey", false),
		did(3, activity.GitHub, bot, "org.add_member", false),
		did(4, activity.GitHub, bot, "git.push", false),
		did(5, activity.GitHub, bot, "git.push", false),
		did(6, activity.GitHub, bot, "packages.package_version_published", false),
		did(7, activity.AWS, user, "iam:CreateUser", true),
		did(8, activity.AWS, user, "ecr:PutImage", true),
	), nil))
	lacking(t, got,
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 8 actions stand out, 2 of them refused.",
		"5 of the actions listed may have spread the attack: 1 new key, 1 new member, 2 code pushes and 1 package release. What such an action made or changed is still there when the stolen keys have been replaced. 2 more of such a kind were refused: 1 new member and 1 package release.",
		"09:37:00 aws iam:CreateAccessKey on acme/checkout-api by "+user+" from 203.0.113.66 new address for this account MAY HAVE SPREAD: new key",
		"09:38:00 github org.add_member on acme/checkout-api by acme-build-bot from 203.0.113.66 new address for this account MAY HAVE SPREAD: new member",
		"09:39:00 github git.push on acme/checkout-api (2 times, until 09:40:00) by acme-build-bot from 203.0.113.66 new address for this account MAY HAVE SPREAD: code push",
		"09:41:00 github packages.package_version_published on acme/checkout-api by acme-build-bot from 203.0.113.66 new address for this account MAY HAVE SPREAD: package release",
		"09:42:00 aws iam:CreateUser on acme/checkout-api (REFUSED) by "+user+" from 203.0.113.66 new address for this account tried, and refused: new member",
		"09:43:00 aws ecr:PutImage on acme/checkout-api (REFUSED) by "+user+" from 203.0.113.66 new address for this account tried, and refused: package release",
		// The clone is of no kind: the next entry follows its reason.
		"09:36:00 github git.clone on acme/checkout-api by acme-build-bot from 203.0.113.66 new address for this account 09:37:00 aws",
	)
	if n := strings.Count(got, "MAY HAVE SPREAD"); n != 4 {
		t.Errorf("%d entries are said to have spread the attack", n)
	}

	// Only refused ones.
	got = timelineText(timelineOf(t, append(usual[:2:2], did(1, activity.GitHub, bot, "git.clone", false), did(2, activity.AWS, user, "iam:CreateAccessKey", true)), nil))
	lacking(t, got, "1 action of a kind that spreads an attack was tried, and refused: 1 new key.", "tried, and refused: new key")
	if strings.Contains(got, "may have spread") || strings.Contains(got, "MAY HAVE SPREAD") {
		t.Errorf("a refused action is said to have spread the attack:\n%s", got)
	}

	// None of any kind: nothing is said, and nothing is said to be safe.
	got = timelineText(timelineOf(t, append(usual[:2:2], did(1, activity.GitHub, bot, "git.clone", false), did(2, activity.AWS, user, "iam:ListUsers", false)), nil))
	lacking(t, got, "Suspicious activity since 2026-01-12 at 09:35 UTC: 2 actions stand out.")
	for _, word := range []string{"spread", "SPREAD", "tried"} {
		if strings.Contains(got, word) {
			t.Errorf("a timeline of actions of no kind says %q:\n%s", word, got)
		}
	}
}

// What a record keeps of the names of keys and secrets, and what a word
// in one of its texts says is a secret, is neither printed nor written as
// JSON. Everything here is made up; each event passes the record's check,
// so it is the timeline that has to leave these out.
func TestThePrintedTimelineHoldsNoKeyAndNoSecret(t *testing.T) {
	const user = "arn:aws:iam::123456789012:user/ci-deploy"
	accessKey := "AKIA" + "IOSFODNN7EXAMPLE"
	digest := strings.Repeat("9c", 32)
	trapPassword := strings.Repeat("0f", 16)
	at := func(minutes int) time.Time { return timelineSince.Add(time.Duration(minutes) * time.Minute) }
	events := []activity.Event{
		{At: at(-600), Source: activity.AWS, Action: "sts:GetCallerIdentity", Account: user, IP: "198.51.100.7", Resource: "account 123456789012"},
		{At: at(-500), Source: activity.GitHub, Action: "git.clone", Account: "acme-build-bot", IP: "198.51.100.7", Resource: "acme/checkout-api"},
		{At: at(1), Source: activity.AWS, Action: "iam:CreateAccessKey " + accessKey, Account: user, IP: "203.0.113.66", Resource: "user ci-deploy, AccessKey " + accessKey},
		{At: at(2), Source: activity.AWS, Action: "secretsmanager:GetSecretValue", Account: "dana password PLANTED-hunter2", IP: "203.0.113.66", Resource: "SecretId prod/PLANTED-db"},
		{At: at(3), Source: activity.AWS, Action: "sts:AssumeRole", Account: "arn:aws:sts::123456789012:assumed-role/secrets-reader/PLANTED-session", IP: "203.0.113.66", Resource: "role reader, password PLANTED-hunter2"},
		{At: at(4), Source: activity.AWS, Action: "s3:GetObject", Account: "dana sha256:" + digest, IP: "203.0.113.66", Resource: "arn:aws:s3:::acme-builds/app.tgz, digest sha256:" + digest},
		{At: at(5), Source: activity.AWS, Action: "s3:GetObject", Account: "dana (ci) SHA1:" + digest[:40], IP: "203.0.113.66", Resource: "vault acme-vault, AccountKey PLANTED-hunter2"},
		{At: at(6), Source: activity.GitHub, Action: "git.clone", Account: "acme-build-bot", IP: "203.0.113.66", Resource: "acme/checkout-api, deploy_key PLANTED-12",
			KeyID: "sha256:" + digest, Agent: "PLANTED-program/1.0", ID: "PLANTED-entry"},
	}
	for i, e := range events {
		if err := e.Check(); err != nil {
			t.Fatalf("event %d is refused by the record, and tries nothing here: %v", i+1, err)
		}
	}
	report := timelineOf(t, events, nil)
	if len(report.Lines) != 6 {
		t.Fatalf("%d lines", len(report.Lines))
	}
	var asJSON bytes.Buffer
	if err := TimelineJSON(&asJSON, report); err != nil {
		t.Fatal(err)
	}
	text := timelineText(report)
	for _, out := range []string{text, asJSON.String()} {
		for _, hidden := range []string{"PLANTED", accessKey, digest, trapPassword, "prod/", "hunter2"} {
			if strings.Contains(out, hidden) {
				t.Errorf("the timeline holds %q:\n%s", hidden, out)
			}
		}
	}
	lacking(t, text,
		"iam:CreateAccessKey [removed] on a secret or key of user ci-deploy (name left out)",
		"secretsmanager:GetSecretValue on a secret or key (name left out) by dana password [removed]",
		"sts:AssumeRole on a secret or key of role reader (name left out) by arn:aws:sts::123456789012:assumed-role/secrets-reader/[removed] from 203.0.113.66",
		"s3:GetObject on a secret or key of arn:aws:s3:::acme-builds/app.tgz, digest (name left out) by dana [removed]",
		"s3:GetObject on a secret or key of vault acme-vault (name left out) by dana (ci) [removed]",
		"git.clone on a secret or key of acme/checkout-api (name left out) by acme-build-bot",
	)

	// The same record with a token in it gives no timeline, and neither
	// does one with something else the record refuses: a value behind a
	// colon or an equals sign, or a long number in hexadecimal that
	// nothing says is a digest. The message repeats none of it.
	token := "gh" + "p_" + strings.Repeat("aB3dE6gH9", 4)
	opts := keyuse.Options{Since: timelineSince, Until: timelineUntil}
	for what, text := range map[string]string{
		"a token":                      "acme/checkout-api " + token,
		"a password behind a colon":    "role reader, password: PLANTED-hunter2",
		"a password in JSON":           `{"role":"reader","password":"PLANTED-hunter2"}`,
		"the key of a storage account": "vault acme-vault; AccountKey=PLANTED-hunter2",
		"a bare digest":                "arn:aws:s3:::acme-builds/" + digest + "/app.tgz",
		"the password of a trap key":   "vault acme-vault, " + trapPassword,
	} {
		bad := append([]activity.Event(nil), events...)
		bad[4].Resource = text
		made, err := timeline.Of(bad, opts)
		if err == nil || !strings.Contains(err.Error(), "event 5") {
			t.Errorf("a record with %s in it gave %v", what, err)
			continue
		}
		for _, out := range []string{err.Error(), timelineText(made)} {
			for _, hidden := range []string{token, "PLANTED", "hunter2", digest, trapPassword, "203.0.113.66"} {
				if strings.Contains(out, hidden) {
					t.Errorf("a record with %s in it: %q is repeated in %q", what, hidden, out)
				}
			}
		}
	}
}

// What is of a kind that spreads an attack and does not stand out is
// printed apart from the timeline: counted in the first lines, and
// listed under a heading of its own, with its kind and why it is no
// line. Nothing there says that it was a thief's.
func TestTheWordsForWhatIsKeptApart(t *testing.T) {
	const bot, machine = "acme-build-bot", "198.51.100.7"
	const user = "arn:aws:iam::123456789012:user/ci-deploy"
	const heading = "Of a kind that spreads an attack, and not in the timeline"
	at := func(minutes int) time.Time { return timelineSince.Add(time.Duration(minutes) * time.Minute) }
	github := func(minute int, action, ip string) activity.Event {
		return activity.Event{At: at(minute), Source: activity.GitHub, Action: action, Account: bot, IP: ip, Resource: "acme/checkout-api"}
	}
	aws := func(minute int, action, ip string, refused bool) activity.Event {
		return activity.Event{At: at(minute), Source: activity.AWS, Action: action, Account: user, IP: ip, Resource: "account 123456789012", Refused: refused}
	}
	usual := []activity.Event{
		github(-600, "git.clone", machine),
		aws(-590, "sts:GetCallerIdentity", machine, false),
		aws(-580, "iam:CreateUser", "", false),
	}

	report := timelineOf(t, append(usual[:3:3],
		github(1, "git.push", machine),
		github(2, "git.push", machine),
		aws(3, "iam:CreateAccessKey", machine, false),
		aws(4, "ecr:PutImage", machine, true),
		aws(5, "iam:CreateUser", "", false),
		aws(6, "s3:PutObject", machine, false),
	), nil)
	if report.State != timeline.AsBefore || len(report.Lines) != 0 || len(report.Unlisted) != 5 {
		t.Fatalf("the timeline is %s with %d lines and %d actions apart", report.State, len(report.Lines), len(report.Unlisted))
	}
	got := timelineText(report)
	lacking(t, got,
		"No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC",
		"Apart from the timeline: 5 actions of a kind that spreads an attack were done as before, and are listed at the end: 1 new key, 1 new member, 2 code pushes and 1 package release. 1 of them was refused. 4 of them are operations that the log does not show by the same account before the incident, and are marked FIRST TIME.",
		heading+" These were done since the incident began and do not stand out: the account and the address are ones the log shows before, or the address is your own, or there was nothing earlier to compare with. They are not counted as suspicious.",
		"2026-01-12, times in UTC 09:36:00 github git.push on acme/checkout-api (2 times, until 09:37:00) by acme-build-bot from 198.51.100.7 code push; as before "+firstTime+" 09:38:00 aws",
		"09:38:00 aws iam:CreateAccessKey on account 123456789012 by "+user+" from 198.51.100.7 new key; as before "+firstTime,
		"09:39:00 aws ecr:PutImage on account 123456789012 (REFUSED) by "+user+" from 198.51.100.7 tried, and refused: package release; as before "+firstTime,
		"09:40:00 aws iam:CreateUser on account 123456789012 by "+user+" new member; as before, by its account only: the log gives no address "+doneBefore,
	)
	if strings.Count(got, heading) != 1 || strings.Contains(got, "MAY HAVE SPREAD") || strings.Contains(got, "may have spread") || strings.Contains(got, "s3:PutObject") {
		t.Errorf("what is kept apart is printed as:\n%s", got)
	}

	// Nothing earlier to compare with, alone and beside what was done as
	// before; and one action, refused.
	got = timelineText(timelineOf(t, []activity.Event{aws(3, "iam:CreateAccessKey", machine, false)}, nil))
	lacking(t, got,
		"Not known whether anything suspicious was done since 2026-01-12 at 09:35 UTC.",
		"Apart from the timeline: 1 action of a kind that spreads an attack could not be compared, and is listed at the end: 1 new key.",
		"09:38:00 aws iam:CreateAccessKey on account 123456789012 by "+user+" from 198.51.100.7 new key; not compared: nothing earlier to compare with",
	)
	// With nothing earlier, the entry ends there: whether the operation
	// is new cannot be said. The words are in what stands above it only.
	if !strings.HasSuffix(flat(got), "nothing earlier to compare with") || strings.Count(got, "FIRST TIME") != 1 || strings.Contains(flat(got), "this operation") {
		t.Errorf("with nothing earlier, the operation is said to be new or not:\n%s", got)
	}
	got = timelineText(timelineOf(t, []activity.Event{usual[0], github(1, "git.push", machine), aws(3, "iam:CreateAccessKey", machine, false)}, nil))
	lacking(t, got, "Apart from the timeline: 2 actions of a kind that spreads an attack were done as before or could not be compared, and are listed at the end: 1 new key and 1 code push.")
	got = timelineText(timelineOf(t, []activity.Event{usual[1], aws(4, "ecr:PutImage", machine, true)}, nil))
	lacking(t, got, "Apart from the timeline: 1 action of a kind that spreads an attack was done as before, and is listed at the end: 1 package release. It was refused.")
	got = timelineText(timelineOf(t, []activity.Event{usual[1], aws(3, "iam:CreateUser", machine, true), aws(4, "ecr:PutImage", machine, true)}, nil))
	lacking(t, got, "are listed at the end: 1 new member and 1 package release. All of them were refused.")

	// Beside a line: the line is in the timeline, marked, and the action
	// that does not stand out comes after it, apart.
	got = timelineText(timelineOf(t, []activity.Event{usual[1], aws(3, "iam:CreateAccessKey", "203.0.113.66", false), aws(4, "iam:CreateAccessKey", machine, false)}, nil))
	lacking(t, got,
		"1 of the actions listed may have spread the attack: 1 new key.",
		"Apart from the timeline: 1 action of a kind that spreads an attack was done as before, and is listed at the end: 1 new key.",
		"from 203.0.113.66 new address for this account MAY HAVE SPREAD: new key "+heading,
		"09:39:00 aws iam:CreateAccessKey on account 123456789012 by "+user+" from 198.51.100.7 new key; as before",
	)
	if strings.Count(got, "MAY HAVE SPREAD") != 1 {
		t.Errorf("an action that does not stand out is marked as a line is:\n%s", got)
	}

	// Nothing of such a kind apart: nothing is said of it.
	got = timelineText(timelineOf(t, []activity.Event{usual[1], aws(3, "iam:CreateAccessKey", "203.0.113.66", false), aws(6, "s3:PutObject", machine, false)}, nil))
	if strings.Contains(got, "Apart from the timeline") || strings.Contains(got, heading) {
		t.Errorf("a timeline with nothing apart says:\n%s", got)
	}
}

// What is printed of a refused action, of a name that only reads like
// an operation, and of an event that is in the record twice. All of it
// is made up.
func TestTheWordsForRefusedLookAlikeAndRepeatedActions(t *testing.T) {
	const bot, machine, stranger = "acme-build-bot", "198.51.100.7", "203.0.113.66"
	const user = "arn:aws:iam::123456789012:user/ci-deploy"
	const heading = "Of a kind that spreads an attack, and not in the timeline"
	at := func(minutes int) time.Time { return timelineSince.Add(time.Duration(minutes) * time.Minute) }
	github := func(minute int, action, ip string) activity.Event {
		return activity.Event{At: at(minute), Source: activity.GitHub, Action: action, Account: bot, IP: ip, Resource: "acme/checkout-api"}
	}
	aws := func(minute int, action, ip string, refused bool) activity.Event {
		return activity.Event{At: at(minute), Source: activity.AWS, Action: action, Account: user, IP: ip, Resource: "account 123456789012", Refused: refused}
	}
	usual := []activity.Event{github(-600, "git.clone", machine), aws(-590, "sts:GetCallerIdentity", machine, false)}
	with := func(events ...activity.Event) []activity.Event { return append(usual[:2:2], events...) }

	// Refused. The same action refused and gone through at one moment is
	// two entries: the refusal is said of the one it belongs to.
	got := timelineText(timelineOf(t, with(aws(3, "iam:CreateAccessKey", machine, true), aws(3, "iam:CreateAccessKey", machine, false)), nil))
	lacking(t, got,
		"No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC",
		"Apart from the timeline: 2 actions of a kind that spreads an attack were done as before, and are listed at the end: 2 new keys. 1 of them was refused. All 2 are operations that the log does not show by the same account before the incident, and are marked FIRST TIME.",
		"09:38:00 aws iam:CreateAccessKey on account 123456789012 by "+user+" from "+machine+" new key; as before "+firstTime+" 09:38:00 aws iam:CreateAccessKey on account 123456789012 (REFUSED) by "+user+" from "+machine+" tried, and refused: new key; as before "+firstTime,
	)
	if strings.Contains(got, "times, until") || strings.Contains(got, "MAY HAVE SPREAD") || strings.Contains(got, "SUSPICIOUS") {
		t.Errorf("a refused action and one that went through are printed as:\n%s", got)
	}
	// A refusal before the incident makes nothing usual: what came from
	// the address that was turned away is in the timeline, and marked.
	got = timelineText(timelineOf(t, with(aws(-300, "iam:CreateAccessKey", stranger, true), aws(3, "iam:CreateAccessKey", stranger, false)), nil))
	lacking(t, got,
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 1 action stands out.",
		"1 of the actions listed may have spread the attack: 1 new key.",
		"from "+stranger+" new address for this account MAY HAVE SPREAD: new key",
	)
	if strings.Contains(got, "Apart from the timeline") || strings.Contains(got, heading) {
		t.Errorf("an action from an address that was only turned away before is kept apart:\n%s", got)
	}

	// A name that only reads like an operation. Done as before it is not
	// printed at all, as an action of no kind is not; from a new address
	// it is a line, and nothing says that it may have spread anything.
	like := []activity.Event{
		aws(3, "iam:CreateAccessKeys", machine, false), aws(4, "iam:DeleteAccessKey", machine, false), aws(5, "CreateAccessKey", machine, false),
		aws(6, "git.push", machine, false), github(7, "git.pushed", machine), github(8, "iam:CreateAccessKey", machine), github(9, "x.git.push", machine),
	}
	got = timelineText(timelineOf(t, with(like...), nil))
	lacking(t, got, "No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC")
	for _, absent := range []string{"Apart from the timeline", heading, "CreateAccessKey", "git.push", "new key", "code push"} {
		if strings.Contains(got, absent) {
			t.Errorf("names that only read like an operation, done as before: the report says %q", absent)
		}
	}
	for i := range like {
		like[i].IP = stranger
	}
	got = timelineText(timelineOf(t, with(like...), nil))
	lacking(t, got,
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 7 actions stand out.",
		"09:38:00 aws iam:CreateAccessKeys on account 123456789012 by "+user+" from "+stranger+" new address for this account 09:39:00 aws iam:DeleteAccessKey",
		"09:42:00 github git.pushed on acme/checkout-api by "+bot+" from "+stranger+" new address for this account",
	)
	for _, absent := range []string{"MAY HAVE SPREAD", "may have spread", "tried, and refused", "Apart from the timeline", heading, "new key", "code push"} {
		if strings.Contains(got, absent) {
			t.Errorf("names that only read like an operation, from a new address: the report says %q", absent)
		}
	}

	// An event that is in the record twice is two actions, and they are
	// printed as one entry that says so. The record made of each event
	// once is printed as the record without the copy.
	once := with(github(1, "git.push", machine), aws(4, "ecr:PutImage", machine, true))
	twice := append(append([]activity.Event(nil), once...), once...)
	got = timelineText(timelineOf(t, twice, nil))
	lacking(t, got,
		"Apart from the timeline: 4 actions of a kind that spreads an attack were done as before, and are listed at the end: 2 code pushes and 2 package releases. 2 of them were refused.",
		"09:36:00 github git.push on acme/checkout-api (2 times, until 09:36:00) by "+bot+" from "+machine+" code push; as before",
		"09:39:00 aws ecr:PutImage on account 123456789012 (2 times, until 09:39:00; REFUSED) by "+user+" from "+machine+" tried, and refused: package release; as before",
	)
	single := timelineText(timelineOf(t, once, nil))
	lacking(t, single,
		"Apart from the timeline: 2 actions of a kind that spreads an attack were done as before, and are listed at the end: 1 code push and 1 package release. 1 of them was refused.",
		"09:36:00 github git.push on acme/checkout-api by "+bot+" from "+machine+" code push; as before",
	)
	if got := timelineText(timelineOf(t, activity.Unique(twice), nil)); got != single || strings.Contains(got, "times, until") {
		t.Errorf("the record of each event once is printed as:\n%s\nand the record without the copies as:\n%s", got, single)
	}

	// The made-up record, given twice and made of each event once, is
	// printed as testdata/timeline/expected-timeline.txt has it.
	events := timelineEvents(t)
	doubled := activity.Unique(append(append([]activity.Event(nil), events...), events...))
	want, err := os.ReadFile(timelineExpected)
	if err != nil {
		t.Fatal(err)
	}
	if got := timelineText(timelineOf(t, doubled, map[string]time.Time{activity.GCP: noon})); got != string(want) {
		t.Errorf("the made-up record given twice differs from %s:\n%s", timelineExpected, got)
	}
}

// What an account did after it was added or given a key is printed under
// a heading of its own, after everything else: the account, the actions
// that made it, how much the record shows of it before and after, and
// each action with whether it is in the timeline. The first lines count
// the accounts and the actions, and the actions of such a kind that name
// no account.
func TestTheWordsForWhatFollowsANewKeyOrMember(t *testing.T) {
	const bot, machine, thief = "acme-build-bot", "198.51.100.7", "203.0.113.66"
	const user, helper = "arn:aws:iam::123456789012:user/ci-deploy", "arn:aws:iam::123456789012:user/ops-helper"
	const heading = "What a new key or a new member did afterwards"
	const summary = "New keys and members:"
	at := func(minutes int) time.Time { return timelineSince.Add(time.Duration(minutes) * time.Minute) }
	aws := func(minute int, action, account, ip, resource string) activity.Event {
		return activity.Event{At: at(minute), Source: activity.AWS, Action: action, Account: account, IP: ip, Resource: resource}
	}
	github := func(minute int, action, account, ip, resource string) activity.Event {
		return activity.Event{At: at(minute), Source: activity.GitHub, Action: action, Account: account, IP: ip, Resource: resource}
	}
	usual := []activity.Event{
		github(-600, "git.clone", bot, machine, "acme/checkout-api"),
		aws(-590, "sts:GetCallerIdentity", user, machine, "account 123456789012"),
	}
	text := func(events ...activity.Event) string {
		t.Helper()
		return timelineText(timelineOf(t, append(usual[:2:2], events...), nil))
	}
	refused := aws(14, "iam:CreateAccessKey", helper, thief, "user ops-helper")
	refused.Refused = true

	// A user the thief made, a key the build made for itself, and two
	// actions that name no account.
	got := text(
		aws(10, "iam:CreateUser", user, thief, "user ops-helper"),
		aws(11, "s3:GetObject", helper, thief, "arn:aws:s3:::acme-builds/a.tgz"),
		aws(12, "s3:GetObject", helper, thief, "arn:aws:s3:::acme-builds/b.tgz"),
		refused,
		aws(20, "iam:CreateAccessKey", user, machine, "user ci-deploy"),
		aws(21, "sts:GetCallerIdentity", user, machine, "account 123456789012"),
		aws(22, "iam:ListUsers", user, thief, "account 123456789012"),
		aws(30, "ec2:CreateKeyPair", user, machine, "account 123456789012"),
		github(31, "repo.add_member", bot, machine, "acme/checkout-api"),
	)
	lacking(t, got,
		summary+" 2 accounts were added or given a key since the incident began, and the record shows 6 actions by them afterwards, listed at the end. 2 more actions that made a key or added a member name no account that can be followed. This is made from",
		heading+" An action that added a member or made a key leaves behind something that can act when the stolen keys have been replaced.",
		"The account is followed, and not the key: no log says in a form that is kept which key was made, so for an account that was there before, what follows is everything it did, with the new key or with an old one. That nothing follows is said of the logs that were read. None of this is counted as suspicious. user ops-helper (aws)",
		"user ops-helper (aws) Added by iam:CreateUser on 2026-01-12 at 09:45:00 UTC, done by "+user+" from 203.0.113.66. That action is in the timeline. The record shows nothing done by this account before that, and 3 actions from then on, all of them in the timeline. 2026-01-12, times in UTC 09:46:00 aws s3:GetObject on arn:aws:s3:::acme-builds/a.tgz, arn:aws:s3:::acme-builds/b.tgz (2 times, until 09:47:00) by "+helper+" from 203.0.113.66 in the timeline 09:49:00 aws iam:CreateAccessKey on user ops-helper (REFUSED) by "+helper+" from 203.0.113.66 tried, and refused: new key; in the timeline user ci-deploy (aws)",
		"user ci-deploy (aws) Given a key by iam:CreateAccessKey on 2026-01-12 at 09:55:00 UTC, done by "+user+" from 198.51.100.7. That action does not stand out, and is not in the timeline. The record shows 2 actions by this account before that, so it was there already, and 3 actions from then on, 1 of them in the timeline. 2026-01-12, times in UTC 09:56:00 aws sts:GetCallerIdentity on account 123456789012 by "+user+" from 198.51.100.7 not in the timeline 09:57:00 aws iam:ListUsers on account 123456789012 by "+user+" from 203.0.113.66 in the timeline 10:05:00 aws ec2:CreateKeyPair on account 123456789012 by "+user+" from 198.51.100.7 new key; not in the timeline Not followed:",
		"Not followed: 2 actions that made a key or added a member and went through (1 new key and 1 new member). The log does not name the account that they made a key for or added, in a form that can be compared with who acted later, so the record cannot tell what was done with what they made. They are listed above.",
	)
	// It comes last, once, and says nothing of why an action stands out:
	// the timeline says that.
	before, section, found := strings.Cut(got, heading)
	if !found || strings.Count(got, heading) != 1 || !strings.Contains(before, "Of a kind that spreads an attack, and not in the timeline") || !strings.HasSuffix(flat(section), "They are listed above.") {
		t.Errorf("what follows is printed as:\n%s", got)
	}
	for _, word := range []string{"MAY HAVE SPREAD", "new address", "new account", "FIRST TIME", "as before", "suspicious activity"} {
		if strings.Contains(section, word) {
			t.Errorf("what follows says %q:\n%s", word, section)
		}
	}

	// One account, and how much of what it did is in the timeline.
	for _, c := range []struct {
		name   string
		events []activity.Event
		want   []string
	}{
		{"nothing afterwards", []activity.Event{aws(10, "iam:CreateAccessKey", user, thief, "user ops-helper")}, []string{
			summary + " 1 account was added or given a key since the incident began, and the record shows nothing done by it afterwards. This is made from",
			"user ops-helper (aws) Given a key by iam:CreateAccessKey on 2026-01-12 at 09:45:00 UTC, done by " + user + " from 203.0.113.66. That action is in the timeline. The record shows nothing done by this account before that, and nothing from then on."}},
		{"one action, a line", []activity.Event{aws(10, "iam:CreateUser", user, thief, "user ops-helper"), aws(11, "s3:GetObject", helper, thief, "bucket acme-builds")}, []string{
			summary + " 1 account was added or given a key since the incident began, and the record shows 1 action by it afterwards, listed at the end. This is made from",
			"before that, and 1 action from then on, which is in the timeline. 2026-01-12, times in UTC 09:46:00 aws s3:GetObject on bucket acme-builds by " + helper + " from 203.0.113.66 in the timeline"}},
		{"one action, no line", []activity.Event{aws(10, "iam:CreateAccessKey", user, thief, "user ci-deploy"), aws(11, "s3:GetObject", user, machine, "bucket acme-builds")}, []string{
			"The record shows 1 action by this account before that, so it was there already, and 1 action from then on, which is not in the timeline. 2026-01-12, times in UTC 09:46:00 aws s3:GetObject on bucket acme-builds by " + user + " from 198.51.100.7 not in the timeline"}},
		{"two actions, no line", []activity.Event{aws(10, "iam:CreateAccessKey", user, machine, "user ci-deploy"), aws(11, "s3:GetObject", user, machine, "bucket acme-builds"), aws(12, "s3:PutObject", user, machine, "bucket acme-builds")}, []string{
			summary + " 1 account was added or given a key since the incident began, and the record shows 2 actions by it afterwards, listed at the end.",
			"so it was there already, and 2 actions from then on, none of them in the timeline. 2026-01-12, times in UTC 09:46:00"}},
		// The day is said again where the actions go on after midnight.
		{"actions of two days", []activity.Event{aws(10, "iam:CreateUser", user, thief, "user ops-helper"), aws(11, "s3:GetObject", helper, thief, "bucket acme-builds"), aws(24*60, "s3:GetObject", helper, thief, "bucket acme-builds")}, []string{
			"and 2 actions from then on, all of them in the timeline. 2026-01-12, times in UTC 09:46:00 aws s3:GetObject on bucket acme-builds by " + helper + " from 203.0.113.66 in the timeline 2026-01-13, times in UTC 09:35:00 aws s3:GetObject on bucket acme-builds by " + helper + " from 203.0.113.66 in the timeline"}},
		// Who made it is said as far as the log says it.
		{"a making with no address", []activity.Event{github(10, "org.add_member", bot, "", "acme, user new-helper-9")}, []string{
			"new-helper-9 (github) Added by org.add_member on 2026-01-12 at 09:45:00 UTC, done by acme-build-bot. That action is in the timeline. The record shows nothing done"}},
		{"a making with no account", []activity.Event{github(10, "org.add_member", "", thief, "acme, user new-helper-9")}, []string{
			"new-helper-9 (github) Added by org.add_member on 2026-01-12 at 09:45:00 UTC, done from 203.0.113.66. That action is in the timeline. The record shows nothing done"}},
		// Of many makings the first three are said.
		{"an account that is made five times", []activity.Event{
			aws(10, "iam:CreateUser", user, thief, "user ops-helper"), aws(11, "iam:CreateAccessKey", user, thief, "user ops-helper"), aws(12, "iam:CreateLoginProfile", user, thief, "user ops-helper"),
			aws(13, "iam:UploadSSHPublicKey", user, thief, "user ops-helper"), aws(14, "iam:CreateAccessKey", user, thief, "user ops-helper")}, []string{
			summary + " 1 account was added or given a key since the incident began, and the record shows nothing done by it afterwards.",
			"user ops-helper (aws) Added by iam:CreateUser on 2026-01-12 at 09:45:00 UTC, done by " + user + " from 203.0.113.66. That action is in the timeline. Given a key by iam:CreateAccessKey on 2026-01-12 at 09:46:00 UTC, done by " + user +
				" from 203.0.113.66. That action is in the timeline. Given a key by iam:CreateLoginProfile on 2026-01-12 at 09:47:00 UTC, done by " + user +
				" from 203.0.113.66. That action is in the timeline. And by 2 more actions of such a kind after that. The record shows nothing done by this account before that, and nothing from then on."}},
		{"an account, and one action that names none", []activity.Event{aws(10, "iam:CreateUser", user, thief, "user ops-helper"), aws(11, "ec2:CreateKeyPair", user, thief, "account 123456789012")}, []string{
			summary + " 1 account was added or given a key since the incident began, and the record shows nothing done by it afterwards. 1 more action that made a key or added a member names no account that can be followed.",
			"and nothing from then on. Not followed: 1 action that made a key or added a member and went through (1 new key). The log does not name the account that it made a key for or added, in a form that can be compared with who acted later, so the record cannot tell what was done with what it made. It is listed above."}},
	} {
		got := text(c.events...)
		lacking(t, got, c.want...)
		if strings.Count(got, heading) != 1 || strings.Count(got, summary) != 1 {
			t.Errorf("%s: the heading or the first lines are not there once:\n%s", c.name, got)
		}
	}

	// Without an account to follow, the first lines say it and nothing is
	// printed at the end.
	one := text(aws(10, "ec2:CreateKeyPair", user, thief, "account 123456789012"))
	lacking(t, one, summary+" 1 action made a key or added a member since the incident began and went through, and the log names no account that can be followed for it: what was done with what it made cannot be told from the record. This is made from")
	two := text(aws(10, "ec2:CreateKeyPair", user, thief, "account 123456789012"), github(11, "repo.add_member", bot, machine, "acme/checkout-api"))
	lacking(t, two, summary+" 2 actions made a key or added a member since the incident began and went through, and the log names no account that can be followed for any of them: what was done with what they made cannot be told from the record. This is made from")
	for _, got := range []string{one, two} {
		if strings.Contains(got, heading) || strings.Contains(got, "Not followed") {
			t.Errorf("with no account to follow, a part of its own is printed:\n%s", got)
		}
	}

	// Nothing of such a kind that went through: nothing is said.
	tried := aws(10, "iam:CreateUser", user, thief, "user ops-helper")
	tried.Refused = true
	for name, got := range map[string]string{
		"a try that was refused": text(tried, aws(11, "s3:GetObject", helper, thief, "bucket acme-builds")),
		"a code push":            text(github(10, "git.push", "new-helper-9", thief, "acme, user new-helper-9")),
		"an empty record":        timelineText(timelineOf(t, nil, nil)),
	} {
		if strings.Contains(got, heading) || strings.Contains(got, summary) || strings.Contains(got, "followed") {
			t.Errorf("%s: something is said to be followed:\n%s", name, got)
		}
	}
}
