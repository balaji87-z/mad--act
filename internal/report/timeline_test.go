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

var updateTimeline = flag.Bool("update", false, "rewrite testdata/timeline/expected-timeline.txt from the current output")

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
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 16 actions stand out, 4 of them refused.",
		"From 3 addresses, by 4 accounts. The first on 2026-01-12 at 10:30:55 UTC, the last on 2026-01-12 at 12:20:00 UTC.",
		"A trap key was used 1 time.",
		"1 action could not be compared, and is listed too",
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
	if strings.Contains(got, "times in UTC") {
		t.Errorf("a timeline without lines has a day:\n%s", got)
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
		"SUSPICIOUS github 3 of 5 actions stand out; 1 more could not be compared.",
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
		{At: at(2), Source: activity.AWS, Action: "secretsmanager:GetSecretValue", Account: "dana password: PLANTED-hunter2", IP: "203.0.113.66", Resource: "SecretId prod/PLANTED-db"},
		{At: at(3), Source: activity.AWS, Action: "sts:AssumeRole", Account: "arn:aws:sts::123456789012:assumed-role/secrets-reader/PLANTED-session", IP: "203.0.113.66", Resource: `{"role":"reader","password":"PLANTED-hunter2"}`},
		{At: at(4), Source: activity.AWS, Action: "s3:GetObject", Account: "dana sha256:" + digest, IP: "203.0.113.66", Resource: "arn:aws:s3:::acme-builds/" + digest + "/app.tgz"},
		{At: at(5), Source: activity.AWS, Action: "s3:GetObject", Account: "dana " + trapPassword, IP: "203.0.113.66", Resource: "vault acme-vault; AccountKey=PLANTED-hunter2"},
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
		"secretsmanager:GetSecretValue on a secret or key (name left out) by dana password:[removed]",
		"by arn:aws:sts::123456789012:assumed-role/secrets-reader/[removed] from 203.0.113.66",
		"s3:GetObject on arn:aws:s3:::acme-builds/[removed]/app.tgz by dana [removed]",
		"s3:GetObject on a secret or key of vault acme-vault (name left out) by dana [removed]",
		"git.clone on a secret or key of acme/checkout-api (name left out) by acme-build-bot",
	)

	// The same record with a token in it gives no timeline, and the
	// message does not repeat the token.
	token := "gh" + "p_" + strings.Repeat("aB3dE6gH9", 4)
	events[4].Resource = "acme/checkout-api " + token
	opts := keyuse.Options{Since: timelineSince, Until: timelineUntil}
	made, err := timeline.Of(events, opts)
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "event 5") {
		t.Fatalf("a record with a token in it gave %v", err)
	}
	if text := timelineText(made); strings.Contains(text, "203.0.113.66") || strings.Contains(text, token) {
		t.Errorf("something of the record was printed:\n%s", text)
	}
}
