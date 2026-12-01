package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
)

// Everything below is made up: the organisation, the keys, the accounts,
// the addresses (from the ranges kept for examples) and what was done.
// The tokens, passwords and keys are put together here, so that no line
// of this file holds the form of one whole, and none of them opens
// anything.
const (
	keyUseRecord   = "../../testdata/timeline/activity.jsonl"
	keyUseKeys     = "../../testdata/keyuse-report/exposed-keys.json"
	keyUseExpected = "../../testdata/keyuse-report/expected-report"
	keyUseLogs     = "../../testdata/activity/"

	keyUseSince = "2026-01-12T09:35:00Z"
	keyUseUntil = "2026-01-12T18:00:00Z"
	// keyUseStart is two weeks before the end: where the made-up exports
	// begin.
	keyUseStart = "2025-12-29T18:00:00Z"

	ciUser    = "arn:aws:iam::123456789012:user/ci-deploy"
	ciMachine = "198.51.100.7"
	ciOffice  = "198.51.100.31"
	ciThief   = "203.0.113.66"
)

var (
	deployKeyID = "AKIA" + "IOSFODNN7EXAMPLE"
	backupKeyID = "AKIA" + "I44QH8DHBEXAMPLE"

	// What must never come out of the command.
	plantedToken    = "ghp_" + strings.Repeat("q7RtY2uWx9ZaB4cD", 2) + "1234"
	plantedSecret   = strings.Repeat("wJa1rXu9", 5)
	plantedPassword = "made-up-" + "pass-7391"
)

// keyUse runs "mad-act keyuse" from the start of the made-up incident to
// its end.
func keyUse(t *testing.T, wantStatus int, args ...string) (stdout, stderr string) {
	t.Helper()
	return mustRun(t, wantStatus, append([]string{"keyuse", "--since", keyUseSince, "--until", keyUseUntil}, args...)...)
}

// covers says that the logs of each source named hold everything from
// two weeks before the end of the time to check to that end.
func covers(sources ...string) []string {
	var args []string
	for _, source := range sources {
		args = append(args, "--covers", source+"="+keyUseStart+"/"+keyUseUntil)
	}
	return args
}

func fileOf(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// recordOf writes events down as a record, the way package activity
// writes one.
func recordOf(t *testing.T, events ...activity.Event) string {
	t.Helper()
	var out bytes.Buffer
	if err := activity.Write(&out, events); err != nil {
		t.Fatal(err)
	}
	return fileOf(t, "activity.jsonl", out.String())
}

// keysOf writes a list of exposed keys down.
func keysOf(t *testing.T, keys ...keyuse.Key) string {
	t.Helper()
	list, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	return fileOf(t, "exposed-keys.json", string(list))
}

func at(text string) time.Time {
	moment, err := time.Parse(time.RFC3339, text)
	if err != nil {
		panic(err)
	}
	return moment
}

// used is one made-up use of the deploy key of the cloud account. Each
// has an ID of its own, as an entry of a log has.
func used(when, action, ip string, refused bool) activity.Event {
	return activity.Event{At: at(when), Source: activity.AWS, Action: action, Account: ciUser, IP: ip, Resource: "account 123456789012",
		ID: "made-up-" + when + "-" + action, KeyID: deployKeyID, Agent: "aws-cli/2.15.10", Refused: refused}
}

// usual is what the deploy key did in the week before the incident: the
// build used it from its own machine.
func usual() []activity.Event {
	return []activity.Event{
		used("2026-01-05T09:10:10Z", "sts:GetCallerIdentity", ciMachine, false),
		used("2026-01-07T09:12:00Z", "s3:PutObject", ciMachine, false),
		used("2026-01-09T09:11:30Z", "s3:PutObject", ciMachine, false),
	}
}

var twoKeys = []keyuse.Key{
	{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: deployKeyID},
	{Name: "AWS_BACKUP_KEY", Source: activity.AWS, KeyID: backupKeyID},
}

// keyUseJSON is what the tests read of the report as JSON.
type keyUseJSON struct {
	Since time.Time
	Until time.Time
	Keys  []struct {
		Name       string
		State      string
		Why        string
		Uses       int
		AsBefore   int `json:"as_before"`
		Listed     int `json:"in_timeline"`
		Unfamiliar []struct {
			IP      string
			Events  int
			Refused int
			NewIP   bool `json:"new_ip"`
		}
		Missing []struct{ From, To time.Time } `json:"not_covered"`
		Unread  int                            `json:"log_entries_not_read"`
		Spread  map[string]int                 `json:"may_have_spread"`
		Tried   map[string]int                 `json:"tried_and_refused"`
	}
	Activity struct {
		State    string
		TrapUses int `json:"trap_key_uses"`
		WithKey  int `json:"by_an_exposed_key"`
		Lines    []struct {
			Action  string
			IP      string
			Refused bool
			Spread  string   `json:"could_spread"`
			Keys    []string `json:"exposed_keys"`
		} `json:"timeline"`
		Unlisted []struct {
			Action    string
			IP        string
			Refused   bool
			Spread    string   `json:"could_spread"`
			NotListed string   `json:"not_listed"`
			Operation string   `json:"operation_before_the_incident"`
			Keys      []string `json:"exposed_keys"`
		} `json:"could_spread_not_listed"`
		Followed []struct {
			Source  string
			Account string
			Trail   string `json:"afterwards"`
			Before  int    `json:"actions_before"`
			By      []struct {
				Action string
				Listed bool `json:"in_timeline"`
			} `json:"made_by"`
			Actions []struct {
				Action  string
				Account string
				Refused bool
				Listed  bool     `json:"in_timeline"`
				Keys    []string `json:"exposed_keys"`
			}
		} `json:"new_keys_and_members"`
		Sources []struct {
			Source string
			State  string
		}
	}
}

// keyUsed runs the command for JSON and reads the report.
func keyUsed(t *testing.T, wantStatus int, args ...string) keyUseJSON {
	t.Helper()
	out, _ := keyUse(t, wantStatus, append([]string{"--json"}, args...)...)
	var report keyUseJSON
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("the report is not JSON: %v\n%s", err, out)
	}
	return report
}

// states are the answers for the keys: "AWS_DEPLOY_KEY=TRIED ...", in
// the order of the report.
func (r keyUseJSON) states() string {
	var states []string
	for _, key := range r.Keys {
		states = append(states, key.Name+"="+key.State)
	}
	return strings.Join(states, " ")
}

// tells fails when a report does not say one of the texts. Line breaks
// and indents do not count.
func tells(t *testing.T, what, out string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if !says(out, text) {
			t.Errorf("%s does not say %q", what, text)
		}
	}
	if t.Failed() {
		t.Logf("%s:\n%s", what, out)
	}
}

// holds fails when a text holds one of the things it must not.
func holds(t *testing.T, what, out string, hidden ...string) {
	t.Helper()
	for _, text := range hidden {
		if text != "" && strings.Contains(out, text) {
			t.Errorf("%s holds %q", what, text)
		}
	}
}

// Valid input. The command, given the made-up record of testdata/timeline,
// the list of its six exposed keys, the time of the incident and what
// the logs cover (Google Cloud's stops at noon), prints the report that
// the code of step D4 makes of them, to the letter and as JSON. So what
// the key-use check says of each key, which actions the timeline lists
// and which of them may have spread the attack are what they were.
func TestKeyUseReportOfTheMadeUpRecord(t *testing.T) {
	args := append(covers(activity.GitHub, activity.AWS, activity.Azure), "--covers", "gcp="+keyUseStart+"/2026-01-12T12:00:00Z",
		"--keys", keyUseKeys, keyUseRecord)
	text, stderr := keyUse(t, 1, args...)
	asJSON, _ := keyUse(t, 1, append([]string{"--json"}, args...)...)
	for file, got := range map[string]string{keyUseExpected + ".txt": text, keyUseExpected + ".json": asJSON} {
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("the report differs from %s\n%s", file, got)
		}
	}
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}

	report := keyUsed(t, 1, args...)
	if got, want := report.states(), "AWS_DEPLOY_KEY=UNFAMILIAR RELEASE_BOT_TOKEN=UNFAMILIAR AZURE_CREDENTIALS=TRIED DOCS_TOKEN=UNKNOWN GCP_DEPLOY_KEY=UNKNOWN AWS_BACKUP_KEY=NOT USED"; got != want {
		t.Errorf("the keys are\n%s, want\n%s", got, want)
	}
	kinds := map[string]int{}
	for _, line := range report.Activity.Lines {
		if line.Spread != "" {
			kinds[line.Spread]++
		}
	}
	if len(report.Activity.Lines) != 20 || report.Activity.WithKey != 16 || report.Activity.TrapUses != 1 || fmt.Sprint(kinds) != "map[code push:2 new member:2]" {
		t.Errorf("%d lines, %d with an exposed key, %d uses of a trap key, kinds %v", len(report.Activity.Lines), report.Activity.WithKey, report.Activity.TrapUses, kinds)
	}

	// A record that is given twice, as two exports that overlap are, is
	// counted once.
	if twice, _ := keyUse(t, 1, append(args, keyUseRecord)...); twice != text {
		t.Errorf("the record given twice gives another report:\n%s", twice)
	}

	// The list names each key by its ID, and the record says which key
	// did what, by which program and under which entry. None of it is in
	// what the command prints.
	keys, err := os.ReadFile(keyUseKeys)
	if err != nil {
		t.Fatal(err)
	}
	var listed []keyuse.Key
	if err := json.Unmarshal(keys, &listed); err != nil || len(listed) != 6 {
		t.Fatalf("%s: %d keys, %v", keyUseKeys, len(listed), err)
	}
	hidden := []string{"key_id", "user_agent", "sha256", "AKIA", "DEPLOY_WEBHOOK_URL", "payments-db"}
	for _, key := range listed {
		hidden = append(hidden, key.KeyID)
	}
	for _, out := range []string{text, asJSON} {
		holds(t, "the report", out, hidden...)
	}

	// Without a list of keys the report is the timeline.
	alone, _ := keyUse(t, 1, append(covers(activity.GitHub, activity.AWS, activity.GCP, activity.Azure), keyUseRecord)...)
	tells(t, "the report without keys", alone,
		"Exposed keys since 2026-01-12 at 09:35 UTC: none was given, so no key was looked for.",
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 19 actions stand out, 4 of them refused.")
	holds(t, "the report without keys", alone, "exposed key:", "AWS_DEPLOY_KEY")
}

// Valid input in the other form: logs as they were exported, read by the
// readers of package activity. The made-up logs of testdata/activity hold
// a text that begins PLANTED-SECRET wherever a real log would hold a
// secret, and none of them reaches the report.
func TestKeyUseReadsExportedLogs(t *testing.T) {
	logs := []string{
		"--log", "github=" + keyUseLogs + "github-audit-log.json",
		"--log", "aws=" + keyUseLogs + "aws-cloudtrail.json",
		"--log", "gcp=" + keyUseLogs + "gcp-audit-log.json",
		"--log", "azure=" + keyUseLogs + "azure-activity-log.json",
		"--log", "azure=" + keyUseLogs + "azure-activity-export.jsonl",
		"--keys", keyUseKeys,
	}
	for _, file := range []string{"github-audit-log.json", "aws-cloudtrail.json", "gcp-audit-log.json", "azure-activity-log.json", "azure-activity-export.jsonl"} {
		if log, err := os.ReadFile(keyUseLogs + file); err != nil || !strings.Contains(string(log), "PLANTED-SECRET") {
			t.Fatalf("%s holds no planted secret, so the test shows nothing (%v)", file, err)
		}
	}

	// The logs hold one hour, and nothing of the time before the incident:
	// the keys were used, and there is nothing to compare the uses with.
	text, stderr := keyUse(t, 2, logs...)
	tells(t, "the report", text,
		"Exposed keys since 2026-01-12 at 09:35 UTC: not known for 6 of 6 whether someone else used them.",
		"UNKNOWN AWS_DEPLOY_KEY (aws) Used 7 times since the incident began: 7 that could not be compared.",
		"6 actions, 1 refused, on 2026-01-12 from 10:31:07 to 10:36:15 UTC; not compared: nothing earlier to compare with")
	tells(t, "stderr", stderr,
		"github-audit-log.json: 1 of 7 entries could not be read, and may be something that was done with a key: entry 7 has no time the tool can read",
		"gcp-audit-log.json: 1 of 4 entries are not part of an audit log, and were left out",
		"the logs that were read leave something open")

	// With a record of what two of the keys did the week before, the
	// same logs say more: used from an address that is new for them.
	before := recordOf(t,
		used("2026-01-05T09:10:10Z", "sts:GetCallerIdentity", ciMachine, false),
		activity.Event{At: at("2026-01-06T10:00:00Z"), Source: activity.GitHub, Action: "git.push", Account: "acme-build-bot", IP: ciMachine,
			Resource: "acme/checkout-api", ID: "made-up-earlier-push", KeyID: "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ="})
	args := append(logs, before)
	report := keyUsed(t, 1, args...)
	if got, want := report.states(), "AWS_DEPLOY_KEY=UNFAMILIAR RELEASE_BOT_TOKEN=UNFAMILIAR AWS_BACKUP_KEY=UNKNOWN AZURE_CREDENTIALS=UNKNOWN DOCS_TOKEN=UNKNOWN GCP_DEPLOY_KEY=UNKNOWN"; got != want {
		t.Errorf("the keys are\n%s, want\n%s", got, want)
	}
	deploy := report.Keys[0]
	if len(deploy.Unfamiliar) != 1 || deploy.Unfamiliar[0].IP != ciThief || !deploy.Unfamiliar[0].NewIP || deploy.Unfamiliar[0].Events != 6 || deploy.Unfamiliar[0].Refused != 1 ||
		deploy.Uses != 7 || deploy.AsBefore != 1 || deploy.Listed != 6 || fmt.Sprint(deploy.Spread) != "map[new key:1]" {
		t.Errorf("AWS_DEPLOY_KEY: %+v", deploy)
	}
	// The log of GitHub holds an entry that was not read: it may be a use
	// of a key of GitHub, and of no other.
	for _, key := range report.Keys {
		if want := map[string]int{"RELEASE_BOT_TOKEN": 1, "DOCS_TOKEN": 1}[key.Name]; key.Unread != want {
			t.Errorf("%s: %d entries not read, want %d", key.Name, key.Unread, want)
		}
		if len(key.Missing) == 0 {
			t.Errorf("%s: a log of one hour is said to cover all of the time", key.Name)
		}
	}

	text, stderr = keyUse(t, 1, args...)
	asJSON, _ := keyUse(t, 1, append([]string{"--json"}, args...)...)
	tells(t, "the report", text,
		"UNFAMILIAR AWS_DEPLOY_KEY (aws) Used 7 times since the incident began: 6 from an address or by an account that is new for it, 1 as before.",
		"6 actions, 1 refused, on 2026-01-12 from 10:31:07 to 10:36:15 UTC; new address for this key",
		"MAY HAVE SPREAD: 1 new key.",
		"iam:CreateAccessKey on user ci-deploy by arn:aws:iam::123456789012:user/ci-deploy from 203.0.113.66 new address for this account MAY HAVE SPREAD: new key exposed key: AWS_DEPLOY_KEY")
	for what, out := range map[string]string{"the report": text, "the report as JSON": asJSON, "stderr": stderr} {
		holds(t, what, out, "PLANTED", "AKIA", "sha256", "key_id", "user_agent", "TruffleHog", "payments-db")
	}

	// A log that is given twice is two exports that overlap: an entry is
	// one action.
	twice := keyUsed(t, 1, append(args, "--log", "aws="+keyUseLogs+"aws-cloudtrail.json")...)
	if twice.Keys[0].Uses != 7 || len(twice.Activity.Lines) != len(report.Activity.Lines) {
		t.Errorf("read twice, the log gives %d uses and %d lines", twice.Keys[0].Uses, len(twice.Activity.Lines))
	}
}

// Incomplete logs. A record shows that a key was used. That it was not
// used, or only as before, is said when the logs cover all of the time
// from the start of the incident to its end, and not otherwise.
func TestKeyUseWithIncompleteLogs(t *testing.T) {
	quiet := recordOf(t, append(usual(), used("2026-01-12T10:00:00Z", "s3:PutObject", ciMachine, false))...)
	keys := keysOf(t, twoKeys...)

	// The logs cover all of it: nothing was done with either key but
	// what the build does.
	whole := keyUsed(t, 0, append(covers(activity.AWS), "--keys", keys, quiet)...)
	if got := whole.states(); got != "AWS_DEPLOY_KEY=FAMILIAR AWS_BACKUP_KEY=NOT USED" || whole.Activity.State != "AS BEFORE" {
		t.Fatalf("with logs of all of the time: %s, the timeline %s", got, whole.Activity.State)
	}
	text, stderr := keyUse(t, 0, append(covers(activity.AWS), "--keys", keys, quiet)...)
	tells(t, "the report", text,
		"Exposed keys since 2026-01-12 at 09:35 UTC: none of the 2 was used from an address or by an account that is new for it, and the logs cover all of that time.",
		"The logs of this source cover all of the time, so it was not used.",
		"No suspicious activity")
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}

	noEntryTime := fileOf(t, "cloudtrail.json", `{"Records": [{"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "sourceIPAddress": "`+ciThief+`"}]}`)
	earlyEntry := fileOf(t, "cloudtrail.json", `{"Records": [{"eventTime": "2026-01-03T08:00:00Z", "eventSource": "s3.amazonaws.com"}]}`)
	for _, c := range []struct {
		why     string
		args    []string
		missing string
		unread  int
		says    string
	}{
		{"no log that says what it covers", nil,
			"09:35-18:00", 0, "no log of this source that covers any of the time from the start of the incident to its end was read"},
		{"a log that stops at noon", []string{"--covers", "aws=" + keyUseStart + "/2026-01-12T12:00:00Z"},
			"12:00-18:00", 0, "No log covers: from 2026-01-12 at 12:00 UTC to 2026-01-12 at 18:00 UTC. A use of this key then would not show."},
		{"a log that begins after the incident did", []string{"--covers", "aws=2026-01-12T09:50:00Z/" + keyUseUntil},
			"09:35-09:50", 0, "No log covers: from 2026-01-12 at 09:35 UTC to 2026-01-12 at 09:50 UTC."},
		{"two logs with two hours between them", []string{"--covers", "aws=" + keyUseStart + "/2026-01-12T11:00:00Z", "--covers", "aws=2026-01-12T13:00:00Z/" + keyUseUntil},
			"11:00-13:00", 0, "No log covers: from 2026-01-12 at 11:00 UTC to 2026-01-12 at 13:00 UTC."},
		{"a log of another source", append(covers(activity.GCP), "--log", "gcp="+keyUseLogs+"gcp-audit-log.json"),
			"09:35-18:00", 0, "no log of this source that covers any of the time"},
		{"an entry that was not read and has no time", append(covers(activity.AWS), "--log", "aws="+noEntryTime),
			"", 1, "1 entry of the log could not be read and may be a use of this key."},
	} {
		args := append(c.args, "--keys", keys, quiet)
		report := keyUsed(t, 2, args...)
		if got := report.states(); got != "AWS_BACKUP_KEY=UNKNOWN AWS_DEPLOY_KEY=UNKNOWN" {
			t.Errorf("%s: the keys are %s", c.why, got)
			continue
		}
		for _, key := range report.Keys {
			var missing []string
			for _, period := range key.Missing {
				missing = append(missing, period.From.Format("15:04")+"-"+period.To.Format("15:04"))
			}
			if got := strings.Join(missing, " "); got != c.missing || key.Unread != c.unread || key.Why == "" {
				t.Errorf("%s: %s is not covered %q, with %d entries not read, because %q", c.why, key.Name, got, key.Unread, key.Why)
			}
		}
		if state := report.Activity.Sources[0]; state.Source != activity.AWS || state.State != "UNKNOWN" || report.Activity.State != "UNKNOWN" {
			t.Errorf("%s: the timeline is %s, and %+v", c.why, report.Activity.State, state)
		}
		text, stderr := keyUse(t, 2, args...)
		tells(t, "the report with "+c.why, text, c.says,
			"Exposed keys since 2026-01-12 at 09:35 UTC: not known for 2 of 2 whether someone else used them.",
			"Not known whether anything suspicious was done since 2026-01-12 at 09:35 UTC.")
		holds(t, "the report with "+c.why, text, "NOT USED", "FAMILIAR", "No suspicious activity", "so it was not used", "so nothing else was done")
		if !says(stderr, "the logs that were read leave something open") {
			t.Errorf("%s: stderr: %s", c.why, stderr)
		}
	}

	// An entry that was not read and that says when it happened hides
	// something of that time only: one from before the incident leaves
	// the answers as they are.
	early := keyUsed(t, 0, append(covers(activity.AWS), "--log", "aws="+earlyEntry, "--keys", keys, quiet)...)
	if got := early.states(); got != "AWS_DEPLOY_KEY=FAMILIAR AWS_BACKUP_KEY=NOT USED" {
		t.Errorf("with an unread entry from before the incident: %s", got)
	}

	// What was found stands whatever the logs lack: a use from a new
	// address is one, and the key that was not seen is still not known.
	loud := recordOf(t, append(usual(), used("2026-01-12T10:31:07Z", "sts:GetCallerIdentity", ciThief, false))...)
	found := keyUsed(t, 1, "--keys", keys, loud)
	if got := found.states(); got != "AWS_DEPLOY_KEY=UNFAMILIAR AWS_BACKUP_KEY=UNKNOWN" || found.Activity.State != "SUSPICIOUS" {
		t.Errorf("without what the logs cover: %s, the timeline %s", got, found.Activity.State)
	}

	// What a log covers is said of a source of which something was read.
	_, stderr = keyUse(t, 2, append(covers(activity.AWS, activity.Azure), "--keys", keys, quiet)...)
	if !says(stderr, "--covers number 2 says what the logs of azure cover, and nothing of azure was read") {
		t.Errorf("stderr: %s", stderr)
	}
}

// Refused actions. An action that was turned down still shows that the
// key was tried: a key whose every use from a new address was refused is
// TRIED, and UNFAMILIAR once one of them went through. A refused action
// of a kind that spreads an attack is said to be tried, and one before
// the incident makes no address familiar.
func TestKeyUseTellsRefusedActionsFromOnesThatWentThrough(t *testing.T) {
	keys := keysOf(t, twoKeys...)
	events := func(madeKey bool) []activity.Event {
		return append(usual(),
			// Before the incident the address was turned away once.
			used("2026-01-10T03:00:00Z", "sts:GetCallerIdentity", ciThief, true),
			used("2026-01-12T09:53:10Z", "s3:PutObject", ciMachine, false),
			used("2026-01-12T10:31:07Z", "sts:GetCallerIdentity", ciThief, true),
			used("2026-01-12T10:35:02Z", "iam:CreateAccessKey", ciThief, !madeKey))
	}

	args := append(covers(activity.AWS), "--keys", keys, recordOf(t, events(false)...))
	report := keyUsed(t, 1, args...)
	deploy := report.Keys[0]
	if got := report.states(); got != "AWS_DEPLOY_KEY=TRIED AWS_BACKUP_KEY=NOT USED" {
		t.Fatalf("with every action refused: %s", got)
	}
	if len(deploy.Unfamiliar) != 1 || deploy.Unfamiliar[0].Events != 2 || deploy.Unfamiliar[0].Refused != 2 || !deploy.Unfamiliar[0].NewIP ||
		deploy.AsBefore != 1 || fmt.Sprint(deploy.Tried) != "map[new key:1]" || len(deploy.Spread) != 0 {
		t.Errorf("AWS_DEPLOY_KEY: %+v", deploy)
	}
	if len(report.Activity.Lines) != 2 {
		t.Fatalf("%d lines in the timeline", len(report.Activity.Lines))
	}
	for _, line := range report.Activity.Lines {
		if !line.Refused || line.IP != ciThief || fmt.Sprint(line.Keys) != "[AWS_DEPLOY_KEY]" {
			t.Errorf("line %+v", line)
		}
	}
	text, _ := keyUse(t, 1, args...)
	tells(t, "the report", text,
		"Exposed keys since 2026-01-12 at 09:35 UTC: 1 of 2 was tried from an address or by an account that is new for it, and every try was refused.",
		"TRIED AWS_DEPLOY_KEY (aws) Used 3 times since the incident began: 2 from an address or by an account that is new for it, 1 as before.",
		"Every action from there was refused. Whoever tried holds the key.",
		"2 actions, all refused, on 2026-01-12 from 10:31:07 to 10:35:02 UTC; new address for this key",
		"Tried, and refused: 1 new key.",
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 2 actions stand out, and all of them were refused.",
		"tried, and refused: new key exposed key: AWS_DEPLOY_KEY")
	holds(t, "the report", text, "MAY HAVE SPREAD", "UNFAMILIAR")

	// The same, and the new key was made.
	args = append(covers(activity.AWS), "--keys", keys, recordOf(t, events(true)...))
	report = keyUsed(t, 1, args...)
	deploy = report.Keys[0]
	if got := report.states(); got != "AWS_DEPLOY_KEY=UNFAMILIAR AWS_BACKUP_KEY=NOT USED" {
		t.Fatalf("with one action that went through: %s", got)
	}
	if deploy.Unfamiliar[0].Events != 2 || deploy.Unfamiliar[0].Refused != 1 || fmt.Sprint(deploy.Spread) != "map[new key:1]" || len(deploy.Tried) != 0 {
		t.Errorf("AWS_DEPLOY_KEY: %+v", deploy)
	}
	if lines := report.Activity.Lines; len(lines) != 2 || !lines[0].Refused || lines[1].Refused || lines[1].Spread != "new key" {
		t.Errorf("the timeline: %+v", lines)
	}
	text, _ = keyUse(t, 1, args...)
	tells(t, "the report", text,
		"UNFAMILIAR AWS_DEPLOY_KEY (aws)",
		"2 actions, 1 refused, on 2026-01-12 from 10:31:07 to 10:35:02 UTC; new address for this key",
		"MAY HAVE SPREAD: 1 new key.",
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 2 actions stand out, 1 of them refused.")
	holds(t, "the report", text, "Whoever tried holds the key", "Tried, and refused")

	// An exported log says that an action was refused in its own words,
	// and the reader of the log takes it over.
	log := fileOf(t, "cloudtrail.json", `{"Records": [
		{"eventTime": "2026-01-12T10:31:07Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "sourceIPAddress": "`+ciThief+`",
		 "eventID": "made-up-refused", "errorCode": "AccessDenied", "userIdentity": {"arn": "`+ciUser+`", "accessKeyId": "`+deployKeyID+`"}}]}`)
	report = keyUsed(t, 1, append(covers(activity.AWS), "--keys", keys, "--log", "aws="+log, recordOf(t, usual()...))...)
	if got := report.states(); got != "AWS_DEPLOY_KEY=TRIED AWS_BACKUP_KEY=NOT USED" || fmt.Sprint(report.Keys[0].Tried) != "map[new key:1]" {
		t.Errorf("from an exported log: %s, tried %v", got, report.Keys[0].Tried)
	}
}

// What does not stand out and is of a kind that spreads an attack is
// printed apart from the timeline, with its exposed key. It changes no
// answer and no exit status: a new key that the build's own account made
// from the build's own machine leaves the key FAMILIAR and the status 0,
// as it was before such actions were looked for.
func TestKeyUseKeepsApartWhatDoesNotStandOut(t *testing.T) {
	keys := keysOf(t, twoKeys...)
	record := func(action string, refused bool) string {
		return recordOf(t, append(usual(),
			used("2026-01-12T10:00:00Z", "s3:PutObject", ciMachine, false),
			used("2026-01-12T10:05:00Z", action, ciMachine, refused))...)
	}
	const heading = "Of a kind that spreads an attack, and not in the timeline"

	args := append(covers(activity.AWS), "--keys", keys, record("iam:CreateAccessKey", false))
	report := keyUsed(t, 0, args...)
	if got := report.states(); got != "AWS_DEPLOY_KEY=FAMILIAR AWS_BACKUP_KEY=NOT USED" || report.Activity.State != "AS BEFORE" || len(report.Activity.Lines) != 0 {
		t.Errorf("the keys are %s, the timeline %s with %d lines", got, report.Activity.State, len(report.Activity.Lines))
	}
	apart := report.Activity.Unlisted
	if len(apart) != 1 || apart[0].Action != "iam:CreateAccessKey" || apart[0].IP != ciMachine || apart[0].Spread != "new key" || apart[0].NotListed != "as before" ||
		apart[0].Operation != "not done before" || apart[0].Refused || fmt.Sprint(apart[0].Keys) != "[AWS_DEPLOY_KEY]" {
		t.Errorf("apart from the timeline: %+v", apart)
	}
	if deploy := report.Keys[0]; deploy.Uses != 2 || deploy.AsBefore != 2 || deploy.Listed != 0 || len(deploy.Spread) != 0 || len(deploy.Tried) != 0 {
		t.Errorf("AWS_DEPLOY_KEY: %+v", deploy)
	}
	text, stderr := keyUse(t, 0, args...)
	tells(t, "the report", text,
		"No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC",
		"Apart from the timeline: 1 action of a kind that spreads an attack was done as before, and is listed at the end: 1 new key. It is an operation that the log does not show by the same account before the incident, and is marked FIRST TIME.",
		heading,
		"10:05:00 aws iam:CreateAccessKey on account 123456789012 by "+ciUser+" from "+ciMachine+" new key; as before FIRST TIME: the log does not show this operation by this account before the incident exposed key: AWS_DEPLOY_KEY")
	holds(t, "the report", text, "MAY HAVE SPREAD", deployKeyID, "AKIA")
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}

	// When the build made a key in the week before the incident too, the
	// action says so, and the answers and the status are the same.
	earlier := recordOf(t, append(usual(),
		used("2026-01-08T09:20:00Z", "iam:CreateAccessKey", ciMachine, false),
		used("2026-01-12T10:00:00Z", "s3:PutObject", ciMachine, false),
		used("2026-01-12T10:05:00Z", "iam:CreateAccessKey", ciMachine, false))...)
	again := keyUsed(t, 0, append(covers(activity.AWS), "--keys", keys, earlier)...)
	if apart := again.Activity.Unlisted; len(apart) != 1 || apart[0].Operation != "done before" || apart[0].NotListed != "as before" || again.states() != report.states() ||
		again.Activity.State != report.Activity.State || len(again.Activity.Lines) != 0 {
		t.Errorf("with the same operation in the week before: %s, apart %+v", again.states(), apart)
	}
	text, _ = keyUse(t, 0, append(covers(activity.AWS), "--keys", keys, earlier)...)
	tells(t, "the report", text, "new key; as before the log shows this operation by this account before the incident too exposed key: AWS_DEPLOY_KEY")
	holds(t, "the report", flat(text), "FIRST TIME: the log", "the log does not show by", deployKeyID, "AKIA")

	// Refused, it is said to be tried.
	tried := keyUsed(t, 0, append(covers(activity.AWS), "--keys", keys, record("iam:CreateAccessKey", true))...)
	if apart := tried.Activity.Unlisted; len(apart) != 1 || !apart[0].Refused || apart[0].Spread != "new key" {
		t.Errorf("refused, apart from the timeline: %+v", apart)
	}

	// The same record with an action of no kind in its place: the same
	// answers and status, and nothing apart.
	plain := keyUsed(t, 0, append(covers(activity.AWS), "--keys", keys, record("iam:ListAccessKeys", false))...)
	if got := plain.states(); got != report.states() || plain.Activity.State != report.Activity.State || len(plain.Activity.Unlisted) != 0 {
		t.Errorf("with a harmless action: %s, the timeline %s, apart %+v", got, plain.Activity.State, plain.Activity.Unlisted)
	}
	text, _ = keyUse(t, 0, append(covers(activity.AWS), "--keys", keys, record("iam:ListAccessKeys", false))...)
	holds(t, "the report with nothing apart", text, heading, "Apart from the timeline")

	// The made-up record: the build's push of 09:53, from its own machine.
	whole := keyUsed(t, 1, append(covers(activity.GitHub, activity.AWS, activity.GCP, activity.Azure), "--keys", keyUseKeys, keyUseRecord)...)
	if apart := whole.Activity.Unlisted; len(apart) != 1 || apart[0].Action != "git.push" || apart[0].Spread != "code push" || fmt.Sprint(apart[0].Keys) != "[RELEASE_BOT_TOKEN]" || len(whole.Activity.Lines) != 20 {
		t.Errorf("the made-up record: %d lines, apart %+v", len(whole.Activity.Lines), apart)
	}
}

// Azure writes an operation that changes something in two entries: one
// when it is begun and one that says how it ended. Read from a log as it
// is exported, a try that Azure refused is a try: the key is TRIED and
// not UNFAMILIAR, the timeline holds it once, as refused, and an address
// that was only ever turned away before the incident is still new.
func TestKeyUseReadsAnOperationOfAzureOnceWithItsOutcome(t *testing.T) {
	const assign = "Microsoft.Authorization/roleAssignments/write"
	n := 0
	// did is the entries of one operation: its start, and how it ended.
	did := func(when, operation, ip, outcome string) []map[string]any {
		n++
		var entries []map[string]any
		for i, status := range []string{"Started", outcome} {
			entry := azureEntry(when, fmt.Sprintf("00000000-0000-4000-8000-0000000%03d%02d", n, i), operation, status)
			entry["callerIpAddress"], entry["operationId"] = ip, fmt.Sprintf("00000000-0000-4000-8000-00000000b%03d", n)
			entry["properties"] = map[string]any{"responseBody": plantedSecret}
			entries = append(entries, entry)
		}
		return entries
	}
	log := func(outcome string) string {
		var entries []map[string]any
		entries = append(entries, azureEntry("2026-01-08T09:00:00Z", "00000000-0000-4000-8000-000000000901", "Microsoft.Web/sites/read", "Succeeded"))
		entries = append(entries, did("2026-01-08T09:01:00Z", "Microsoft.Web/sites/write", ciMachine, "Succeeded")...)
		// Before the incident the address was turned away once.
		entries = append(entries, did("2026-01-10T03:00:00Z", assign, ciThief, "Failed")...)
		entries = append(entries, did("2026-01-12T10:00:00Z", "Microsoft.Web/sites/write", ciMachine, "Succeeded")...)
		entries = append(entries, did("2026-01-12T10:35:00Z", assign, ciThief, outcome)...)
		return logOf(t, "azure-activity-log.json", "value", entries...)
	}
	keys := keysOf(t, keyuse.Key{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: ciApp})

	args := append(covers(activity.Azure), "--keys", keys, "--log", "azure="+log("Failed"))
	report := keyUsed(t, 1, args...)
	if got := report.states(); got != "AZURE_CREDENTIALS=TRIED" {
		t.Errorf("with the try refused: %s", got)
	}
	key := report.Keys[0]
	if key.Uses != 2 || key.AsBefore != 1 || key.Listed != 1 || len(key.Unfamiliar) != 1 || key.Unfamiliar[0].Events != 1 || key.Unfamiliar[0].Refused != 1 ||
		!key.Unfamiliar[0].NewIP || fmt.Sprint(key.Tried) != "map[new member:1]" || len(key.Spread) != 0 {
		t.Errorf("AZURE_CREDENTIALS: %+v", key)
	}
	if lines := report.Activity.Lines; len(lines) != 1 || !lines[0].Refused || lines[0].IP != ciThief || lines[0].Spread != "new member" || len(report.Activity.Unlisted) != 0 {
		t.Errorf("the timeline: %+v, and apart from it %+v", lines, report.Activity.Unlisted)
	}
	text, stderr := keyUse(t, 1, args...)
	tells(t, "the report", text,
		"the key was tried from an address or by an account that is new for it, and every try was refused.",
		"TRIED AZURE_CREDENTIALS (azure) Used 2 times since the incident began: 1 from an address or by an account that is new for it, 1 as before. Before the incident: 2 uses from 1 address",
		"1 action, refused, on 2026-01-12 at 10:35:00 UTC; new address for this key",
		"Suspicious activity since 2026-01-12 at 09:35 UTC: 1 action stands out, and it was refused.",
		"SUSPICIOUS azure 1 of 2 actions stand out, 1 refused. Compared with 2 actions before the incident",
		"tried, and refused: new member exposed key: AZURE_CREDENTIALS")
	holds(t, "the report", text, "MAY HAVE SPREAD", "UNFAMILIAR", plantedSecret, "0000000b")
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}

	// The same, and the role was given.
	given := keyUsed(t, 1, append(covers(activity.Azure), "--keys", keys, "--log", "azure="+log("Succeeded"))...)
	if got := given.states(); got != "AZURE_CREDENTIALS=UNFAMILIAR" || fmt.Sprint(given.Keys[0].Spread) != "map[new member:1]" || len(given.Keys[0].Tried) != 0 ||
		len(given.Activity.Lines) != 1 || given.Activity.Lines[0].Refused || given.Keys[0].Unfamiliar[0].Events != 1 {
		t.Errorf("with the role given: %s, %+v, lines %+v", got, given.Keys[0], given.Activity.Lines)
	}
}

// Secret values. The command is given names: of keys, accounts and
// operations. A file that holds something shaped like a secret where a
// name belongs gives no report, and what the command says about it does
// not repeat it.
func TestKeyUseRefusesASecretValue(t *testing.T) {
	secrets := map[string]string{
		"a token":                      plantedToken,
		"the secret half of a key":     plantedSecret,
		"a password in a web address":  "https://ci:" + plantedPassword + "@example.com/hook",
		"a value that is named a pass": "db_password=" + plantedPassword,
		"a request header":             "Authorization: Bearer " + plantedPassword,
		"a private key":                "-----BEGIN " + "PRIVATE KEY-----" + plantedPassword + "-----END " + "PRIVATE KEY-----",
	}
	good := recordOf(t, usual()...)
	goodKeys := keysOf(t, twoKeys...)
	refused := func(what string, args []string, wants ...string) {
		t.Helper()
		stdout, stderr := keyUse(t, 2, append(covers(activity.AWS), args...)...)
		if stdout != "" {
			t.Errorf("%s: a report was printed:\n%s", what, stdout)
		}
		for _, want := range wants {
			if !says(stderr, want) {
				t.Errorf("%s: stderr does not say %q: %s", what, want, stderr)
			}
		}
		holds(t, "stderr for "+what, stderr, plantedToken, plantedSecret, plantedPassword, "PRIVATE KEY")
	}

	// In a record: in any text of an event.
	for kind, secret := range secrets {
		for _, field := range []string{"action", "account", "resource", "id", "user_agent", "key_id"} {
			event := map[string]any{"at": "2026-01-12T10:31:07Z", "source": "aws", "action": "s3:GetObject", "account": ciUser, "ip": ciThief, "resource": "bucket acme-builds"}
			event[field] = secret
			if field == "action" || field == "account" || field == "resource" {
				event[field] = "deploy " + secret
			}
			line, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			first, err := os.ReadFile(good)
			if err != nil {
				t.Fatal(err)
			}
			record := fileOf(t, "activity.jsonl", string(first)+string(line)+"\n")
			want := "its " + field + " holds something shaped like a secret or an access token"
			if field == "key_id" {
				want = "its key_id is not the name of a key in a form the record knows"
			}
			refused(kind+" in the "+field+" of an event", []string{"--keys", goodKeys, record},
				record+": line 4 is not an event of an activity record: "+want)
		}
	}
	// A field that an event does not have, such as the value of the key.
	extra := fileOf(t, "activity.jsonl", `{"at":"2026-01-12T10:31:07Z","source":"aws","action":"s3:GetObject","account":"dana","ip":"`+ciThief+`","resource":"","secret":"`+plantedSecret+`"}`+"\n")
	refused("an event with a field of its own", []string{extra}, "line 1 is not an event of an activity record: it has a field an event does not have")

	// In the list of exposed keys: where the name of the key belongs,
	// its ID, its account, or in a field of its own.
	for kind, secret := range secrets {
		for field, entry := range map[string]string{
			"key_id":  `{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": ` + strconv.Quote(secret) + `}`,
			"name":    `{"name": ` + strconv.Quote(secret) + `, "source": "aws", "key_id": "` + deployKeyID + `"}`,
			"account": `{"name": "AZURE_CREDENTIALS", "source": "azure", "account": ` + strconv.Quote("app "+secret) + `}`,
			"value":   `{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "` + deployKeyID + `", "value": ` + strconv.Quote(secret) + `}`,
			"secret":  `{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "` + deployKeyID + `", "secret_access_key": ` + strconv.Quote(secret) + `}`,
		} {
			list := fileOf(t, "exposed-keys.json", `[{"name": "AWS_BACKUP_KEY", "source": "aws", "key_id": "`+backupKeyID+`"}, `+entry+`]`)
			refused(kind+" as the "+field+" of a key", []string{"--keys", list, good}, list+": exposed key 2 of the list")
		}
	}
	// A key that is called by its ID: the report would print it.
	called := keysOf(t, keyuse.Key{Name: deployKeyID, Source: activity.AWS, KeyID: deployKeyID})
	stdout, stderr := keyUse(t, 2, append(covers(activity.AWS), "--keys", called, good)...)
	if stdout != "" || !says(stderr, "exposed key 1 cannot be put in a report: its name has the form of the ID of a key") || strings.Contains(stderr, deployKeyID) {
		t.Errorf("a key called by its ID: stdout %q, stderr %q", stdout, stderr)
	}

	// On the command line, where a time, a source, an address or the
	// name of a file belongs.
	for option, args := range map[string][]string{
		"--since":              {"--since", plantedToken, good},
		"--until":              {"--until", plantedToken, good},
		"--own":                {"--own", plantedToken, good},
		"--log":                {"--log", plantedToken},
		"the source of --log":  {"--log", plantedToken + "=" + good},
		"the file of --log":    {"--log", "aws=" + plantedToken},
		"--covers":             {"--covers", "aws=" + plantedToken + "/" + keyUseUntil, good},
		"the source of covers": {"--covers", plantedToken + "=" + keyUseStart + "/" + keyUseUntil, good},
		"--keys":               {"--keys", plantedToken, good},
		"a record":             {plantedToken},
	} {
		stdout, stderr := mustRun(t, 2, append([]string{"keyuse", "--since", keyUseSince, "--until", keyUseUntil}, args...)...)
		if stdout != "" || !strings.HasPrefix(stderr, "mad-act: ") || strings.Contains(stderr, plantedToken) {
			t.Errorf("a token given as %s: stdout %q, stderr %q", option, stdout, stderr)
		}
	}
}

// A value that stands behind a name that says it is a secret, a long
// number in hexadecimal that nothing says is a digest, and a key with
// little variety in it: a record that holds one is refused, whichever
// text of an event holds it, and so is a key of the list that names
// its account with one. A log that holds one is read, and the report
// holds none of it.
func TestKeyUseRefusesWhatTheRecordDoesNotKeep(t *testing.T) {
	digest := strings.Repeat("0f", 16)
	documented := "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
	plain := "k3j9x2m7q1w8" + "e5r4t6y0u2i9o3p5a7s1"
	forms := map[string]string{
		"a password behind a colon":         "dana password: " + plantedPassword,
		"a password in JSON":                `{"user":"dana","password":"` + plantedPassword + `"}`,
		"the key of a storage account":      "AccountKey=" + plantedPassword,
		"a password as an option":           "deploy --password " + plantedPassword,
		"a bare digest":                     "dana " + digest,
		"a key with little variety":         "dana " + documented,
		"a key in small letters and digits": "dana " + plain,
	}
	hidden := []string{plantedPassword, "pass-7391", digest, documented[20:], plain[10:]}
	good := recordOf(t, usual()...)
	first, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	for what, text := range forms {
		for _, field := range []string{"action", "account", "resource", "user_agent"} {
			event := map[string]any{"at": "2026-01-12T10:31:07Z", "source": "aws", "action": "s3:GetObject", "account": ciUser, "ip": ciThief, "resource": "bucket acme-builds"}
			event[field] = text
			if field == "action" {
				event[field] = "s3:GetObject " + text
			}
			line, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			record := fileOf(t, "activity.jsonl", string(first)+string(line)+"\n")
			stdout, stderr := keyUse(t, 2, append(covers(activity.AWS), "--keys", keysOf(t, twoKeys...), record)...)
			if stdout != "" || !says(stderr, record+": line 4 is not an event of an activity record: its "+field+" holds something shaped like a secret or an access token") {
				t.Errorf("%s in the %s of an event: stdout %q, stderr %q", what, field, stdout, stderr)
			}
			holds(t, "stderr for "+what+" in the "+field, stderr, hidden...)
		}

		// As the account an exposed key signs in as.
		list := fileOf(t, "exposed-keys.json", `[{"name": "AWS_BACKUP_KEY", "source": "aws", "key_id": "`+backupKeyID+`"}, {"name": "OPS_LOGIN", "source": "aws", "account": `+strconv.Quote(text)+`}]`)
		stdout, stderr := keyUse(t, 2, append(covers(activity.AWS), "--keys", list, good)...)
		if stdout != "" || !says(stderr, list+": exposed key 2 of the list") {
			t.Errorf("%s as the account of a key: stdout %q, stderr %q", what, stdout, stderr)
		}
		holds(t, "stderr for "+what+" as the account of a key", stderr, hidden...)

		// In a log: in the name a request gives and in the program that
		// made it, which are read.
		log := fileOf(t, "cloudtrail.json", `{"Records": [
			{"eventTime": "2026-01-12T10:35:02Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "sourceIPAddress": "`+ciThief+`",
			 "eventID": "made-up-new-key", "userAgent": `+strconv.Quote("curl/8.4.0 "+text)+`,
			 "userIdentity": {"arn": "`+ciUser+`", "accessKeyId": "`+deployKeyID+`"},
			 "requestParameters": {"userName": `+strconv.Quote(text)+`}}]}`)
		args := append(covers(activity.AWS), "--keys", keysOf(t, twoKeys...), "--log", "aws="+log, good)
		report := keyUsed(t, 1, args...)
		if got := report.states(); got != "AWS_DEPLOY_KEY=UNFAMILIAR AWS_BACKUP_KEY=NOT USED" || len(report.Activity.Lines) != 1 || report.Activity.Lines[0].Spread != "new key" {
			t.Errorf("%s in a log: the keys are %s, and the lines %+v", what, got, report.Activity.Lines)
		}
		out, stderr := keyUse(t, 1, args...)
		asJSON, _ := keyUse(t, 1, append([]string{"--json"}, args...)...)
		for where, printed := range map[string]string{"the report": out, "the report as JSON": asJSON, "stderr": stderr} {
			holds(t, where+" for "+what+" in a log", printed, hidden...)
		}
	}
}

// What a log holds besides names is left behind by its reader, and what
// is shaped like a secret in a name is taken out: a log with a token in
// it is read, and the report holds none of it.
func TestKeyUseLeavesTheSecretsOfALogBehind(t *testing.T) {
	log := fileOf(t, "cloudtrail.json", `{"Records": [
		{"eventTime": "2026-01-12T10:35:02Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "sourceIPAddress": "`+ciThief+`",
		 "eventID": "made-up-new-key", "userAgent": "curl/8.4.0 Authorization: Bearer `+plantedPassword+`",
		 "userIdentity": {"arn": "`+ciUser+`", "accessKeyId": "`+deployKeyID+`"},
		 "requestParameters": {"userName": "ci-deploy", "password": "`+plantedPassword+`"},
		 "responseElements": {"accessKey": {"accessKeyId": "`+backupKeyID+`", "secretAccessKey": "`+plantedSecret+`"}, "sessionToken": "`+plantedToken+`"}}]}`)
	args := append(covers(activity.AWS), "--keys", keysOf(t, twoKeys...), "--log", "aws="+log, recordOf(t, usual()...))
	report := keyUsed(t, 1, args...)
	if got := report.states(); got != "AWS_DEPLOY_KEY=UNFAMILIAR AWS_BACKUP_KEY=NOT USED" || fmt.Sprint(report.Keys[0].Spread) != "map[new key:1]" {
		t.Errorf("the keys are %s, and may have spread %v", got, report.Keys[0].Spread)
	}
	text, stderr := keyUse(t, 1, args...)
	asJSON, _ := keyUse(t, 1, append([]string{"--json"}, args...)...)
	for what, out := range map[string]string{"the report": text, "the report as JSON": asJSON, "stderr": stderr} {
		holds(t, what, out, plantedToken, plantedSecret, plantedPassword, deployKeyID, backupKeyID, "Bearer", "curl")
	}
}

// A record written by hand can hold a value behind the name of a field,
// with more after the word that says a secret comes next, or behind an
// "@". The record keeps such a text, and the report prints none of the
// values, in whichever text they stand; the account that is an address
// is printed whole.
func TestKeyUseLeavesOutWhatAFieldOrAnAtAnnounces(t *testing.T) {
	const robot = "deploy-key@acme-prod.iam.gserviceaccount.com"
	events := usual()
	for i, text := range []string{
		"secretBinary " + plantedPassword, "clientSecretBase64 " + plantedPassword, "apiTokenV2 " + plantedPassword,
		"accessTokenExpiresAt " + plantedPassword, "apiToken@" + plantedPassword, "password@" + plantedPassword,
	} {
		when := fmt.Sprintf("2026-01-12T10:3%d:00Z", i)
		inAction, inAccount, inResource := used(when, "s3:GetObject "+text, ciThief, false), used(when, "s3:GetObject", ciThief, false), used(when, "s3:GetObject", ciThief, false)
		inAccount.Account += " " + text
		inAccount.ID += "-account"
		inResource.Resource = "bucket acme-builds, " + text
		inResource.ID += "-resource"
		events = append(events, inAction, inAccount, inResource)
	}
	events = append(events,
		activity.Event{At: at("2026-01-05T09:10:10Z"), Source: activity.GCP, Action: "storage.objects.get", Account: robot, IP: ciMachine,
			Resource: "projects/_/buckets/acme-builds", ID: "made-up-robot-before"},
		activity.Event{At: at("2026-01-12T10:40:00Z"), Source: activity.GCP, Action: "storage.objects.get", Account: robot, IP: ciThief,
			Resource: "projects/-/serviceAccounts/" + robot, ID: "made-up-robot"})
	args := append(covers(activity.AWS, activity.GCP), "--keys", keysOf(t, twoKeys...), recordOf(t, events...))

	report := keyUsed(t, 1, args...)
	if got := report.states(); got != "AWS_DEPLOY_KEY=UNFAMILIAR AWS_BACKUP_KEY=NOT USED" || len(report.Activity.Lines) != 19 || report.Keys[0].Listed != 18 {
		t.Errorf("the keys are %s, with %d lines and %d of the first key", got, len(report.Activity.Lines), report.Keys[0].Listed)
	}
	text, stderr := keyUse(t, 1, args...)
	asJSON, _ := keyUse(t, 1, append([]string{"--json"}, args...)...)
	for what, out := range map[string]string{"the report": text, "the report as JSON": asJSON, "stderr": stderr} {
		holds(t, what, out, plantedPassword, "pass-7391", deployKeyID)
	}
	tells(t, "the report", text,
		"s3:GetObject [removed] on account 123456789012 by "+ciUser+" from "+ciThief,
		"by "+ciUser+" secretBinary [removed] from "+ciThief,
		"by "+ciUser+" clientSecretBase64 [removed] from "+ciThief,
		"by "+ciUser+" apiTokenV2 [removed] from "+ciThief,
		"by "+ciUser+" accessTokenExpiresAt [removed] from "+ciThief,
		"by "+ciUser+" apiToken [removed] from "+ciThief,
		"by "+ciUser+" password [removed] from "+ciThief,
		"s3:GetObject on a secret or key of bucket acme-builds (name left out) by "+ciUser+" from "+ciThief,
		"storage.objects.get on projects/-/serviceAccounts/"+robot+" by "+robot+" from "+ciThief,
	)
}

func TestKeyUseArguments(t *testing.T) {
	good := recordOf(t, usual()...)
	oneName := keysOf(t, twoKeys[0], keyuse.Key{Name: twoKeys[0].Name, Source: activity.AWS, KeyID: backupKeyID})
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{good}, "keyuse needs the time the incident began"},
		{[]string{"--since", keyUseSince, good}, "keyuse needs the end of the time to check"},
		{[]string{"--since", "yesterday", "--until", keyUseUntil, good}, "--since takes a day, such as 2026-01-12, or a moment"},
		{[]string{"--since", keyUseSince, "--until", "12/01/2026", good}, "--until takes a day, such as 2026-01-12, or a moment"},
		{[]string{"--since", keyUseUntil, "--until", keyUseSince, good}, "the end of the time to check is not after the time the incident began"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil}, "keyuse needs something to read"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "no-such-record.jsonl"}, "the record cannot be opened: no such file or directory"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, good, "no-such-record.jsonl"}, "the record number 2 cannot be opened"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--keys", "no-such-list.json", good}, "the file given with --keys cannot be opened"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--log", "npm=" + good}, "--log is not written SOURCE=FILE with one of the sources github, aws, gcp, azure"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--log", "trap=" + good}, "--log is not written SOURCE=FILE"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--log", "aws=" + good, "--log", "aws"}, "--log number 2 is not written SOURCE=FILE"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--log", "aws=no-such-log.json"}, "the file of --log cannot be opened: no such file or directory"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--covers", "aws=2026-01-01/2026-01-12", good}, "--covers is not written SOURCE=FROM/TO with one of the sources github, aws, gcp, azure and two moments"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--covers", "aws=" + keyUseStart, good}, "--covers is not written SOURCE=FROM/TO"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--covers", "trap=" + keyUseStart + "/" + keyUseUntil, good}, "--covers is not written SOURCE=FROM/TO"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--covers", "aws=" + keyUseUntil + "/" + keyUseStart, good}, "--covers: the time it covers does not end after it begins"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--own", "the office", good}, "--own is not an IP address or a range of them"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--own", ciOffice, "--own", "198.51.100.0/33", good}, "--own number 2 is not an IP address or a range of them"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--keys", good, good}, "the list of exposed keys is not a list"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, keyUseKeys}, "line 1 is not an event of an activity record"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--keys", oneName, good}, "exposed keys 1 and 2 have one name"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--log", "aws=" + fileOf(t, "cloudtrail.txt", "not a log")}, "the log is not JSON the tool can read"},
		{[]string{"--since", keyUseSince, "--until", keyUseUntil, "--live", good}, "flag provided but not defined: -live"},
	} {
		stdout, stderr := mustRun(t, 2, append([]string{"keyuse"}, c.args...)...)
		if stdout != "" || !says(stderr, c.want) {
			t.Errorf("keyuse %v: stdout %q, stderr %q, want %q", c.args, stdout, stderr, c.want)
		}
	}

	// A day is its first second for the start and its last for the end,
	// and options may come after the record.
	report := keyUsed(t, 2, good)
	if !report.Since.Equal(at(keyUseSince)) || !report.Until.Equal(at(keyUseUntil)) {
		t.Errorf("checked from %s to %s", report.Since, report.Until)
	}
	out, _ := mustRun(t, 2, "keyuse", good, "--json", "--since", "2026-01-12", "--until", "2026-01-12")
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Since.Equal(at("2026-01-12T00:00:00Z")) || !report.Until.Equal(at("2026-01-12T23:59:59Z")) {
		t.Errorf("a day: checked from %s to %s", report.Since, report.Until)
	}
	out, _ = mustRun(t, 2, "keyuse", good, "--json", "--since", "2026-01-12T10:35:00+01:00", "--until", keyUseUntil)
	if err := json.Unmarshal([]byte(out), &report); err != nil || !report.Since.Equal(at(keyUseSince)) {
		t.Errorf("a time told in another zone: checked from %s (%v)", report.Since, err)
	}

	// The team's own addresses: a use from the office is as usual.
	keys := keysOf(t, twoKeys...)
	office := recordOf(t, append(usual(), used("2026-01-12T11:00:00Z", "s3:PutObject", ciOffice, false))...)
	if got := keyUsed(t, 1, append(covers(activity.AWS), "--keys", keys, office)...).states(); got != "AWS_DEPLOY_KEY=UNFAMILIAR AWS_BACKUP_KEY=NOT USED" {
		t.Errorf("from the office: %s", got)
	}
	for _, own := range []string{ciOffice, "198.51.100.0/24"} {
		if got := keyUsed(t, 0, append(covers(activity.AWS), "--own", own, "--keys", keys, office)...).states(); got != "AWS_DEPLOY_KEY=FAMILIAR AWS_BACKUP_KEY=NOT USED" {
			t.Errorf("from the office, with --own %s: %s", own, got)
		}
	}

	if _, stderr := mustRun(t, 0, "keyuse", "--help"); !says(stderr, "mad-act keyuse [options] --since TIME --until TIME [record ...]") {
		t.Errorf("help:\n%s", stderr)
	}
	if out, _ := mustRun(t, 0, "help"); !says(out, "mad-act keyuse [options] --since TIME --until TIME [record ...]") {
		t.Errorf("the help of mad-act does not name keyuse:\n%s", out)
	}
}

// The command reads files and asks no service for anything: its code
// takes in nothing that could.
func TestKeyUseContactsNobody(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "keyuse.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"errors": true, "flag": true, "fmt": true, "io": true, "net/netip": true, "os": true, "strings": true, "time": true,
		"github.com/balaji87-z/mad-act/internal/activity": true,
		"github.com/balaji87-z/mad-act/internal/keyuse":   true,
		"github.com/balaji87-z/mad-act/internal/report":   true,
		"github.com/balaji87-z/mad-act/internal/timeline": true,
	}
	if len(file.Imports) == 0 {
		t.Fatal("keyuse.go imports nothing: the test shows nothing")
	}
	for _, spec := range file.Imports {
		if path, _ := strconv.Unquote(spec.Path.Value); !allowed[path] {
			t.Errorf("keyuse.go imports %s", path)
		}
	}
}

// logOf writes entries down as an exported log: a list of them, or the
// list under the name the source gives it.
func logOf(t *testing.T, file, under string, entries ...map[string]any) string {
	t.Helper()
	var log any = entries
	if under != "" {
		log = map[string]any{under: entries}
	}
	text, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return fileOf(t, file, string(text))
}

// The made-up build of the four logs below: the account it acts as in
// each, always from its own machine.
const (
	ciBot     = "acme-build-bot"
	ciService = "deploy@acme-prod.iam.gserviceaccount.com"
	ciApp     = "3f2a1b0c-0000-4000-8000-0000000000aa"
)

// An entry of each log, as the source exports it.
func githubEntry(when, id, action, actor string) map[string]any {
	return map[string]any{"@timestamp": when, "_document_id": id, "action": action, "actor": actor, "actor_ip": ciMachine,
		"org": "acme", "repo": "acme/checkout-api", "user_agent": "git/2.43.0"}
}

func trailEntry(when, id, service, name string, denied bool) map[string]any {
	entry := map[string]any{"eventTime": when, "eventID": id, "eventSource": service + ".amazonaws.com", "eventName": name,
		"sourceIPAddress": ciMachine, "recipientAccountId": "123456789012", "userAgent": "aws-cli/2.15.10",
		"userIdentity": map[string]any{"type": "IAMUser", "arn": ciUser, "accessKeyId": deployKeyID}}
	if denied {
		entry["errorCode"] = "AccessDenied"
	}
	return entry
}

func gcpEntry(when, id, service, method string, denied bool) map[string]any {
	status := map[string]any{}
	if denied {
		status["code"] = 7
	}
	return map[string]any{"timestamp": when, "insertId": id, "protoPayload": map[string]any{
		"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": service + ".googleapis.com", "methodName": method,
		"resourceName": "projects/acme-prod", "status": status,
		"authenticationInfo": map[string]any{"principalEmail": ciService},
		"requestMetadata":    map[string]any{"callerIp": ciMachine}}}
}

func azureEntry(when, id, operation, status string) map[string]any {
	return map[string]any{"eventTimestamp": when, "eventDataId": id, "operationName": map[string]any{"value": operation},
		"caller": ciApp, "callerIpAddress": ciMachine, "status": map[string]any{"value": status},
		"resourceId": "/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/prod"}
}

// buildLogs are four made-up exports. In each the build did its usual
// work two days before the incident, and after it began, from the same
// machine: actions of a kind that spreads an attack, some of them
// refused in the words of the log, and actions whose names only read
// like one. apartOfBuildLogs is what must be kept apart of them, in the
// order it happened: the action, its kind, and whether it was refused.
func buildLogs(t *testing.T) (github, aws, gcp, azure string) {
	t.Helper()
	const azureID = "00000000-0000-4000-8000-0000000000"
	github = logOf(t, "github-audit-log.json", "",
		githubEntry("2026-01-10T09:00:00Z", "gh-made-up-b1", "git.clone", ciBot),
		githubEntry("2026-01-12T10:00:00Z", "gh-made-up-b2", "git.push", ciBot),
		// GitHub's logins are the same in capitals and small letters.
		githubEntry("2026-01-12T10:01:00Z", "gh-made-up-b3", "packages.package_version_published", "Acme-Build-Bot"),
		githubEntry("2026-01-12T10:20:00Z", "gh-made-up-b4", "git.fetch", ciBot),
		githubEntry("2026-01-12T10:21:00Z", "gh-made-up-b5", "packages.package_version_deleted", ciBot),
		githubEntry("2026-01-12T10:22:00Z", "gh-made-up-b6", "org.remove_member", ciBot))
	aws = logOf(t, "aws-cloudtrail.json", "Records",
		trailEntry("2026-01-10T09:00:10Z", "made-up-trail-1", "sts", "GetCallerIdentity", false),
		trailEntry("2026-01-12T10:02:00Z", "made-up-trail-2", "iam", "CreateAccessKey", true),
		trailEntry("2026-01-12T10:03:00Z", "made-up-trail-3", "ecr", "PutImage", false),
		trailEntry("2026-01-12T10:04:00Z", "made-up-trail-4", "lambda", "UpdateFunctionCode20150331v2", false),
		trailEntry("2026-01-12T10:23:00Z", "made-up-trail-5", "iam", "DeleteAccessKey", false),
		// A key that encrypts, which opens no account.
		trailEntry("2026-01-12T10:24:00Z", "made-up-trail-6", "kms", "CreateKey", false),
		trailEntry("2026-01-12T10:25:00Z", "made-up-trail-7", "lambda", "UpdateFunctionConfiguration20150331v2", false),
		// The operation of one service under the name of another.
		trailEntry("2026-01-12T10:26:00Z", "made-up-trail-8", "sso", "CreateAccessKey", true))
	gcp = logOf(t, "gcp-audit-log.json", "entries",
		gcpEntry("2026-01-10T09:00:20Z", "made-up-gcp-1", "storage", "storage.objects.get", false),
		gcpEntry("2026-01-12T10:05:00Z", "made-up-gcp-2", "iam", "google.iam.admin.v1.CreateServiceAccountKey", true),
		gcpEntry("2026-01-12T10:06:00Z", "made-up-gcp-3", "cloudresourcemanager", "SetIamPolicy", false),
		gcpEntry("2026-01-12T10:07:00Z", "made-up-gcp-4", "artifactregistry", "Docker-PutManifest", false),
		gcpEntry("2026-01-12T10:27:00Z", "made-up-gcp-5", "cloudresourcemanager", "GetIamPolicy", false),
		gcpEntry("2026-01-12T10:28:00Z", "made-up-gcp-6", "iam", "google.iam.admin.v1.DeleteServiceAccountKey", false),
		// The same operation under the name of another service.
		gcpEntry("2026-01-12T10:29:00Z", "made-up-gcp-7", "storage", "SetIamPolicy", false))
	azure = logOf(t, "azure-activity-log.json", "value",
		azureEntry("2026-01-10T09:00:30Z", azureID+"a1", "Microsoft.Web/sites/read", "Succeeded"),
		// Azure writes one operation in capitals in one log and in small
		// letters in another.
		azureEntry("2026-01-12T10:08:00Z", azureID+"a2", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "Failed"),
		azureEntry("2026-01-12T10:09:00Z", azureID+"a3", "Microsoft.Web/sites/publish/action", "Succeeded"),
		azureEntry("2026-01-12T10:30:00Z", azureID+"a4", "Microsoft.Web/sites/publishxml/action", "Succeeded"),
		azureEntry("2026-01-12T10:31:00Z", azureID+"a5", "Microsoft.Authorization/roleAssignments/delete", "Succeeded"),
		azureEntry("2026-01-12T10:32:00Z", azureID+"a6", "Microsoft.Storage/storageAccounts/listKeys/action", "Failed"))
	return github, aws, gcp, azure
}

var apartOfBuildLogs = []string{
	"git.push: code push",
	"packages.package_version_published: package release",
	"iam:CreateAccessKey: new key, refused",
	"ecr:PutImage: package release",
	"lambda:UpdateFunctionCode20150331v2: code push",
	"google.iam.admin.v1.CreateServiceAccountKey: new key, refused",
	"cloudresourcemanager:SetIamPolicy: new member",
	"artifactregistry:Docker-PutManifest: package release",
	"MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE: new member, refused",
	"Microsoft.Web/sites/publish/action: code push",
}

// apart says what a report keeps apart from its timeline, an action a
// line: "iam:CreateAccessKey: new key, refused".
func (r keyUseJSON) apart() []string {
	out := []string{}
	for _, action := range r.Activity.Unlisted {
		text := action.Action + ": " + action.Spread
		if action.Refused {
			text += ", refused"
		}
		if action.IP != ciMachine || action.NotListed != "as before" {
			text += " (from " + action.IP + ", " + action.NotListed + ")"
		}
		out = append(out, text)
	}
	return out
}

// Previously excluded actions, refused operations and names that only
// read like an operation, from logs as they are exported. Everything in
// the four logs was done by the build from its own machine, so nothing
// stands out, no key is said to be used by someone else and the exit
// status is 0. The actions of a kind that spreads an attack are kept
// apart, each with its kind and with the refusal as its log tells it;
// the actions whose names only read like one are printed nowhere.
func TestKeyUseLooksThroughExportedLogsForWhatDoesNotStandOut(t *testing.T) {
	github, aws, gcp, azure := buildLogs(t)
	logs := append(covers(activity.GitHub, activity.AWS, activity.GCP, activity.Azure),
		"--log", "github="+github, "--log", "aws="+aws, "--log", "gcp="+gcp, "--log", "azure="+azure)

	report := keyUsed(t, 0, logs...)
	if got := report.apart(); fmt.Sprint(got) != fmt.Sprint(apartOfBuildLogs) {
		t.Errorf("apart from the timeline:\n%s\nexpected\n%s", strings.Join(got, "\n"), strings.Join(apartOfBuildLogs, "\n"))
	}
	if report.Activity.State != "AS BEFORE" || len(report.Activity.Lines) != 0 || report.Activity.WithKey != 0 {
		t.Errorf("the timeline is %s with %d lines", report.Activity.State, len(report.Activity.Lines))
	}
	for _, source := range report.Activity.Sources {
		if source.State != "AS BEFORE" {
			t.Errorf("%s is %s", source.Source, source.State)
		}
	}

	text, stderr := keyUse(t, 0, logs...)
	asJSON, _ := keyUse(t, 0, append([]string{"--json"}, logs...)...)
	tells(t, "the report", text,
		"No suspicious activity from 2026-01-12 at 09:35 UTC to 2026-01-12 at 18:00 UTC",
		"Apart from the timeline: 10 actions of a kind that spreads an attack were done as before, and are listed at the end: 2 new keys, 2 new members, 3 code pushes and 3 package releases. 3 of them were refused.",
		"10:01:00 github packages.package_version_published on acme/checkout-api by Acme-Build-Bot from "+ciMachine+" package release; as before",
		"10:02:00 aws iam:CreateAccessKey on account 123456789012 (REFUSED) by "+ciUser+" from "+ciMachine+" tried, and refused: new key; as before",
		"10:05:00 gcp google.iam.admin.v1.CreateServiceAccountKey on projects/acme-prod (REFUSED) by "+ciService+" from "+ciMachine+" tried, and refused: new key; as before",
		"10:08:00 azure MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE on /subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/prod (REFUSED) by "+ciApp+" from "+ciMachine+" tried, and refused: new member; as before")
	for what, out := range map[string]string{"the report": text, "the report as JSON": asJSON} {
		holds(t, what, out,
			// The names that only read like an operation of the list.
			"git.fetch", "package_version_deleted", "remove_member", "DeleteAccessKey", "kms:CreateKey", "UpdateFunctionConfiguration", "sso:",
			"GetIamPolicy", "DeleteServiceAccountKey", "storage:SetIamPolicy", "publishxml", "roleAssignments/delete", "listKeys",
			// Nothing here is said to be a thief's.
			"MAY HAVE SPREAD", "UNFAMILIAR", "TRIED", "stands out", deployKeyID, "AKIA", "key_id", "user_agent")
	}
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}

	// With the list of exposed keys the answer for each key is the one
	// it was: the key of the cloud account was used as before. What it
	// did that is kept apart is said beside each action, and is no
	// finding about the key.
	withKeys := keyUsed(t, 0, append(logs, "--keys", keysOf(t, twoKeys...))...)
	if got := withKeys.states(); got != "AWS_DEPLOY_KEY=FAMILIAR AWS_BACKUP_KEY=NOT USED" {
		t.Errorf("the keys are %s", got)
	}
	if deploy := withKeys.Keys[0]; deploy.Uses != 7 || deploy.AsBefore != 7 || deploy.Listed != 0 || len(deploy.Unfamiliar) != 0 || len(deploy.Spread) != 0 || len(deploy.Tried) != 0 {
		t.Errorf("AWS_DEPLOY_KEY: %+v", deploy)
	}
	if got := withKeys.apart(); fmt.Sprint(got) != fmt.Sprint(apartOfBuildLogs) {
		t.Errorf("with the keys, apart from the timeline:\n%s", strings.Join(got, "\n"))
	}
	byDeployKey := map[string]bool{"iam:CreateAccessKey": true, "ecr:PutImage": true, "lambda:UpdateFunctionCode20150331v2": true}
	for _, action := range withKeys.Activity.Unlisted {
		want := "[]"
		if byDeployKey[action.Action] {
			want = "[AWS_DEPLOY_KEY]"
		}
		if fmt.Sprint(action.Keys) != want {
			t.Errorf("%s was done with %v, expected %s", action.Action, action.Keys, want)
		}
	}

	// The same logs, read as the logs of an incident that began before
	// the build's usual work: nothing earlier to compare with, so the
	// same actions are kept apart for that, and nothing is said to be as
	// before.
	early, _ := mustRun(t, 2, append([]string{"keyuse", "--json", "--since", "2026-01-09T00:00:00Z", "--until", keyUseUntil}, logs...)...)
	var open keyUseJSON
	if err := json.Unmarshal([]byte(early), &open); err != nil {
		t.Fatal(err)
	}
	if len(open.Activity.Unlisted) != len(apartOfBuildLogs) || open.Activity.State != "UNKNOWN" || len(open.Activity.Lines) != 0 {
		t.Fatalf("with nothing earlier: %s, %d lines, apart %v", open.Activity.State, len(open.Activity.Lines), open.apart())
	}
	for i, action := range open.Activity.Unlisted {
		if action.NotListed != "nothing earlier to compare with" || !strings.HasPrefix(apartOfBuildLogs[i], action.Action+": "+action.Spread) {
			t.Errorf("with nothing earlier, action %d apart is %+v", i+1, action)
		}
	}
}

// Duplicate events. Exports of one log overlap, and a log is given
// beside a record that was made of it: an entry is one action however
// often it is given, in the timeline and apart from it, and the report
// is the same to the letter. Two entries of their own that say the same
// are two actions.
func TestKeyUseKeepsAnActionApartOnceHoweverOftenItIsGiven(t *testing.T) {
	github, aws, gcp, azure := buildLogs(t)
	given := []string{"--log", "github=" + github, "--log", "aws=" + aws, "--log", "gcp=" + gcp, "--log", "azure=" + azure}
	logs := append(covers(activity.GitHub, activity.AWS, activity.GCP, activity.Azure), given...)
	text, _ := keyUse(t, 0, logs...)
	asJSON, _ := keyUse(t, 0, append([]string{"--json"}, logs...)...)

	// Every log twice, and in another order.
	twice := append(append([]string(nil), logs...), "--log", "azure="+azure, "--log", "gcp="+gcp, "--log", "aws="+aws, "--log", "github="+github)
	if got, stderr := keyUse(t, 0, twice...); got != text || stderr != "" {
		t.Errorf("every log given twice gives another report (stderr %q):\n%s", stderr, got)
	}
	if got, _ := keyUse(t, 0, append([]string{"--json"}, twice...)...); got != asJSON {
		t.Errorf("every log given twice gives another report as JSON:\n%s", got)
	}

	// A record made of the logs, beside the logs.
	var events []activity.Event
	for source, path := range map[string]string{activity.GitHub: github, activity.AWS: aws, activity.GCP: gcp, activity.Azure: azure} {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := activity.From(source, file)
		file.Close()
		if err != nil || len(batch.Unread) != 0 {
			t.Fatalf("%s: %v, %d entries not read", source, err, len(batch.Unread))
		}
		events = append(events, batch.Events...)
	}
	record := recordOf(t, events...)
	if got, _ := keyUse(t, 0, append(append([]string(nil), logs...), record, record)...); got != text {
		t.Errorf("the logs beside a record made of them give another report:\n%s", got)
	}
	// The record alone says the same of what is kept apart.
	alone := keyUsed(t, 0, append(covers(activity.GitHub, activity.AWS, activity.GCP, activity.Azure), record)...)
	if got := alone.apart(); fmt.Sprint(got) != fmt.Sprint(apartOfBuildLogs) {
		t.Errorf("the record alone, apart from the timeline:\n%s", strings.Join(got, "\n"))
	}

	// A second export of the cloud account's log that overlaps the
	// first: it holds two entries of the first again and two of its own,
	// one of which says the same as an entry of the first.
	second := logOf(t, "aws-cloudtrail-later.json", "Records",
		trailEntry("2026-01-12T10:03:00Z", "made-up-trail-3", "ecr", "PutImage", false),
		trailEntry("2026-01-12T10:04:00Z", "made-up-trail-4", "lambda", "UpdateFunctionCode20150331v2", false),
		trailEntry("2026-01-12T10:04:00Z", "made-up-trail-9", "lambda", "UpdateFunctionCode20150331v2", false),
		trailEntry("2026-01-12T11:00:00Z", "made-up-trail-10", "iam", "CreateUser", false))
	overlap := keyUsed(t, 0, append(append([]string(nil), logs...), "--log", "aws="+second)...)
	want := append(append(append([]string(nil), apartOfBuildLogs[:5]...), "lambda:UpdateFunctionCode20150331v2: code push"), apartOfBuildLogs[5:]...)
	want = append(want, "iam:CreateUser: new member")
	if got := overlap.apart(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("two exports that overlap, apart from the timeline:\n%s\nexpected\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if overlap.Activity.State != "AS BEFORE" || len(overlap.Activity.Lines) != 0 {
		t.Errorf("two exports that overlap: %s, %d lines", overlap.Activity.State, len(overlap.Activity.Lines))
	}
	later, _ := keyUse(t, 0, append(append([]string(nil), logs...), "--log", "aws="+second, "--log", "aws="+second)...)
	tells(t, "the report of two exports that overlap", later,
		"Apart from the timeline: 12 actions of a kind that spreads an attack were done as before, and are listed at the end: 2 new keys, 3 new members, 4 code pushes and 3 package releases. 3 of them were refused.",
		"10:03:00 aws ecr:PutImage on account 123456789012 by "+ciUser+" from "+ciMachine+" package release; as before",
		"10:04:00 aws lambda:UpdateFunctionCode20150331v2 on account 123456789012 (2 times, until 10:04:00) by "+ciUser)

	// The made-up record of testdata/timeline beside the build's logs,
	// each given twice: the 20 lines of its timeline, and what was kept
	// apart of each, once.
	whole := keyUsed(t, 1, append(append(append([]string(nil), logs...), given...), "--keys", keyUseKeys, keyUseRecord, keyUseRecord)...)
	if got := whole.apart(); len(whole.Activity.Lines) != 20 || len(got) != 11 || got[0] != "git.push: code push" {
		t.Errorf("the made-up record beside the logs: %d lines, apart\n%s", len(whole.Activity.Lines), strings.Join(got, "\n"))
	}
}

// followed says what a report follows, an account a line: "aws user
// ci-deploy, made by iam:CreateAccessKey (apart), 1 before, acted
// afterwards: s3:PutObject [AWS_DEPLOY_KEY]; s3:GetObject (line) []".
func (r keyUseJSON) followed() []string {
	out := []string{}
	for _, f := range r.Activity.Followed {
		var by, actions []string
		for _, making := range f.By {
			by = append(by, making.Action+map[bool]string{true: " (line)", false: " (apart)"}[making.Listed])
		}
		for _, action := range f.Actions {
			text := action.Action
			if action.Refused {
				text += " (refused)"
			}
			if action.Listed {
				text += " (line)"
			}
			actions = append(actions, text+" "+fmt.Sprint(action.Keys))
		}
		out = append(out, fmt.Sprintf("%s %s, made by %s, %d before, %s: %s", f.Source, f.Account, strings.Join(by, " + "), f.Before, f.Trail, strings.Join(actions, "; ")))
	}
	return out
}

// followLogs are two made-up exports, of GitHub and of AWS. The build
// works as usual two days before the incident. After it began, the
// build's token adds a member from the thief's address, who then clones
// and pushes; and from the build's own machine its key of the cloud
// account makes a second key for the build's user, a user and, refused,
// a role. With named unset, the entries that make something say nothing
// of whom they made it for.
func followLogs(t *testing.T, named bool) (github, aws string) {
	t.Helper()
	newKeyID := "AKIA" + "IZ3MADEUPEXAMPLE"
	from := func(entry map[string]any, ip string) map[string]any {
		entry["actor_ip"] = ip
		return entry
	}
	added := map[string]any{"@timestamp": "2026-01-12T10:40:00Z", "_document_id": "gh-made-up-f2", "action": "org.add_member", "actor": ciBot,
		"actor_ip": ciThief, "org": "acme"}
	if named {
		added["user"] = "new-helper-9"
	}
	github = logOf(t, "github-audit-log.json", "",
		githubEntry("2026-01-10T09:00:00Z", "gh-made-up-f1", "git.clone", ciBot),
		added,
		from(githubEntry("2026-01-12T10:46:10Z", "gh-made-up-f3", "git.clone", "new-helper-9"), ciThief),
		// GitHub's logins are the same in capitals and small letters.
		from(githubEntry("2026-01-12T11:15:30Z", "gh-made-up-f4", "git.push", "New-Helper-9"), ciThief))

	asked := func(entry map[string]any, field, name string) map[string]any {
		if named {
			entry["requestParameters"] = map[string]any{field: name}
		}
		return entry
	}
	key := asked(trailEntry("2026-01-12T10:35:00Z", "made-up-f2", "iam", "CreateAccessKey", false), "userName", "ci-deploy")
	// The answer of AWS holds the new key. It is never read.
	key["responseElements"] = map[string]any{"accessKey": map[string]any{"userName": "ci-deploy", "accessKeyId": newKeyID, "secretAccessKey": plantedSecret}}
	withNewKey := trailEntry("2026-01-12T10:37:00Z", "made-up-f4", "s3", "GetObject", false)
	withNewKey["userIdentity"].(map[string]any)["accessKeyId"] = newKeyID
	aws = logOf(t, "aws-cloudtrail.json", "Records",
		trailEntry("2026-01-10T09:00:00Z", "made-up-f1", "sts", "GetCallerIdentity", false),
		key,
		trailEntry("2026-01-12T10:36:00Z", "made-up-f3", "s3", "PutObject", false),
		withNewKey,
		asked(trailEntry("2026-01-12T10:38:00Z", "made-up-f5", "iam", "CreateUser", false), "userName", "ops-helper"),
		asked(trailEntry("2026-01-12T10:39:00Z", "made-up-f6", "iam", "CreateRole", true), "roleName", "deploy-admin"))
	return github, aws
}

// What a new key or a new member did afterwards, from logs as they are
// exported: the account that each making action names is followed, each
// later action says whether it is in the timeline and which exposed key
// it was done with, and a making that was refused is not followed. The
// answers for the keys, the timeline and the exit status are what they
// are when the logs name no account.
func TestKeyUseFollowsANewKeyOrMember(t *testing.T) {
	github, aws := followLogs(t, true)
	logs := append(covers(activity.GitHub, activity.AWS), "--log", "github="+github, "--log", "aws="+aws, "--keys", keysOf(t, twoKeys...))

	report := keyUsed(t, 1, logs...)
	want := []string{
		"aws user ci-deploy, made by iam:CreateAccessKey (apart), 1 before, acted afterwards: s3:PutObject [AWS_DEPLOY_KEY]; s3:GetObject []; iam:CreateUser [AWS_DEPLOY_KEY]; iam:CreateRole (refused) [AWS_DEPLOY_KEY]",
		"aws user ops-helper, made by iam:CreateUser (apart), 0 before, nothing afterwards in the record: ",
		"github new-helper-9, made by org.add_member (line), 0 before, acted afterwards: git.clone (line) []; git.push (line) []",
	}
	if got := report.followed(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("followed:\n%s\nexpected\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := report.states(); got != "AWS_DEPLOY_KEY=FAMILIAR AWS_BACKUP_KEY=NOT USED" || report.Activity.State != "SUSPICIOUS" || len(report.Activity.Lines) != 3 {
		t.Errorf("the keys are %s, the timeline %s with %d lines", got, report.Activity.State, len(report.Activity.Lines))
	}

	text, stderr := keyUse(t, 1, logs...)
	asJSON, _ := keyUse(t, 1, append([]string{"--json"}, logs...)...)
	tells(t, "the report", text,
		"New keys and members: 3 accounts were added or given a key since the incident began, and the record shows 6 actions by them afterwards, listed at the end.",
		"What a new key or a new member did afterwards",
		"user ci-deploy (aws) Given a key by iam:CreateAccessKey on 2026-01-12 at 10:35:00 UTC, done by "+ciUser+" from "+ciMachine+". That action does not stand out, and is not in the timeline. The record shows 1 action by this account before that, so it was there already, and 4 actions from then on, none of them in the timeline.",
		"10:36:00 aws s3:PutObject on account 123456789012 by "+ciUser+" from "+ciMachine+" not in the timeline exposed key: AWS_DEPLOY_KEY 10:37:00 aws s3:GetObject on account 123456789012 by "+ciUser+" from "+ciMachine+" not in the timeline none of the exposed keys",
		"10:39:00 aws iam:CreateRole on role deploy-admin (REFUSED) by "+ciUser+" from "+ciMachine+" tried, and refused: new member; not in the timeline exposed key: AWS_DEPLOY_KEY",
		"user ops-helper (aws) Added by iam:CreateUser on 2026-01-12 at 10:38:00 UTC, done by "+ciUser+" from "+ciMachine+". That action does not stand out, and is not in the timeline. The record shows nothing done by this account before that, and nothing from then on.",
		"new-helper-9 (github) Added by org.add_member on 2026-01-12 at 10:40:00 UTC, done by "+ciBot+" from "+ciThief+". That action is in the timeline. The record shows nothing done by this account before that, and 2 actions from then on, all of them in the timeline.",
		"10:46:10 github git.clone on acme/checkout-api by new-helper-9 from "+ciThief+" in the timeline none of the exposed keys 11:15:30 github git.push on acme/checkout-api by New-Helper-9 from "+ciThief+" code push; in the timeline none of the exposed keys")
	for what, out := range map[string]string{"the report": text, "the report as JSON": asJSON} {
		holds(t, what, out, plantedSecret, "IZ3MADEUP", deployKeyID, "AKIA", "key_id", "user_agent", "secretAccessKey", "accessKeyId", "Not followed", "role deploy-admin (aws)")
	}
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}

	// Given twice, and beside a second export that overlaps: followed
	// once.
	twice := keyUsed(t, 1, append(append([]string(nil), logs...), "--log", "github="+github, "--log", "aws="+aws)...)
	if got := twice.followed(); fmt.Sprint(got) != fmt.Sprint(want) || twice.states() != report.states() {
		t.Errorf("with each log given twice, followed:\n%s", strings.Join(got, "\n"))
	}

	// The same logs with nothing that says whom the three actions made
	// something for: nothing is followed, and the keys, the lines, what
	// is kept apart and the exit status are the same.
	github, aws = followLogs(t, false)
	plain := keyUsed(t, 1, append(covers(activity.GitHub, activity.AWS), "--log", "github="+github, "--log", "aws="+aws, "--keys", keysOf(t, twoKeys...))...)
	nameless := []string{
		"aws , made by iam:CreateAccessKey (apart), 0 before, account not named: ",
		"aws , made by iam:CreateUser (apart), 0 before, account not named: ",
		"github , made by org.add_member (line), 0 before, account not named: ",
	}
	if got := plain.followed(); fmt.Sprint(got) != fmt.Sprint(nameless) {
		t.Errorf("without a name, followed:\n%s", strings.Join(got, "\n"))
	}
	if plain.states() != report.states() || plain.Activity.State != report.Activity.State || len(plain.Activity.Lines) != len(report.Activity.Lines) ||
		fmt.Sprint(plain.apart()) != fmt.Sprint(report.apart()) || plain.Activity.WithKey != report.Activity.WithKey {
		t.Errorf("without a name: the keys are %s, the timeline %s with %d lines, apart %v", plain.states(), plain.Activity.State, len(plain.Activity.Lines), plain.apart())
	}
	out, _ := keyUse(t, 1, append(covers(activity.GitHub, activity.AWS), "--log", "github="+github, "--log", "aws="+aws)...)
	tells(t, "the report without a name", out, "New keys and members: 3 actions made a key or added a member since the incident began and went through, and the log names no account that can be followed for any of them")
	holds(t, "the report without a name", out, "What a new key or a new member did afterwards")
}
