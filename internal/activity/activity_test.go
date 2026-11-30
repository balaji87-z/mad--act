package activity

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/trap"
)

var update = flag.Bool("update", false, "rewrite testdata/activity/expected-activity.jsonl from the current output")

const (
	samples  = "../../testdata/activity"
	expected = samples + "/expected-activity.jsonl"
	// planted is in every made-up secret of the sample logs.
	planted = "PLANTED-SECRET"
)

// The sample logs, all made up: what a thief does in the hour after the
// builds of a made-up organisation were robbed.
var sampleLogs = []struct {
	file, source    string
	entries, events int
	holdsPlanted    bool
}{
	{"github-audit-log.json", GitHub, 7, 6, true},
	{"aws-cloudtrail.json", AWS, 8, 8, true},
	{"gcp-audit-log.json", GCP, 4, 3, true},
	{"azure-activity-log.json", Azure, 2, 2, true},
	{"azure-activity-export.jsonl", Azure, 1, 1, true},
}

// sampleKey is the made-up trap key whose use is in trap-hits.jsonl.
var sampleKey = trap.Key{
	Project: "acme/checkout-api",
	Name:    trap.DefaultName,
	Token:   strings.Repeat("ab", 16),
	Address: "https://traps.example.com/hooks/deploy",
}

func sample(t *testing.T, file, source string) Batch {
	t.Helper()
	in, err := os.Open(filepath.Join(samples, file))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	batch, err := From(source, in)
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	return batch
}

func sampleTrap(t *testing.T) []Event {
	t.Helper()
	in, err := os.Open(filepath.Join(samples, "trap-hits.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	hits, err := trap.ReadHits(in)
	if err != nil {
		t.Fatal(err)
	}
	return FromTrap(sampleKey, hits)
}

// everything is the one record the sample logs and the listener's record
// make together.
func everything(t *testing.T) []Event {
	t.Helper()
	events := sampleTrap(t)
	for _, log := range sampleLogs {
		events = append(events, sample(t, log.file, log.source).Events...)
	}
	events = Unique(events)
	Sort(events)
	return events
}

// TestSampleLogsMakeOneRecord compares the record made from the sample
// logs with testdata/activity/expected-activity.jsonl. Run "go test
// ./internal/activity -update" after an intended change, and read the
// difference.
func TestSampleLogsMakeOneRecord(t *testing.T) {
	var got bytes.Buffer
	if err := Write(&got, everything(t)); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(expected, got.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(expected)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Errorf("the record differs from %s; run the tests with -update and read the difference\n%s", expected, got.String())
	}

	// What was written reads back as the same events.
	back, err := Read(bytes.NewReader(want))
	if err != nil {
		t.Fatal(err)
	}
	events := everything(t)
	if len(back) != len(events) {
		t.Fatalf("%d events were written and %d read back", len(events), len(back))
	}
	for i := range back {
		if back[i] != events[i] {
			t.Errorf("event %d read back as %+v, was %+v", i+1, back[i], events[i])
		}
	}
}

// The sample logs hold made-up secrets where real logs hold real ones:
// the session token in the answer to AssumeRole, the address and the
// secret of a webhook, a signature, a new key. None may reach the record,
// the list of entries that were not read, or a message.
func TestNoSecretOfALogReachesTheRecord(t *testing.T) {
	for _, log := range sampleLogs {
		raw, err := os.ReadFile(filepath.Join(samples, log.file))
		if err != nil {
			t.Fatal(err)
		}
		if log.holdsPlanted != bytes.Contains(raw, []byte(planted)) {
			t.Fatalf("%s: holds a planted secret: %v, expected %v", log.file, !log.holdsPlanted, log.holdsPlanted)
		}
		batch := sample(t, log.file, log.source)
		if batch.Entries != log.entries || len(batch.Events) != log.events || len(batch.Unread) != log.entries-log.events {
			t.Errorf("%s: %d entries, %d events, %d not read; expected %d entries and %d events", log.file, batch.Entries, len(batch.Events), len(batch.Unread), log.entries, log.events)
		}
		var out bytes.Buffer
		if err := Write(&out, batch.Events); err != nil {
			t.Fatalf("%s: %v", log.file, err)
		}
		fmt.Fprintf(&out, "%+v %+v", batch.Events, batch.Unread)
		if strings.Contains(out.String(), planted) {
			t.Errorf("%s: a planted secret got through:\n%s", log.file, out.String())
		}
	}
}

// One event of each source, field by field.
func TestEachSourceFillsTheSameFields(t *testing.T) {
	at := func(s string) time.Time {
		moment, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return moment
	}
	for _, c := range []struct {
		file, source string
		index        int
		want         Event
	}{
		{"github-audit-log.json", GitHub, 1, Event{
			At: at("2026-01-12T10:31:40Z"), Source: GitHub, Action: "git.clone", Account: "acme-build-bot", IP: "203.0.113.66",
			Resource: "acme/checkout-api", ID: "gh-made-up-0002", KeyID: "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=", Agent: "git/2.39.2",
		}},
		// GitHub gives no address here, and the action is on a person.
		{"github-audit-log.json", GitHub, 5, Event{
			At: at("2026-01-12T10:40:00Z"), Source: GitHub, Action: "org.add_member", Account: "acme-build-bot",
			Resource: "acme, user new-helper-9", ID: "gh-made-up-0006", KeyID: "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=",
		}},
		{"aws-cloudtrail.json", AWS, 1, Event{
			At: at("2026-01-12T10:31:07Z"), Source: AWS, Action: "sts:GetCallerIdentity", Account: "arn:aws:iam::123456789012:user/ci-deploy", IP: "203.0.113.66",
			Resource: "account 123456789012", ID: "00000000-0000-4000-8000-000000000002", KeyID: "AKIAIOSFODNN7EXAMPLE", Agent: "TruffleHog",
		}},
		{"aws-cloudtrail.json", AWS, 2, Event{
			At: at("2026-01-12T10:31:30Z"), Source: AWS, Action: "iam:ListUsers", Account: "arn:aws:iam::123456789012:user/ci-deploy", IP: "203.0.113.66",
			Resource: "account 123456789012", ID: "00000000-0000-4000-8000-000000000003", KeyID: "AKIAIOSFODNN7EXAMPLE",
			Agent: "aws-sdk-go-v2/1.24.0 os/linux lang/go#1.21.5", Refused: true,
		}},
		// The name of the secret that was read, never what it holds.
		{"aws-cloudtrail.json", AWS, 3, Event{
			At: at("2026-01-12T10:32:12Z"), Source: AWS, Action: "secretsmanager:GetSecretValue", Account: "arn:aws:iam::123456789012:user/ci-deploy", IP: "203.0.113.66",
			Resource: "secret prod/payments-db", ID: "00000000-0000-4000-8000-000000000004", KeyID: "AKIAIOSFODNN7EXAMPLE",
			Agent: "aws-sdk-go-v2/1.24.0 os/linux lang/go#1.21.5",
		}},
		// A service of AWS acting by itself: no address and no key.
		{"aws-cloudtrail.json", AWS, 7, Event{
			At: at("2026-01-12T10:44:00Z"), Source: AWS, Action: "s3:GetBucketAcl", Account: "AWS service cloudtrail.amazonaws.com",
			Resource: "bucket acme-trail-logs", ID: "00000000-0000-4000-8000-000000000008", Agent: "cloudtrail.amazonaws.com",
		}},
		{"gcp-audit-log.json", GCP, 0, Event{
			At: at("2026-01-12T10:37:21.412Z"), Source: GCP, Action: "google.iam.admin.v1.CreateServiceAccountKey", Account: "deploy@acme-prod.iam.gserviceaccount.com", IP: "203.0.113.66",
			Resource: "projects/-/serviceAccounts/112233445566778899000", ID: "made-up-insert-0001",
			KeyID: "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com/keys/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567",
			Agent: "google-cloud-sdk gcloud/460.0.0 command/gcloud.iam.service-accounts.keys.create",
		}},
		{"gcp-audit-log.json", GCP, 2, Event{
			At: at("2026-01-12T10:38:40.775Z"), Source: GCP, Action: "cloudresourcemanager:SetIamPolicy", Account: "deploy@acme-prod.iam.gserviceaccount.com", IP: "203.0.113.66",
			Resource: "projects/acme-prod", ID: "made-up-insert-0003",
			KeyID: "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com/keys/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567",
			Agent: "google-cloud-sdk gcloud/460.0.0 command/gcloud.iam.service-accounts.keys.create", Refused: true,
		}},
		{"azure-activity-log.json", Azure, 1, Event{
			At: at("2026-01-12T10:42:30Z"), Source: Azure, Action: "Microsoft.Authorization/roleAssignments/write", Account: "3f2a1b0c-0000-4000-8000-0000000000aa", IP: "203.0.113.66",
			Resource: "/subscriptions/00000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/00000000-0000-4000-8000-0000000000d1",
			ID:       "00000000-0000-4000-8000-000000000002", Refused: true,
		}},
		// The form Azure writes to storage: the account and the address
		// come from the claims.
		{"azure-activity-export.jsonl", Azure, 0, Event{
			At: at("2026-01-12T10:43:05.555Z"), Source: Azure, Action: "MICROSOFT.STORAGE/STORAGEACCOUNTS/REGENERATEKEY/ACTION", Account: "application 3f2a1b0c-0000-4000-8000-0000000000aa", IP: "203.0.113.66",
			Resource: "/SUBSCRIPTIONS/00000000-0000-4000-8000-000000000001/RESOURCEGROUPS/PROD/PROVIDERS/MICROSOFT.STORAGE/STORAGEACCOUNTS/ACMEPRODFILES",
		}},
	} {
		events := sample(t, c.file, c.source).Events
		if c.index >= len(events) {
			t.Fatalf("%s has %d events", c.file, len(events))
		}
		if got := events[c.index]; got != c.want {
			t.Errorf("%s, event %d:\n got %+v\nwant %+v", c.file, c.index+1, got, c.want)
		}
	}
}

// A token someone put where a name belongs is taken out, and the rest of
// the text stays.
func TestATokenInAFieldThatIsReadIsTakenOut(t *testing.T) {
	hook := sample(t, "github-audit-log.json", GitHub).Events[4]
	if hook.Action != "hook.create" || hook.Agent != "curl/8.4.0 Authorization: "+removed {
		t.Errorf("got %+v", hook)
	}
	if hook.Resource != "acme/checkout-api" {
		t.Errorf("a webhook's entry names the repository, not the webhook's address: %q", hook.Resource)
	}
}

func TestEntriesThatGiveNoEventAreCounted(t *testing.T) {
	github := sample(t, "github-audit-log.json", GitHub)
	if len(github.Unread) != 1 || github.Unread[0] != (Unread{Entry: 7, Why: "has no time the tool can read"}) {
		t.Errorf("got %+v", github.Unread)
	}
	gcp := sample(t, "gcp-audit-log.json", GCP)
	if len(gcp.Unread) != 1 || gcp.Unread[0] != (Unread{Entry: 4, Why: "is not an entry of an audit log", NotAudit: true}) {
		t.Errorf("got %+v", gcp.Unread)
	}

	batch, err := FromAWS(strings.NewReader(`[{"eventTime":"2026-01-12T10:00:00Z"}, 7, "text", {"eventName":"ListUsers","eventTime":"not a time"}]`))
	if err != nil {
		t.Fatal(err)
	}
	// The first entry says when and not what: its time is kept, since an
	// entry that was not read can only hide what was done at its time.
	want := []Unread{
		{Entry: 1, Why: "does not say what was done", At: time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC)},
		{Entry: 2, Why: "is not an entry with fields"}, {Entry: 3, Why: "is not an entry with fields"},
		{Entry: 4, Why: "has no time the tool can read"},
	}
	if batch.Entries != 4 || len(batch.Events) != 0 || fmt.Sprint(batch.Unread) != fmt.Sprint(want) {
		t.Errorf("got %+v", batch)
	}
}

// A log is a list, an object that holds the list, or one entry a line.
func TestALogIsReadInEachFormItIsWrittenIn(t *testing.T) {
	const a = `{"eventTime":"2026-01-12T10:00:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","eventID":"a"}`
	const b = `{"eventTime":"2026-01-12T10:00:05Z","eventSource":"iam.amazonaws.com","eventName":"ListUsers","eventID":"b"}`
	// "aws cloudtrail lookup-events" gives each event as a text inside
	// an entry.
	lookup := fmt.Sprintf(`{"Events":[{"EventId":"x","EventName":"other","CloudTrailEvent":%q},{"EventId":"y","CloudTrailEvent":%q}]}`, a, b)
	var first string
	for _, form := range []string{
		"[" + a + "," + b + "]",
		`{"Records":[` + a + "," + b + `]}`,
		a + "\n" + b + "\n",
		`{"Records":[` + a + `]}` + "\n" + `{"Records":[` + b + `]}`,
		lookup,
	} {
		batch, err := FromAWS(strings.NewReader(form))
		if err != nil {
			t.Fatalf("%s: %v", form, err)
		}
		got := fmt.Sprintf("%+v", batch)
		if first == "" {
			first = got
		}
		if got != first || len(batch.Events) != 2 || batch.Events[1].Action != "iam:ListUsers" {
			t.Errorf("%s\n gave %s\n and the first form gave %s", form, got, first)
		}
	}

	if batch, err := FromGitHub(strings.NewReader("")); err != nil || batch.Entries != 0 {
		t.Errorf("an empty log: %+v, %v", batch, err)
	}
	for _, broken := range []string{`[{"action":"git.push"`, `{"action": ghp_}`, `nonsense`} {
		if _, err := FromGitHub(strings.NewReader(broken)); err == nil {
			t.Errorf("%s was read as a log", broken)
		}
	}
	if _, err := From("gitlab", strings.NewReader("[]")); err == nil || !strings.Contains(err.Error(), "github, aws, gcp, azure") {
		t.Errorf("got %v", err)
	}
	if _, err := From(Trap, strings.NewReader("[]")); err == nil {
		t.Error("a listener's record is not a log From reads")
	}
}

// azureOp is one entry of a made-up Azure activity log: an operation of
// the build's application on one resource, with the two IDs Azure gives
// the entries of one operation.
type azureOp struct {
	at, id, status         string
	operation, correlation string
	name, resource, caller string
	exported               bool
}

func (o azureOp) json(t *testing.T) string {
	t.Helper()
	name, resource, caller := o.name, o.resource, o.caller
	if caller == "" {
		caller = "3f2a1b0c-0000-4000-8000-0000000000aa"
	}
	if name == "" {
		name = "Microsoft.Authorization/roleAssignments/write"
	}
	if resource == "" {
		resource = "/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/prod"
	}
	entry := map[string]any{"eventTimestamp": "2026-01-12T" + o.at + "Z", "eventDataId": o.id, "operationName": map[string]any{"value": name},
		"caller": caller, "callerIpAddress": "203.0.113.66", "resourceId": resource,
		"properties": map[string]any{"responseBody": planted + "-in-the-answer-of-an-operation"}}
	if o.exported {
		// The form Azure writes to storage has other names, and no ID of
		// the entry or of the operation outside its properties.
		entry = map[string]any{"time": "2026-01-12T" + o.at + "Z", "operationName": strings.ToUpper(name), "resultType": o.status, "callerIpAddress": "203.0.113.66",
			"resourceId": strings.ToUpper(resource), "identity": map[string]any{"claims": map[string]any{"appid": "3f2a1b0c-0000-4000-8000-0000000000aa"}},
			"properties": map[string]any{"operationId": o.operation, "eventDataId": o.id, "message": planted + "-in-the-properties"}}
	}
	if o.operation != "" && !o.exported {
		entry["operationId"] = o.operation
	}
	if o.status != "" && !o.exported {
		entry["status"] = map[string]any{"value": o.status}
	}
	if o.correlation != "" {
		entry["correlationId"] = o.correlation
	}
	text, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// Azure writes an operation that changes something twice or more: an
// entry when it starts, and another that says how it ended. The entry of
// the start says nothing of the outcome, and read as an event of its own
// it would say that a refused operation went through. So where a log
// holds the outcome of an operation, its start gives no event: one
// operation is one event, and a refused one is refused. A start whose
// outcome the log does not hold is kept, because something was begun.
func TestAzureWritesOneOperationInTwoEntries(t *testing.T) {
	const one, two, three = "00000000-0000-4000-8000-00000000aaa1", "00000000-0000-4000-8000-00000000aaa2", "00000000-0000-4000-8000-00000000aaa3"
	for _, c := range []struct {
		name    string
		entries []azureOp
		want    []string
		starts  int
	}{
		{name: "started and succeeded",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:02", id: "e2", status: "Succeeded", operation: one}},
			want:    []string{"10:00:02 e2"}, starts: 1},
		{name: "started and failed: the operation was refused, and nothing of it went through",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:02", id: "e2", status: "Failed", operation: one}},
			want:    []string{"10:00:02 e2 refused"}, starts: 1},
		{name: "the outcome first, as a log that is given the newest first",
			entries: []azureOp{{at: "10:00:02", id: "e2", status: "Failed", operation: one}, {at: "10:00:00", id: "e1", status: "Started", operation: one}},
			want:    []string{"10:00:02 e2 refused"}, starts: 1},
		{name: "started, accepted and succeeded",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:01", id: "e2", status: "Accepted", operation: one},
				{at: "10:00:09", id: "e3", status: "Succeeded", operation: one}},
			want: []string{"10:00:09 e3"}, starts: 2},
		{name: "the words in other capitals",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "STARTED", operation: strings.ToUpper(one)}, {at: "10:00:02", id: "e2", status: "failed", operation: one}},
			want:    []string{"10:00:02 e2 refused"}, starts: 1},
		{name: "a start whose outcome the log does not hold is kept",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}},
			want:    []string{"10:00:00 e1"}},
		{name: "a start and the outcome of another operation",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:02", id: "e2", status: "Failed", operation: two}},
			want:    []string{"10:00:00 e1", "10:00:02 e2 refused"}},
		{name: "two operations, each with its start",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:01", id: "e2", status: "Started", operation: two},
				{at: "10:00:02", id: "e3", status: "Failed", operation: one}, {at: "10:00:03", id: "e4", status: "Succeeded", operation: two}},
			want: []string{"10:00:02 e3 refused", "10:00:03 e4"}, starts: 2},
		{name: "an outcome without a start, as for an operation that only reads",
			entries: []azureOp{{at: "10:00:02", id: "e2", status: "Succeeded", operation: one}, {at: "10:00:03", id: "e3", status: "Failed", operation: two}},
			want:    []string{"10:00:02 e2", "10:00:03 e3 refused"}},
		{name: "entries that name no operation are each an event",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started"}, {at: "10:00:02", id: "e2", status: "Failed"}},
			want:    []string{"10:00:00 e1", "10:00:02 e2 refused"}},

		{name: "in progress and succeeded",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:04", id: "e2", status: "In Progress", operation: one},
				{at: "10:00:09", id: "e3", status: "Succeeded", operation: one}},
			want: []string{"10:00:09 e3"}, starts: 2},
		{name: "the operation and what it was done to in other capitals",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one, name: "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", resource: "/SUBSCRIPTIONS/00000000-0000-4000-8000-000000000001/RESOURCEGROUPS/PROD"},
				{at: "10:00:02", id: "e2", status: "Failed", operation: one}},
			want: []string{"10:00:02 e2 refused"}, starts: 1},
		{name: "an entry that does not say how the operation stands is no outcome",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:02", id: "e2", operation: one}},
			want:    []string{"10:00:00 e1", "10:00:02 e2"}},
		{name: "the ID of the operation comes before the ID of what it is part of",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one, correlation: three}, {at: "10:00:02", id: "e2", status: "Failed", operation: two, correlation: three}},
			want:    []string{"10:00:00 e1", "10:00:02 e2 refused"}},
		{name: "the same operation by another account under one ID",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", correlation: three}, {at: "10:00:02", id: "e2", status: "Failed", correlation: three, caller: "dana@acme.example"}},
			want:    []string{"10:00:00 e1", "10:00:02 e2 refused"}},

		// One ID stands over everything a deployment does. It puts two
		// entries together only when they are the same operation on the
		// same thing.
		{name: "without the ID of the operation, the ID of what it is part of",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", correlation: three}, {at: "10:00:02", id: "e2", status: "Failed", correlation: three}},
			want:    []string{"10:00:02 e2 refused"}, starts: 1},
		{name: "two operations of one deployment",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", correlation: three}, {at: "10:00:02", id: "e2", status: "Succeeded", correlation: three, name: "Microsoft.Web/sites/write"}},
			want:    []string{"10:00:00 e1", "10:00:02 e2"}},
		{name: "one operation on two things",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", operation: one}, {at: "10:00:02", id: "e2", status: "Succeeded", operation: one, resource: "/subscriptions/00000000-0000-4000-8000-000000000002"}},
			want:    []string{"10:00:00 e1", "10:00:02 e2"}},
		{name: "tried again within one deployment: refused, then gone through",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Started", correlation: three}, {at: "10:00:01", id: "e2", status: "Failed", correlation: three},
				{at: "10:00:05", id: "e3", status: "Started", correlation: three}, {at: "10:00:06", id: "e4", status: "Succeeded", correlation: three}},
			want: []string{"10:00:01 e2 refused", "10:00:06 e4"}, starts: 2},

		// The form Azure writes to storage: Start, Success and Failure,
		// and the ID of what the operation is part of.
		{name: "sent to storage: start and failure",
			entries: []azureOp{{at: "10:00:00", id: "e1", status: "Start", correlation: three, exported: true}, {at: "10:00:02", id: "e2", status: "Failure", correlation: three, exported: true}},
			want:    []string{"10:00:02  refused"}, starts: 1},
		{name: "sent to storage: start, accept and success",
			entries: []azureOp{{at: "10:00:00", status: "Start", correlation: three, exported: true}, {at: "10:00:01", status: "Accept", correlation: three, exported: true},
				{at: "10:00:09", status: "Success", correlation: three, exported: true}},
			want: []string{"10:00:09 "}, starts: 2},
		{name: "sent to storage: in progress and success",
			entries: []azureOp{{at: "10:00:00", status: "InProgress", correlation: three, exported: true}, {at: "10:00:09", status: "Success", correlation: three, exported: true}},
			want:    []string{"10:00:09 "}, starts: 1},
		// Two entries that read the same, of two operations: the one whose
		// outcome the log holds is left out, and the other is kept.
		{name: "sent to storage: two starts of one moment, and the outcome of one",
			entries: []azureOp{{at: "10:00:00", status: "Start", correlation: three, exported: true}, {at: "10:00:00", status: "Start", correlation: one, exported: true},
				{at: "10:00:02", status: "Success", correlation: three, exported: true}},
			want: []string{"10:00:00 ", "10:00:02 "}, starts: 1},
		{name: "sent to storage: a start alone",
			entries: []azureOp{{at: "10:00:00", status: "Start", correlation: three, exported: true}},
			want:    []string{"10:00:00 "}},
	} {
		var lines []string
		for _, entry := range c.entries {
			lines = append(lines, entry.json(t))
		}
		for form, log := range map[string]string{"a list": "[" + strings.Join(lines, ",") + "]", "one a line": strings.Join(lines, "\n")} {
			batch, err := FromAzure(strings.NewReader(log))
			if err != nil {
				t.Fatalf("%s, as %s: %v", c.name, form, err)
			}
			got := []string{}
			for _, e := range batch.Events {
				text := e.At.Format("15:04:05") + " " + e.ID
				if e.Refused {
					text += " refused"
				}
				got = append(got, text)
				if strings.Contains(fmt.Sprintf("%+v", e), planted) || strings.Contains(fmt.Sprintf("%+v", e), "aaa") {
					t.Errorf("%s: an event holds what an entry keeps in its properties, or the ID of an operation: %+v", c.name, e)
				}
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s, as %s: the events are %q, expected %q", c.name, form, got, c.want)
			}
			// Every entry is an event, or the start of one, or not read.
			if batch.Starts != c.starts || batch.Entries != len(c.entries) || len(batch.Events)+batch.Starts+len(batch.Unread) != batch.Entries {
				t.Errorf("%s, as %s: %d entries gave %d events and %d starts, with %d not read; expected %d starts",
					c.name, form, batch.Entries, len(batch.Events), batch.Starts, len(batch.Unread), c.starts)
			}
		}
	}

	// An outcome that cannot be read as an event stands for nothing: the
	// start is kept, and the entry is counted as not read.
	batch, err := FromAzure(strings.NewReader("[" + azureOp{at: "10:00:00", id: "e1", status: "Started", operation: one}.json(t) + `,
		{"eventDataId":"e2","operationName":{"value":"Microsoft.Authorization/roleAssignments/write"},"status":{"value":"Failed"},"operationId":"` + one + `",
		 "caller":"3f2a1b0c-0000-4000-8000-0000000000aa","resourceId":"/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/prod"}]`))
	if err != nil || len(batch.Events) != 1 || batch.Events[0].ID != "e1" || batch.Starts != 0 || len(batch.Unread) != 1 {
		t.Errorf("a start whose outcome has no time: %+v, %v", batch, err)
	}

	// The logs of the other sources write an action once.
	for _, s := range sampleLogs {
		if batch := sample(t, s.file, s.source); batch.Starts != 0 {
			t.Errorf("%s: %d entries were taken as the start of an operation", s.file, batch.Starts)
		}
	}
}

// Logs are loose about the kind of a value. A field of another kind than
// expected is left empty, and nothing breaks.
func TestFieldsOfAnotherKindAreLeftEmpty(t *testing.T) {
	batch, err := FromGitHub(strings.NewReader(`[
		{"@timestamp":"2026-01-12T10:00:00Z","action":"repo.create","actor":{"login":"x"},"org":["acme","other"],"repo":null,"actor_ip":17,"hashed_token":true},
		{"created_at":1768212000,"action":["git.push"],"actor":"dana-dev","repo":"acme/docs-site","actor_ip":"private","hashed_token":"not-a-hash"},
		{"@timestamp":1.768212e12,"action":"git.fetch","actor":"dana-dev","actor_ip":"[2001:db8::1]:443"}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	moment := time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC)
	want := []Event{
		{At: moment, Source: GitHub, Action: "repo.create", Resource: "acme"},
		{At: moment, Source: GitHub, Action: "git.push", Account: "dana-dev", Resource: "acme/docs-site"},
		{At: moment, Source: GitHub, Action: "git.fetch", Account: "dana-dev", IP: "2001:db8::1"},
	}
	if len(batch.Events) != len(want) {
		t.Fatalf("got %+v", batch)
	}
	for i := range want {
		if batch.Events[i] != want[i] {
			t.Errorf("event %d:\n got %+v\nwant %+v", i+1, batch.Events[i], want[i])
		}
	}

	for _, source := range []string{GitHub, AWS, GCP, Azure} {
		batch, err := From(source, strings.NewReader(`[{"userIdentity":"x","requestParameters":"y","resources":{},"protoPayload":[],"claims":"z","identity":7,"httpRequest":null,"status":[[]]}, {}]`))
		if err != nil || batch.Entries != 2 || len(batch.Unread) != 2 {
			t.Errorf("%s: %+v, %v", source, batch, err)
		}
	}
}

func TestTrapKeyUseStandsInTheSameRecord(t *testing.T) {
	events := sampleTrap(t)
	want := Event{
		At: time.Date(2026, 1, 12, 10, 30, 55, 0, time.UTC), Source: Trap, Action: TrapKeyUsed, IP: "203.0.113.66",
		Resource: "acme/checkout-api, secret DEPLOY_WEBHOOK_URL", KeyID: "sha256:" + sampleKey.Mark(), Agent: "TruffleHog",
	}
	// The record holds a second request, with a password that is no key
	// of this project: it gives no event.
	if len(events) != 1 || events[0] != want {
		t.Fatalf("got %+v\nwant %+v", events, want)
	}
	var out bytes.Buffer
	if err := Write(&out, events); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), sampleKey.Token) || strings.Contains(out.String(), sampleKey.Value()) {
		t.Errorf("the record holds the trap key:\n%s", out.String())
	}
}

func TestSortAndUnique(t *testing.T) {
	moment := time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC)
	later := moment.Add(time.Minute)
	events := []Event{
		{At: later, Source: AWS, Action: "iam:ListUsers", ID: "2"},
		{At: moment, Source: GitHub, Action: "git.push"},
		{At: moment, Source: AWS, Action: "sts:GetCallerIdentity", ID: "1"},
		// The same entry from a second export, in another time zone.
		{At: later.In(time.FixedZone("", 3600)), Source: AWS, Action: "iam:ListUsers", ID: "2"},
		{At: moment, Source: GitHub, Action: "git.push"},
		// The same ID in another source is another entry.
		{At: later, Source: GCP, Action: "SetIamPolicy", ID: "2"},
		{At: moment, Source: GitHub, Action: "git.clone"},
	}
	events = Unique(events)
	Sort(events)
	var got []string
	for _, e := range events {
		got = append(got, e.Source+" "+e.Action)
	}
	want := "aws sts:GetCallerIdentity, github git.clone, github git.push, aws iam:ListUsers, gcp SetIamPolicy"
	if strings.Join(got, ", ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, ", "), want)
	}
}
