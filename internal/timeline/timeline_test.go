package timeline

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
)

var update = flag.Bool("update", false, "rewrite testdata/timeline/expected-timeline.json from the current output")

const (
	record   = "../../testdata/timeline/activity.jsonl"
	expected = "../../testdata/timeline/expected-timeline.json"
)

// Everything below is made up: the organisation, the accounts, the
// addresses (from the ranges kept for examples) and what was done.
const (
	user   = "arn:aws:iam::123456789012:user/ci-deploy"
	runner = "198.51.100.7"
	thief  = "203.0.113.66"
)

// since is when the made-up incident began, and until is the end of the
// time that has to be checked.
var (
	since = time.Date(2026, 1, 12, 9, 35, 0, 0, time.UTC)
	until = time.Date(2026, 1, 12, 18, 0, 0, 0, time.UTC)
)

var logged = []string{activity.GitHub, activity.AWS, activity.GCP, activity.Azure}

// whole are logs of every source that cover the two weeks up to the end.
func whole() []keyuse.Log {
	var logs []keyuse.Log
	for _, source := range logged {
		logs = append(logs, keyuse.Log{Source: source, From: until.AddDate(0, 0, -14), To: until})
	}
	return logs
}

// sampleLogs are the logs of the made-up record: whole, but for the log
// of Google Cloud, which was exported at noon.
func sampleLogs() []keyuse.Log {
	logs := whole()
	for i := range logs {
		if logs[i].Source == activity.GCP {
			logs[i].To = time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC)
		}
	}
	return logs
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
	report, err := Of(sampleRecord(t), keyuse.Options{Since: since, Until: until, Logs: sampleLogs()})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func source(t *testing.T, report Report, name string) Source {
	t.Helper()
	for _, s := range report.Sources {
		if s.Source == name {
			return s
		}
	}
	t.Fatalf("the report has no source %s", name)
	return Source{}
}

// TestTheMadeUpRecord compares the timeline of the record in
// testdata/timeline with expected-timeline.json. Run "go test
// ./internal/timeline -update" after an intended change, and read the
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
		t.Errorf("the timeline differs from %s; run the tests with -update and read the difference\n%s", expected, got)
	}

	if report.State != Suspicious || report.TrapUses != 1 || len(report.Lines) != 20 {
		t.Errorf("the report is %s with %d trap-key uses and %d lines", report.State, report.TrapUses, len(report.Lines))
	}
	var states []string
	for _, s := range report.Sources {
		states = append(states, s.Source+" "+s.State.String())
	}
	if got, want := strings.Join(states, ", "), "github SUSPICIOUS, aws SUSPICIOUS, gcp UNKNOWN, azure SUSPICIOUS"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// The story of the record, source by source.
func TestWhatTheTimelineSaysOfEachSource(t *testing.T) {
	report := sampleReport(t)

	// The cloud account: the build's own actions after the incident began
	// are as before, among them one by a service of AWS that gives no
	// address and one by a role under a new session name. The nine from
	// the thief's address and the refused one from a third address stand
	// out.
	aws := source(t, report, activity.AWS)
	if aws.State != Suspicious || aws.Judged != 14 || aws.Suspicious != 10 || aws.Refused != 2 || aws.AsBefore != 4 || aws.ByAccountOnly != 1 || aws.NotCompared != 0 || aws.Before.Events != 11 {
		t.Errorf("aws: %+v", aws)
	}

	// GitHub: a clone and a push from the thief's address, a clone by an
	// account the log does not show before, a member added with no
	// address, which is listed and not called suspicious, and the two
	// clones and the push of that member.
	github := source(t, report, activity.GitHub)
	if github.State != Suspicious || github.Judged != 8 || github.Suspicious != 6 || github.AsBefore != 1 || github.NotCompared != 1 {
		t.Errorf("github: %+v", github)
	}
	var open []Line
	for _, line := range report.Lines {
		if !line.Compared() {
			open = append(open, line)
		}
	}
	if len(open) != 1 || open[0].Action != "org.add_member" || open[0].IP != "" || open[0].Account != "acme-build-bot" {
		t.Errorf("not compared: %+v", open)
	}

	// Azure: both actions from the thief's address were refused. They are
	// in the timeline all the same.
	azure := source(t, report, activity.Azure)
	if azure.State != Suspicious || azure.Suspicious != 2 || azure.Refused != 2 {
		t.Errorf("azure: %+v", azure)
	}

	// Google Cloud: one action, as before. Its log stops at noon, so
	// that is not said of the afternoon.
	gcp := source(t, report, activity.GCP)
	want := []keyuse.Period{{From: time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC), To: until}}
	if gcp.State != Unknown || gcp.Why != PartLog || gcp.Suspicious != 0 || gcp.AsBefore != 1 || !reflect.DeepEqual(gcp.Missing, want) {
		t.Errorf("gcp: %+v", gcp)
	}
}

func TestTheTimelineIsInTheOrderThingsHappened(t *testing.T) {
	report := sampleReport(t)
	for i := 1; i < len(report.Lines); i++ {
		if report.Lines[i].At.Before(report.Lines[i-1].At) {
			t.Errorf("line %d is earlier than the line before it", i+1)
		}
	}
	if first := report.Lines[0]; first.Source != activity.Trap || !reflect.DeepEqual(first.Why, []Reason{TrapKey}) || first.IP != thief {
		t.Errorf("the first line: %+v", first)
	}

	// The order the events are given in does not matter.
	events := sampleRecord(t)
	random := rand.New(rand.NewSource(7))
	for round := 0; round < 20; round++ {
		random.Shuffle(len(events), func(i, j int) { events[i], events[j] = events[j], events[i] })
		got, err := Of(events, keyuse.Options{Since: since, Until: until, Logs: sampleLogs()})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, report) {
			t.Fatalf("the timeline depends on the order of the events")
		}
	}

	// Neither does it for actions of one moment.
	same := []activity.Event{
		made{at: -600, ip: runner}.event(),
		made{at: 10, ip: thief, action: "s3:GetObject"}.event(),
		made{at: 10, ip: thief, action: "iam:ListUsers", refused: true}.event(),
		made{at: 10, ip: "192.0.2.44", action: "iam:ListUsers"}.event(),
	}
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	one, err := Of(same, opts)
	if err != nil {
		t.Fatal(err)
	}
	same[1], same[2], same[3] = same[3], same[1], same[2]
	two, err := Of(same, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Lines) != 3 || !reflect.DeepEqual(one, two) {
		t.Errorf("actions of one moment come in the order they were given in:\n%+v\n%+v", one.Lines, two.Lines)
	}
}

// Traced makes the timeline Of makes, and says of each line which event
// of the record it is, however the events were given: also for actions
// of one moment, and for an event that is in the record twice.
func TestEachLineIsTracedToItsEvent(t *testing.T) {
	events := sampleRecord(t)
	// Two actions of one moment that differ only in what the timeline
	// does not read, and one event twice.
	twin := made{at: 30, ip: thief, action: "s3:GetObject"}.event()
	other := twin
	twin.ID, other.ID = "made-up-twin-1", "made-up-twin-2"
	events = append(events, twin, other, events[len(events)-1])
	opts := keyuse.Options{Since: since, Until: until, Logs: sampleLogs()}
	want, err := Of(events, opts)
	if err != nil {
		t.Fatal(err)
	}

	random := rand.New(rand.NewSource(11))
	for round := 0; round < 20; round++ {
		random.Shuffle(len(events), func(i, j int) { events[i], events[j] = events[j], events[i] })
		got, from, err := Traced(events, opts)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("the traced timeline is not the timeline")
		}
		if len(from) != len(got.Lines) || len(from) != 23 {
			t.Fatalf("%d lines, %d events", len(got.Lines), len(from))
		}
		used := map[int]bool{}
		for i, line := range got.Lines {
			if from[i] < 0 || from[i] >= len(events) || used[from[i]] {
				t.Fatalf("line %d is traced to event %d", i+1, from[i])
			}
			used[from[i]] = true
			e := events[from[i]]
			resource, _ := place(e.Resource)
			if !line.At.Equal(e.At) || line.Source != e.Source || line.IP != e.IP || line.Refused != e.Refused ||
				line.Action != operation(e.Action) || line.Account != identity(e.Account) || line.Resource != resource {
				t.Fatalf("line %d, %+v, is traced to %+v", i+1, line, e)
			}
		}
	}

	// What cannot be put in a timeline is traced to nothing.
	events[3].Source = "somewhere"
	if got, from, err := Traced(events, opts); err == nil || from != nil || !reflect.DeepEqual(got, Report{}) {
		t.Errorf("an event of no source gave %v, %v and %+v", err, from, got)
	}
	if got, from, err := Traced(nil, keyuse.Options{Since: since, Until: until}); err != nil || len(from) != 0 || len(got.Lines) != 0 {
		t.Errorf("no events gave %v, %v and %+v", err, from, got)
	}
}

// The timeline is the same whatever an event says about the key, the
// program and the entry: it does not read them.
func TestOnlyWhatAnEventSaysAboutTheActionIsRead(t *testing.T) {
	events := sampleRecord(t)
	want := sampleReport(t)

	var hidden []string
	named := 0
	for i := range events {
		e := &events[i]
		for _, text := range []string{e.KeyID, e.Agent, e.ID} {
			if text != "" {
				hidden = append(hidden, text)
			}
		}
		if e.KeyID != "" {
			named++
		}
		// Another key, another program and another entry, or none.
		switch i % 3 {
		case 0:
			e.KeyID, e.Agent, e.ID = "", "", ""
		case 1:
			e.KeyID, e.Agent, e.ID = "sha256:"+strings.Repeat("0f", 32), "curl/8.4.0", fmt.Sprintf("other-%d", i)
		case 2:
			e.KeyID, e.Agent, e.ID = "AKIAI44QH8DHBEXAMPLE", "TruffleHog", "same"
		}
	}
	if named < 30 {
		t.Fatalf("only %d events of the record name a key: the test shows nothing", named)
	}
	got, err := Of(events, keyuse.Options{Since: since, Until: until, Logs: sampleLogs()})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the timeline changed with the keys, programs and entry names of the events")
	}

	// Nothing of them is in the timeline, and neither are the names of
	// the secrets and keys that the record's resources hold.
	out, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	hidden = append(hidden, "DEPLOY_WEBHOOK_URL", "payments-db", "0a1b2c3d-1111-4222-8333-444455556666", "key_id", "user_agent")
	for _, text := range hidden {
		if bytes.Contains(out, []byte(text)) {
			t.Errorf("the timeline holds %q", text)
		}
	}
}

// The code of the timeline, and of the report that prints it, does not
// name the fields of an event that say which key was used, by which
// program and in which entry, and uses nothing of the key-use check but
// its times and logs. Of the record it uses the event, its check and the
// names of the sources.
func TestTheCodeReadsNoKey(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "../report/timeline.go")
	allowed := map[string]map[string]bool{
		"activity": {"Event": true, "Sources": true, "GitHub": true, "AWS": true, "GCP": true, "Azure": true, "Trap": true, "TrapKeyUsed": true},
		"keyuse":   {"Options": true, "Period": true},
	}
	read, takes := 0, 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		read++
		ast.Inspect(tree, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				switch n.Sel.Name {
				case "KeyID", "Agent", "ID":
					t.Errorf("%s reads .%s", file, n.Sel.Name)
				}
				if pkg, ok := n.X.(*ast.Ident); ok && allowed[pkg.Name] != nil && !allowed[pkg.Name][n.Sel.Name] {
					t.Errorf("%s uses %s.%s", file, pkg.Name, n.Sel.Name)
				}
			case *ast.FuncDecl:
				// An event is taken apart in one place.
				event := eventParameter(n)
				switch {
				case event == "":
				case n.Name.Name != "take":
					t.Errorf("%s: %s is given an event", file, n.Name.Name)
				default:
					takes++
					ast.Inspect(n.Body, func(inner ast.Node) bool {
						sel, ok := inner.(*ast.SelectorExpr)
						if x, isEvent := selX(sel, ok); isEvent && x == event && !approved[sel.Sel.Name] && sel.Sel.Name != "Check" {
							t.Errorf("take reads .%s of an event", sel.Sel.Name)
						}
						return true
					})
				}
			}
			return true
		})
	}
	if read < 3 || takes != 1 {
		t.Fatalf("%d files were read, and %d functions take an event apart", read, takes)
	}
}

// approved are the fields of an event that the timeline goes by.
var approved = map[string]bool{"At": true, "Source": true, "Action": true, "Account": true, "IP": true, "Resource": true, "Refused": true}

// eventParameter returns the name under which a function is given one
// event, or "".
func eventParameter(f *ast.FuncDecl) string {
	for _, param := range f.Type.Params.List {
		sel, ok := param.Type.(*ast.SelectorExpr)
		if pkg, isPkg := selX(sel, ok); isPkg && pkg == "activity" && sel.Sel.Name == "Event" && len(param.Names) == 1 {
			return param.Names[0].Name
		}
	}
	return ""
}

// selX returns the name before the dot of a selector.
func selX(sel *ast.SelectorExpr, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	return x.Name, true
}

// The fields of an event are the seven the timeline goes by and the
// three it leaves alone. A field that is added to the record is in
// neither list, and fails here until someone decides which it belongs to.
func TestEveryFieldOfAnEventIsApprovedOrLeftAlone(t *testing.T) {
	leftAlone := map[string]bool{"ID": true, "KeyID": true, "Agent": true}
	event := reflect.TypeOf(activity.Event{})
	for i := 0; i < event.NumField(); i++ {
		name := event.Field(i).Name
		if approved[name] == leftAlone[name] {
			t.Errorf("the field %s of an event is not in exactly one of the two lists", name)
		}
	}
	if event.NumField() != len(approved)+len(leftAlone) {
		t.Errorf("an event has %d fields, and the lists name %d", event.NumField(), len(approved)+len(leftAlone))
	}

	// A line of the timeline has a place for what the seven say, for why
	// it is listed, for the kind of action that spreads an attack (which
	// is told from two of the seven), and for nothing else.
	var got []string
	line := reflect.TypeOf(Line{})
	for i := 0; i < line.NumField(); i++ {
		got = append(got, strings.Split(line.Field(i).Tag.Get("json"), ",")[0])
	}
	want := []string{"at", "source", "action", "account", "ip", "resource", "secret_or_key_name_left_out", "refused", "before_the_incident", "why", "could_spread"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("a line holds %v", got)
	}
}

func TestTheNameOfASecretOrAKeyIsLeftOut(t *testing.T) {
	for resource, want := range map[string]string{
		// What a trap key, AWS, Google Cloud and Azure put in a resource.
		"acme/checkout-api, secret DEPLOY_WEBHOOK_URL":                                                                       "acme/checkout-api",
		"secret prod/payments-db":                                                                                            "",
		"key 0a1b2c3d-1111-4222-8333-444455556666":                                                                           "",
		"arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/payments-db-AbCdEf":                                       "arn:aws:secretsmanager:eu-west-1:123456789012",
		"arn:aws:kms:eu-west-1:123456789012:key/0a1b2c3d-1111-4222-8333-444455556666":                                        "arn:aws:kms:eu-west-1:123456789012",
		"arn:aws:kms:eu-west-1:123456789012:alias/payments-key":                                                              "arn:aws:kms:eu-west-1:123456789012:alias",
		"arn:aws:ssm:eu-west-1:123456789012:parameter/prod/db/password":                                                      "arn:aws:ssm:eu-west-1:123456789012",
		"arn:aws:ec2:eu-west-1:123456789012:key-pair/deploy":                                                                 "arn:aws:ec2:eu-west-1:123456789012",
		"projects/acme-prod/secrets/stripe-live/versions/3":                                                                  "projects/acme-prod",
		"//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com/keys/0a1b2c3d4e5f": "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com",
		"/subscriptions/0000/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/acme-vault/secrets/db":                  "/subscriptions/0000/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/acme-vault",
		"/SUBSCRIPTIONS/0000/RESOURCEGROUPS/PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/ACME-VAULT/KEYS/SIGNING":                "/SUBSCRIPTIONS/0000/RESOURCEGROUPS/PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/ACME-VAULT",
		"projects/acme-prod/locations/global/apiKeys/abc":                                                                    "projects/acme-prod/locations/global",
		"acme/checkout-api, deploy_key 12":                                                                                   "acme/checkout-api",
		"user ci-deploy, AccessKey AKIAIOSFODNN7EXAMPLE":                                                                     "user ci-deploy",
		"user AKIAIOSFODNN7EXAMPLE":                                                                                          "user",
		"token sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=":                                                          "",
		"acme, personal-access-tokens 9":                                                                                     "acme",
		"acme/api-credentials":                                                                                               "acme",
	} {
		got, leftOut := Where(resource)
		if got != want || !leftOut {
			t.Errorf("%q gives %q (left out: %v), expected %q", resource, got, leftOut, want)
		}
	}

	// What names no secret and no key is kept whole.
	for _, resource := range []string{
		"",
		"acme/checkout-api",
		"acme, user new-helper-9",
		"team release-managers",
		"account 123456789012",
		"user ci-deploy",
		"bucket acme-trail-logs",
		"arn:aws:iam::123456789012:role/release-publisher",
		"arn:aws:s3:::acme-builds/releases/checkout-api.tgz",
		"projects/-/serviceAccounts/112233445566778899000",
		"projects/_/buckets/acme-prod-backups/objects/db/2026-01-11.sql.gz",
		"projects/acme-prod",
		"/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/prod/providers/Microsoft.Storage/storageAccounts/acmeprodfiles",
		"/subscriptions/0000/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/acme-vault",
		"acme/keycloak-config",
		"acme/secretary-bot",
	} {
		if got, leftOut := Where(resource); got != resource || leftOut {
			t.Errorf("%q gives %q (left out: %v)", resource, got, leftOut)
		}
	}
}

// made is one event of the small records of the cases below.
type made struct {
	at      int // minutes from the start of the incident
	source  string
	account string // "-" for an event that names none
	ip      string
	action  string
	refused bool
}

func (m made) event() activity.Event {
	e := activity.Event{
		At: after(m.at), Source: m.source, Action: m.action, Account: m.account,
		IP: m.ip, Resource: "account 123456789012", Refused: m.refused,
	}
	if e.Source == "" {
		e.Source = activity.AWS
	}
	if e.Action == "" {
		e.Action = "sts:GetCallerIdentity"
	}
	switch e.Account {
	case "":
		e.Account = user
	case "-":
		e.Account = ""
	}
	return e
}

// after is a time so many minutes after the made-up incident began.
func after(minutes int) time.Time { return since.Add(time.Duration(minutes) * time.Minute) }

func trapUse(at int, ip string) activity.Event {
	return activity.Event{
		At: after(at), Source: activity.Trap, Action: activity.TrapKeyUsed, IP: ip,
		Resource: "acme/checkout-api, secret DEPLOY_WEBHOOK_URL",
	}
}

// short says a line in a few words: the minute, the address and why, with
// "refused" and "early" where they apply.
func short(line Line) string {
	var why []string
	for _, reason := range line.Why {
		why = append(why, string(reason))
	}
	text := fmt.Sprintf("%d %s: %s", int(line.At.Sub(since)/time.Minute), line.IP, strings.Join(why, " + "))
	if line.Refused {
		text += ", refused"
	}
	if line.Early {
		text += ", early"
	}
	return text
}

const (
	other  = "arn:aws:iam::123456789012:user/dana"
	office = "198.51.100.31"
	role   = "arn:aws:sts::123456789012:assumed-role/release-publisher/"
)

// Each case is a small made-up record of the cloud account, with the
// lines its timeline must hold and the state of the source. Times are
// minutes from the start of the incident: a time below 0 is before it.
func TestCases(t *testing.T) {
	before := made{at: -600, ip: runner}
	for _, c := range []struct {
		name   string
		events []made
		extra  []activity.Event
		own    []string
		want   State
		why    string
		lines  []string
		// asBefore, byAccount and notCompared count events.
		asBefore, byAccount, notCompared int
	}{
		{name: "only the account and the address of before",
			events: []made{before, {at: 10, ip: runner}, {at: 90, ip: runner, action: "s3:PutObject"}},
			want:   AsBefore, asBefore: 2},
		{name: "nothing done after the incident began",
			events: []made{before},
			want:   AsBefore},
		{name: "an action from a new address",
			events: []made{before, {at: 10, ip: thief}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
		{name: "a refused action from a new address is in the timeline too",
			events: []made{before, {at: 10, ip: thief, refused: true}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address, refused"}},
		{name: "a refused action from the usual address is as before",
			events: []made{before, {at: 10, ip: runner, refused: true}},
			want:   AsBefore, asBefore: 1},
		{name: "an address that was only ever refused before has not become familiar",
			events: []made{before, {at: -300, ip: thief, refused: true}, {at: 10, ip: thief}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
		{name: "an account that was only ever refused before has not become familiar",
			events: []made{before, {at: -300, ip: runner, account: other, refused: true}, {at: 10, ip: runner, account: other}},
			want:   Suspicious, lines: []string{"10 198.51.100.7: new account"}},
		{name: "the moment the incident began is after it",
			events: []made{before, {at: 0, ip: thief}},
			want:   Suspicious, lines: []string{"0 203.0.113.66: new address"}},
		{name: "the minute before the incident began is before it",
			events: []made{before, {at: -1, ip: thief}, {at: 10, ip: thief}},
			want:   AsBefore, asBefore: 1},
		{name: "an address of another account is new for this one",
			events: []made{before, {at: -500, ip: office, account: other}, {at: 10, ip: office}},
			want:   Suspicious, lines: []string{"10 198.51.100.31: new address"}},
		{name: "a new account from an address the log shows before",
			events: []made{before, {at: 10, ip: runner, account: other}},
			want:   Suspicious, lines: []string{"10 198.51.100.7: new account"}},
		{name: "a new account from a new address",
			events: []made{before, {at: 10, ip: thief, account: other}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address + new account"}},
		{name: "an account that differs only in capitals is the same account",
			events: []made{before, {at: 10, ip: runner, account: strings.ToUpper(user)}},
			want:   AsBefore, asBefore: 1},
		{name: "a role under another session name is the same account",
			events: []made{{at: -600, ip: runner, account: role + "build-4411"}, {at: 10, ip: runner, account: role + "build-4502"}},
			want:   AsBefore, asBefore: 1},
		{name: "another role is another account",
			events: []made{{at: -600, ip: runner, account: role + "build-4411"}, {at: 10, ip: runner, account: strings.Replace(role, "release-publisher", "admin", 1) + "build-4411"}},
			want:   Suspicious, lines: []string{"10 198.51.100.7: new account"}},
		{name: "an action that names no account, from an address the log shows before",
			events: []made{before, {at: 10, ip: runner, account: "-"}},
			want:   AsBefore, asBefore: 1},
		{name: "an action that names no account, from a new address",
			events: []made{before, {at: 10, ip: thief, account: "-"}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
		{name: "the team's own addresses are as before",
			events: []made{before, {at: 10, ip: "192.0.2.44"}, {at: 11, ip: thief}},
			own:    []string{"192.0.2.0/24"},
			want:   Suspicious, lines: []string{"11 203.0.113.66: new address"}, asBefore: 1},
		{name: "the team's own addresses are as before with nothing earlier too",
			events: []made{{at: 10, ip: "192.0.2.44"}},
			own:    []string{"192.0.2.0/24"},
			want:   AsBefore, asBefore: 1},
		{name: "a new account stands out from the team's own address as well",
			events: []made{before, {at: 10, ip: "192.0.2.44", account: other}},
			own:    []string{"192.0.2.0/24"},
			want:   Suspicious, lines: []string{"10 192.0.2.44: new account"}},

		{name: "nothing earlier to compare with is unknown, and the log is not listed whole",
			events: []made{{at: 10, ip: thief}, {at: 11, ip: runner}},
			want:   Unknown, why: NoBefore, notCompared: 2},
		{name: "only refused actions earlier is nothing to compare with",
			events: []made{{at: -600, ip: runner, refused: true}, {at: 10, ip: thief}},
			want:   Unknown, why: NoBefore, notCompared: 1},

		{name: "no address, and the account did the same without one before",
			events: []made{before, {at: -500, action: "s3:GetBucketAcl"}, {at: 10, action: "s3:GetBucketAcl"}},
			want:   AsBefore, asBefore: 1, byAccount: 1},
		{name: "no address, and the account did nothing like it before",
			events: []made{before, {at: -500, action: "s3:GetBucketAcl"}, {at: 10, action: "iam:CreateUser"}},
			want:   Unknown, why: NotCompared, lines: []string{"10 : no address"}, notCompared: 1},
		{name: "no address, and the account did the same before, from an address",
			events: []made{before, {at: 10}},
			want:   Unknown, why: NotCompared, lines: []string{"10 : no address"}, notCompared: 1},
		{name: "no address, and another account did the same without one before",
			events: []made{before, {at: -500, account: other, action: "s3:GetBucketAcl"}, {at: 10, action: "s3:GetBucketAcl"}},
			want:   Unknown, why: NotCompared, lines: []string{"10 : no address"}, notCompared: 1},
		{name: "no address and a new account",
			events: []made{before, {at: 10, account: other}},
			want:   Suspicious, lines: []string{"10 : new account"}},
		{name: "a log that gives no address at all cannot say that all is as before",
			events: []made{{at: -600}, {at: 10}},
			want:   Unknown, why: NoAddresses, asBefore: 1, byAccount: 1},
		{name: "what could not be compared does not hide what stands out",
			events: []made{before, {at: 10, action: "iam:CreateUser"}, {at: 11, ip: thief}},
			want:   Suspicious, lines: []string{"10 : no address", "11 203.0.113.66: new address"}, notCompared: 1},

		{name: "the use of a trap key is in the timeline",
			events: []made{before},
			extra:  []activity.Event{trapUse(20, thief)},
			want:   AsBefore, lines: []string{"20 203.0.113.66: trap key used"}},
		{name: "an address that used a trap key is never as before",
			events: []made{before, {at: -500, ip: thief}, {at: 30, ip: thief}},
			extra:  []activity.Event{trapUse(20, thief)},
			want:   Suspicious, lines: []string{"20 203.0.113.66: trap key used", "30 203.0.113.66: address used a trap key"}},
		{name: "an address that used a trap key later is not as before either",
			events: []made{before, {at: -500, ip: thief}, {at: 10, ip: thief}},
			extra:  []activity.Event{trapUse(20, thief)},
			want:   Suspicious, lines: []string{"10 203.0.113.66: address used a trap key", "20 203.0.113.66: trap key used"}},
		{name: "a trap key used before the time given: what the address did after that is early",
			events: []made{before, {at: -200, ip: thief}, {at: 10, ip: runner}},
			extra:  []activity.Event{trapUse(-300, thief)},
			want:   Suspicious, lines: []string{"-300 203.0.113.66: trap key used, early", "-200 203.0.113.66: address used a trap key + new address, early"},
			asBefore: 1},
		{name: "what a build machine did before malware on it used the trap key is what is usual",
			events: []made{before, {at: -200, ip: runner}, {at: 30, ip: runner}},
			extra:  []activity.Event{trapUse(20, runner)},
			want:   Suspicious, lines: []string{"20 198.51.100.7: trap key used", "30 198.51.100.7: address used a trap key"}},
		{name: "what an address did at the moment it used a trap key is not what is usual",
			events: []made{before, {at: -300, ip: thief}},
			extra:  []activity.Event{trapUse(-300, thief)},
			want:   Suspicious, lines: []string{"-300 203.0.113.66: address used a trap key + new address, early", "-300 203.0.113.66: trap key used, early"}},
		{name: "an address that used a trap key twice is judged from the first time",
			events: []made{before, {at: -200, ip: thief}},
			extra:  []activity.Event{trapUse(-100, thief), trapUse(-300, thief)},
			want:   Suspicious, lines: []string{"-300 203.0.113.66: trap key used, early", "-200 203.0.113.66: address used a trap key + new address, early",
				"-100 203.0.113.66: trap key used, early"}},
		{name: "an address that used a trap key stands out with nothing earlier too",
			events: []made{{at: 30, ip: thief}, {at: 31, ip: runner}},
			extra:  []activity.Event{trapUse(20, thief)},
			want:   Suspicious, lines: []string{"20 203.0.113.66: trap key used", "30 203.0.113.66: address used a trap key"}, notCompared: 1},
		{name: "a trap key of the team's own address is a trap key used",
			events: []made{before, {at: 30, ip: "192.0.2.44"}},
			extra:  []activity.Event{trapUse(20, "192.0.2.44")},
			own:    []string{"192.0.2.0/24"},
			want:   Suspicious, lines: []string{"20 192.0.2.44: trap key used", "30 192.0.2.44: address used a trap key"}},
		{name: "another source is compared with its own log",
			events: []made{before, {at: -500, ip: thief, source: activity.GitHub, account: "dana-dev"}, {at: 10, ip: thief}},
			want:   Suspicious, lines: []string{"10 203.0.113.66: new address"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			events := append([]activity.Event(nil), c.extra...)
			for _, m := range c.events {
				events = append(events, m.event())
			}
			opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
			for _, prefix := range c.own {
				opts.Own = append(opts.Own, netip.MustParsePrefix(prefix))
			}
			report, err := Of(events, opts)
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			suspicious := 0
			for _, line := range report.Lines {
				lines = append(lines, short(line))
				if line.Compared() && line.Source != activity.Trap {
					suspicious++
				}
			}
			if !reflect.DeepEqual(lines, c.lines) {
				t.Errorf("the timeline:\n got %q\nwant %q", lines, c.lines)
			}
			aws := source(t, report, activity.AWS)
			if aws.State != c.want || aws.Why != c.why {
				t.Errorf("the source is %s (%s), expected %s (%s)", aws.State, aws.Why, c.want, c.why)
			}
			if aws.Suspicious != suspicious || aws.AsBefore != c.asBefore || aws.ByAccountOnly != c.byAccount || aws.NotCompared != c.notCompared {
				t.Errorf("%d suspicious, %d as before, %d of them by account only, %d not compared; expected %d, %d, %d, %d",
					aws.Suspicious, aws.AsBefore, aws.ByAccountOnly, aws.NotCompared, suspicious, c.asBefore, c.byAccount, c.notCompared)
			}
			if aws.Judged != aws.Suspicious+aws.AsBefore+aws.NotCompared {
				t.Errorf("%d actions were judged, and %d + %d + %d are accounted for", aws.Judged, aws.Suspicious, aws.AsBefore, aws.NotCompared)
			}
			// The state of the report is that of the source, unless a
			// trap key was used.
			if want := map[bool]State{true: Suspicious, false: c.want}[report.TrapUses > 0]; report.State != want {
				t.Errorf("the report is %s, expected %s", report.State, want)
			}
		})
	}
}

func awsLog(from, to int, unread ...time.Time) keyuse.Log {
	return keyuse.Log{Source: activity.AWS, From: after(from), To: after(to), Unread: unread}
}

// The end of the time to check is 505 minutes after the incident began.
// A source is said to be as before only when its logs cover all of that
// time and hold no entry that was not read and may fall in it. What was
// found stands whatever the logs lack.
func TestNothingIsAsBeforeUnlessTheLogsCoverTheWholeTime(t *testing.T) {
	const end = 505
	if !after(end).Equal(until) {
		t.Fatalf("the end is %v", until)
	}
	usual := []made{{at: -600, ip: runner}, {at: 10, ip: runner}}
	stolen := append(append([]made(nil), usual...), made{at: 20, ip: thief})
	noTime := time.Time{}
	for _, c := range []struct {
		name    string
		events  []made
		logs    []keyuse.Log
		want    State
		why     string
		missing [][2]int
		unread  int
	}{
		{name: "one log that covers all of it", events: usual, logs: []keyuse.Log{awsLog(-900, end)}, want: AsBefore},
		{name: "a log that goes on after the end", events: usual, logs: []keyuse.Log{awsLog(-900, end+60)}, want: AsBefore},
		{name: "two logs that meet", events: usual, logs: []keyuse.Log{awsLog(-900, 200), awsLog(200, end)}, want: AsBefore},
		{name: "two logs that overlap, given the later first", events: usual, logs: []keyuse.Log{awsLog(150, end), awsLog(-900, 200)}, want: AsBefore},

		{name: "no log at all", events: usual, want: Unknown, why: NoLog, missing: [][2]int{{0, end}}},
		{name: "only the log of another source", events: usual, logs: []keyuse.Log{{Source: activity.GCP, From: after(-900), To: after(end)}},
			want: Unknown, why: NoLog, missing: [][2]int{{0, end}}},
		{name: "a log that ends before the incident began", events: usual[:1], logs: []keyuse.Log{awsLog(-900, -1)},
			want: Unknown, why: NoLog, missing: [][2]int{{0, end}}},
		{name: "a log without the time it covers", events: usual, logs: []keyuse.Log{{Source: activity.AWS}},
			want: Unknown, why: NoLog, missing: [][2]int{{0, end}}},
		{name: "a log that stops early", events: usual, logs: []keyuse.Log{awsLog(-900, 300)},
			want: Unknown, why: PartLog, missing: [][2]int{{300, end}}},
		{name: "a log that begins late", events: usual, logs: []keyuse.Log{awsLog(5, end)},
			want: Unknown, why: PartLog, missing: [][2]int{{0, 5}}},
		{name: "a gap between two logs", events: usual, logs: []keyuse.Log{awsLog(-900, 100), awsLog(160, end)},
			want: Unknown, why: PartLog, missing: [][2]int{{100, 160}}},
		{name: "a log that stops one minute early", events: usual, logs: []keyuse.Log{awsLog(-900, end-1)},
			want: Unknown, why: PartLog, missing: [][2]int{{end - 1, end}}},

		{name: "an unread entry in the time", events: usual, logs: []keyuse.Log{awsLog(-900, end, after(40))},
			want: Unknown, why: UnreadEntries, unread: 1},
		{name: "an unread entry without a time", events: usual, logs: []keyuse.Log{awsLog(-900, end, noTime)},
			want: Unknown, why: UnreadEntries, unread: 1},
		{name: "an unread entry from before the incident", events: usual, logs: []keyuse.Log{awsLog(-900, end, after(-40))}, want: AsBefore},
		{name: "an unread entry from after the end", events: usual, logs: []keyuse.Log{awsLog(-900, end+60, after(end+1))}, want: AsBefore},
		{name: "an unread entry of the log of another source", events: usual,
			logs: []keyuse.Log{awsLog(-900, end), {Source: activity.GCP, From: after(-900), To: after(end), Unread: []time.Time{after(40)}}}, want: AsBefore},

		{name: "a log read with nothing in it, that covers all of it", logs: []keyuse.Log{awsLog(-900, end)}, want: AsBefore},
		{name: "a log read with nothing in it, that stops early", logs: []keyuse.Log{awsLog(-900, 300)},
			want: Unknown, why: PartLog, missing: [][2]int{{300, end}}},

		{name: "what stands out stands, on a log that stops early", events: stolen, logs: []keyuse.Log{awsLog(-900, 300)},
			want: Suspicious, missing: [][2]int{{300, end}}},
		{name: "what stands out stands, without any log", events: stolen, want: Suspicious, missing: [][2]int{{0, end}}},
		{name: "what stands out stands, with an unread entry", events: stolen, logs: []keyuse.Log{awsLog(-900, end, after(40))},
			want: Suspicious, unread: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var events []activity.Event
			for _, m := range c.events {
				events = append(events, m.event())
			}
			report, err := Of(events, keyuse.Options{Since: since, Until: until, Logs: c.logs})
			if err != nil {
				t.Fatal(err)
			}
			aws := source(t, report, activity.AWS)
			if aws.State != c.want || aws.Why != c.why {
				t.Errorf("the source is %s (%s), expected %s (%s)", aws.State, aws.Why, c.want, c.why)
			}
			var missing [][2]int
			for _, period := range aws.Missing {
				missing = append(missing, [2]int{int(period.From.Sub(since) / time.Minute), int(period.To.Sub(since) / time.Minute)})
			}
			if !reflect.DeepEqual(missing, c.missing) || aws.Unread != c.unread {
				t.Errorf("not covered: %v, with %d unread; expected %v, with %d", missing, aws.Unread, c.missing, c.unread)
			}
		})
	}
}

// The state of a report is that of the source that needs attention
// soonest, and without a log it is not "as before".
func TestTheStateOfTheReport(t *testing.T) {
	usual := []activity.Event{made{at: -600, ip: runner}.event(), made{at: 10, ip: runner}.event()}
	gcp := keyuse.Log{Source: activity.GCP, From: after(-900), To: until}
	for _, c := range []struct {
		name   string
		events []activity.Event
		logs   []keyuse.Log
		want   State
		why    string
		rows   int
	}{
		{name: "nothing was read", want: Unknown, why: NothingRead},
		{name: "a trap key was used, and no log was read", events: []activity.Event{trapUse(20, thief)}, want: Suspicious},
		{name: "one source, as before", events: usual, logs: []keyuse.Log{awsLog(-900, 505)}, want: AsBefore, rows: 1},
		{name: "one source as before, one with a log that stops early", events: usual, logs: []keyuse.Log{awsLog(-900, 505), {Source: activity.GCP, From: after(-900), To: after(100)}},
			want: Unknown, rows: 2},
		{name: "two sources as before", events: usual, logs: []keyuse.Log{awsLog(-900, 505), gcp}, want: AsBefore, rows: 2},
		{name: "one source unknown, one suspicious", events: append(usual[:2:2], made{at: 20, ip: thief}.event()), logs: []keyuse.Log{awsLog(-900, 505), {Source: activity.GCP}},
			want: Suspicious, rows: 2},
		{name: "events of a source without a log of it", events: usual, logs: []keyuse.Log{gcp}, want: Unknown, rows: 2},
	} {
		report, err := Of(c.events, keyuse.Options{Since: since, Until: until, Logs: c.logs})
		if err != nil {
			t.Fatal(err)
		}
		if report.State != c.want || report.Why != c.why || len(report.Sources) != c.rows {
			t.Errorf("%s: the report is %s (%s) with %d sources, expected %s (%s) with %d", c.name, report.State, report.Why, len(report.Sources), c.want, c.why, c.rows)
		}
	}
}

// The sources are in the order they are named to people, whatever order
// the logs and events came in, and the listener of the trap keys is not
// among them: it keeps no log that could prove a quiet time.
func TestTheSourcesOfTheReport(t *testing.T) {
	var got []string
	for _, s := range sampleReport(t).Sources {
		got = append(got, s.Source)
	}
	if !reflect.DeepEqual(got, logged) {
		t.Errorf("got %v", got)
	}
}

// The start of the incident and the end of the time to check are
// moments. Told as the time of another place, with the events and the
// logs told that way too, they give the timeline they give in UTC, and
// the report says every time in UTC.
func TestTheTimesAreMomentsWhereverTheyAreTold(t *testing.T) {
	want, err := json.Marshal(sampleReport(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, zone := range []*time.Location{time.FixedZone("", 5*3600+1800), time.FixedZone("", -8*3600)} {
		events := sampleRecord(t)
		for i := range events {
			events[i].At = events[i].At.In(zone)
		}
		logs := sampleLogs()
		for i := range logs {
			logs[i].From, logs[i].To = logs[i].From.In(zone), logs[i].To.In(zone)
		}
		report, err := Of(events, keyuse.Options{Since: since.In(zone), Until: until.In(zone), Logs: logs})
		if err != nil {
			t.Fatal(err)
		}
		if report.Since.Location() != time.UTC || report.Until.Location() != time.UTC {
			t.Errorf("the report is from %v to %v", report.Since, report.Until)
		}
		if got, err := json.Marshal(report); err != nil || !bytes.Equal(got, want) {
			t.Errorf("the times told %s from UTC give another timeline (%v):\n%s", since.In(zone).Format("-07:00"), err, got)
		}
	}
}

func TestWhatCannotBePutInATimelineIsRefused(t *testing.T) {
	good := made{at: 10, ip: runner}.event()
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	for why, change := range map[string]func(*activity.Event){
		"no time":           func(e *activity.Event) { e.At = time.Time{} },
		"an unknown source": func(e *activity.Event) { e.Source = "somewhere" },
		"no source":         func(e *activity.Event) { e.Source = "" },
		"no action":         func(e *activity.Event) { e.Action = " " },
	} {
		bad := good
		change(&bad)
		if report, err := Of([]activity.Event{good, bad}, opts); err == nil || !strings.Contains(err.Error(), "event 2") {
			t.Errorf("an event with %s gave %v and %+v", why, err, report)
		}
	}
	for why, opts := range map[string]keyuse.Options{
		"no start":                       {Until: until},
		"no end":                         {Since: since},
		"an end before the start":        {Since: until, Until: since},
		"a log of the trap-key listener": {Since: since, Until: until, Logs: []keyuse.Log{{Source: activity.Trap}}},
	} {
		if report, err := Of(nil, opts); err == nil {
			t.Errorf("a timeline with %s was made: %+v", why, report)
		}
	}
}

// Every text of the timeline of the made-up record is one a record would
// keep, and the texts of its lines are as the timeline's own guard leaves
// them.
func TestTheTimelineOfTheMadeUpRecordHoldsNoSecret(t *testing.T) {
	texts := 0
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
			texts++
			if activity.Clean(v) != v {
				t.Errorf("the timeline holds a text the record would not keep: %q", v)
			}
		}
	}
	report := sampleReport(t)
	out, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var all any
	if err := json.Unmarshal(out, &all); err != nil {
		t.Fatal(err)
	}
	walk(all)
	if texts < 100 {
		t.Fatalf("only %d texts were looked at", texts)
	}
	for _, line := range report.Lines {
		where, leftOut := place(line.Resource)
		if operation(line.Action) != line.Action || identity(line.Account) != line.Account || where != line.Resource || leftOut {
			t.Errorf("a line holds a text that the guard would not leave as it is: %+v", line)
		}
	}
}
