package timeline

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
)

// Everything below is made up: the accounts, the addresses and what was
// done. No event holds a key: an action is known by the name of its
// operation.

// actor is who the made-up build of each log acts as.
var actor = map[string]string{
	activity.GitHub: "acme-build-bot",
	activity.AWS:    user,
	activity.GCP:    "deploy@acme-prod.iam.gserviceaccount.com",
	activity.Azure:  "3f2a1b0c-0000-4000-8000-0000000000aa",
}

// usualAction is something the made-up build of each log does every day.
var usualAction = map[string]string{
	activity.GitHub: "git.clone",
	activity.AWS:    "sts:GetCallerIdentity",
	activity.GCP:    "storage.objects.get",
	activity.Azure:  "Microsoft.Web/sites/read",
}

// stolen is the record of a log in which the build did its usual action
// from its own address before the incident, and one more action was done
// in its name after it, from the given address.
func stolen(source, action, ip string, refused bool) []activity.Event {
	return []activity.Event{
		made{at: -600, source: source, account: actor[source], ip: runner, action: usualAction[source]}.event(),
		made{at: 10, source: source, account: actor[source], ip: ip, action: action, refused: refused}.event(),
	}
}

// listed makes the timeline of a record that must give one line, and
// returns the line.
func listed(t *testing.T, events []activity.Event) Line {
	t.Helper()
	report, err := Of(events, keyuse.Options{Since: since, Until: until, Logs: whole()})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Lines) != 1 {
		t.Fatalf("%d lines: %+v", len(report.Lines), report.Lines)
	}
	return report.Lines[0]
}

// One action of each of the four kinds, in each of the four logs, as the
// log names it: done from an address the account never used, it is in
// the timeline for that, and the line says which kind it is.
func TestAnActionThatSpreadsAnAttackIsSaidToBeOne(t *testing.T) {
	for _, c := range []struct {
		source, action string
		want           Spread
	}{
		// A new key.
		{activity.GitHub, "public_key.create", KeyMade},
		{activity.GitHub, "personal_access_token.access_granted", KeyMade},
		{activity.AWS, "iam:CreateAccessKey", KeyMade},
		{activity.AWS, "iam:CreateLoginProfile", KeyMade},
		{activity.GCP, "google.iam.admin.v1.CreateServiceAccountKey", KeyMade},
		{activity.GCP, "google.api.apikeys.v2.ApiKeys.CreateKey", KeyMade},
		{activity.Azure, "Microsoft.Storage/storageAccounts/regenerateKey/action", KeyMade},
		{activity.Azure, "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write", KeyMade},
		// A new member.
		{activity.GitHub, "org.add_member", MemberAdded},
		{activity.GitHub, "org.invite_member", MemberAdded},
		{activity.GitHub, "repo.add_member", MemberAdded},
		{activity.AWS, "iam:CreateUser", MemberAdded},
		{activity.GCP, "google.iam.admin.v1.CreateServiceAccount", MemberAdded},
		{activity.GCP, "cloudresourcemanager:SetIamPolicy", MemberAdded},
		{activity.Azure, "Microsoft.Authorization/roleAssignments/write", MemberAdded},
		// A code push.
		{activity.GitHub, "git.push", CodePushed},
		{activity.GitHub, "pull_request.merge", CodePushed},
		{activity.AWS, "codecommit:GitPush", CodePushed},
		{activity.AWS, "lambda:UpdateFunctionCode20150331v2", CodePushed},
		{activity.GCP, "google.cloud.run.v2.Services.UpdateService", CodePushed},
		{activity.Azure, "Microsoft.Web/sites/publish/action", CodePushed},
		// A package release.
		{activity.GitHub, "packages.package_published", PackageReleased},
		{activity.GitHub, "packages.package_version_published", PackageReleased},
		{activity.AWS, "codeartifact:PublishPackageVersion", PackageReleased},
		{activity.AWS, "ecr:PutImage", PackageReleased},
		{activity.GCP, "artifactregistry:Docker-PutManifest", PackageReleased},
		{activity.Azure, "Microsoft.ContainerRegistry/registries/push/write", PackageReleased},
	} {
		line := listed(t, stolen(c.source, c.action, thief, false))
		if line.Action != c.action || line.Source != c.source || !reflect.DeepEqual(line.Why, []Reason{NewAddress}) {
			t.Errorf("%s %s: the line is %+v", c.source, c.action, line)
		}
		if line.Spread != c.want || !line.MayHaveSpread() {
			t.Errorf("%s %s is said to be %q (may have spread: %v), expected %q", c.source, c.action, line.Spread, line.MayHaveSpread(), c.want)
		}

		// Refused, it is of the same kind, and spread nothing.
		refused := listed(t, stolen(c.source, c.action, thief, true))
		if refused.Spread != c.want || refused.MayHaveSpread() || !refused.Refused {
			t.Errorf("%s %s, refused, is said to be %q (may have spread: %v)", c.source, c.action, refused.Spread, refused.MayHaveSpread())
		}
	}
}

// What a thief does to look around, and what undoes a key or a member,
// is listed like before and is of no kind. Neither is an operation whose
// name only reads like one of the four, or that belongs to another log.
func TestAnOrdinaryActionIsOfNoKind(t *testing.T) {
	for source, actions := range map[string][]string{
		activity.GitHub: {
			"git.clone", "git.fetch", "repo.access", "repo.create", "hook.create", "org.remove_member", "team.remove_member",
			"public_key.delete", "personal_access_token.access_revoked", "org.update_actions_secret", "workflows.created_workflow_run",
			// Nearly the name of one.
			"git.pushed", "git.push_protection", "org.add_member_note", "x.git.push", "push",
			// An operation of another log.
			"iam:CreateAccessKey", "Microsoft.Authorization/roleAssignments/write",
		},
		activity.AWS: {
			"sts:GetCallerIdentity", "sts:AssumeRole", "iam:ListUsers", "iam:ListAccessKeys", "iam:GetAccessKeyLastUsed", "iam:DeleteAccessKey",
			"iam:DeleteUser", "s3:GetObject", "s3:PutObject", "kms:Decrypt", "kms:GenerateDataKey", "secretsmanager:GetSecretValue",
			"ecr:BatchGetImage", "lambda:GetFunction20150331v2", "codecommit:GitPull",
			"CreateAccessKey", "iam:CreateAccessKeys", "sso:CreateAccessKey", "lambda:UpdateFunctionCode",
			"git.push", "org.add_member",
		},
		activity.GCP: {
			"storage.objects.get", "storage.objects.create", "google.iam.admin.v1.ListServiceAccountKeys",
			"google.iam.admin.v1.DeleteServiceAccountKey", "google.iam.admin.v1.GetServiceAccount", "cloudresourcemanager:GetIamPolicy",
			"artifactregistry:Docker-GetManifest", "google.cloud.run.v2.Services.GetService",
			"SetIamPolicy", "CreateServiceAccountKey", "git.push",
		},
		activity.Azure: {
			"Microsoft.Web/sites/read", "Microsoft.Web/sites/write", "Microsoft.Storage/storageAccounts/read",
			"Microsoft.Storage/storageAccounts/listKeys/action", "Microsoft.Authorization/roleAssignments/delete",
			"Microsoft.Authorization/roleAssignments/read", "Microsoft.ContainerRegistry/registries/pull/read",
			"regenerateKey/action", "Microsoft.Storage/storageAccounts/regenerateKey", "iam:CreateUser",
		},
	} {
		for _, action := range actions {
			line := listed(t, stolen(source, action, thief, false))
			if line.Action != action || !reflect.DeepEqual(line.Why, []Reason{NewAddress}) {
				t.Errorf("%s %s: the line is %+v", source, action, line)
			}
			if line.Spread != "" || line.MayHaveSpread() {
				t.Errorf("%s %s is said to be %q", source, action, line.Spread)
			}
		}
	}

	// The use of a trap key is of no kind either, and is not written as
	// one: a line of no kind has no place for it.
	line := listed(t, []activity.Event{trapUse(20, thief)})
	if line.Spread != "" || line.MayHaveSpread() {
		t.Errorf("the use of a trap key is said to be %q", line.Spread)
	}
	out, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "could_spread") {
		t.Errorf("a line of no kind is written as %s", out)
	}
	out, err = json.Marshal(listed(t, stolen(activity.GitHub, "git.push", thief, false)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"could_spread":"code push"`) {
		t.Errorf("a code push is written as %s", out)
	}
}

// The kind is told from the name of the operation as the timeline keeps
// it: in capitals or small letters, as Azure writes one operation in two
// ways, and also when something that stood after the name was removed.
func TestTheKindGoesByTheNameOfTheOperation(t *testing.T) {
	for _, c := range []struct {
		source, action, kept string
		want                 Spread
	}{
		{activity.Azure, "MICROSOFT.STORAGE/STORAGEACCOUNTS/REGENERATEKEY/ACTION", "MICROSOFT.STORAGE/STORAGEACCOUNTS/REGENERATEKEY/ACTION", KeyMade},
		{activity.Azure, "microsoft.authorization/roleassignments/write", "microsoft.authorization/roleassignments/write", MemberAdded},
		{activity.AWS, "iam:CreateAccessKey " + accessKey, "iam:CreateAccessKey [removed]", KeyMade},
		{activity.GitHub, "git.push (forced)", "git.push [removed]", CodePushed},
		{activity.AWS, "iam:CreateAccessKey/" + accessKey, "iam:CreateAccessKey [removed]", KeyMade},
		// What is left of a name that was cut short is not the name.
		{activity.AWS, "iam:Create AccessKey", "iam:Create [removed]", ""},
		{activity.AWS, accessKey, "[removed]", ""},
	} {
		line := listed(t, stolen(c.source, c.action, thief, false))
		if line.Action != c.kept || line.Spread != c.want {
			t.Errorf("%s %q is kept as %q and said to be %q, expected %q and %q", c.source, c.action, line.Action, line.Spread, c.kept, c.want)
		}
	}
}

// The kind changes nothing about what is in the timeline or why. A new
// key made from the build's own address is as before and is not listed;
// the same record with a harmless action in its place gives the same
// timeline, but for the name of the action and its kind; and the check of
// an exposed key reads the record as it did.
func TestTheKindHasNoPartInWhatIsListed(t *testing.T) {
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}

	// From the usual address, by the usual account: as before.
	for _, action := range []string{"iam:CreateAccessKey", "iam:CreateUser", "codecommit:GitPush", "ecr:PutImage"} {
		report, err := Of(stolen(activity.AWS, action, runner, false), opts)
		if err != nil {
			t.Fatal(err)
		}
		if aws := source(t, report, activity.AWS); len(report.Lines) != 0 || aws.State != AsBefore || aws.AsBefore != 1 {
			t.Errorf("%s from the build's own address: %d lines, and the source is %+v", action, len(report.Lines), aws)
		}
	}

	// A record of every way a line gets into a timeline, once with
	// actions that spread an attack and once with harmless ones.
	record := func(key, member, push string) []activity.Event {
		return []activity.Event{
			made{at: -600, ip: runner}.event(),
			made{at: -590, ip: runner, source: activity.GitHub, account: "acme-build-bot", action: "git.clone"}.event(),
			trapUse(5, thief),
			made{at: 10, ip: thief, action: key}.event(),
			made{at: 11, ip: thief, action: key, refused: true}.event(),
			made{at: 12, ip: runner, account: other, action: member}.event(),
			made{at: 13, ip: "192.0.2.44", action: key}.event(),
			made{at: 14, ip: runner, action: key}.event(),
			made{at: 20, source: activity.GitHub, account: "acme-build-bot", action: push}.event(),
		}
	}
	spreading := record("iam:CreateAccessKey", "iam:CreateUser", "git.push")
	given := append([]activity.Event(nil), spreading...)
	with, err := Of(spreading, opts)
	if err != nil {
		t.Fatal(err)
	}
	without, err := Of(record("iam:ListUsers", "iam:GetUser", "git.fetch"), opts)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, line := range with.Lines {
		kind := string(line.Spread)
		if kind != "" && !line.MayHaveSpread() {
			kind += ", refused"
		}
		got = append(got, short(line)+" = "+kind)
	}
	want := []string{
		"5 203.0.113.66: trap key used = ",
		"10 203.0.113.66: address used a trap key + new address = new key",
		"11 203.0.113.66: address used a trap key + new address, refused = new key, refused",
		"12 198.51.100.7: new account = new member",
		"13 192.0.2.44: new address = new key",
		"20 : no address = code push",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the timeline:\n got %q\nwant %q", got, want)
	}
	if open := with.Lines[len(with.Lines)-1]; open.Compared() || !open.MayHaveSpread() {
		t.Errorf("a push without an address: %+v", open)
	}

	// The new key that the build made from its own address is as before,
	// and is no line. It is kept apart, and nothing else is.
	if len(without.Unlisted) != 0 || len(with.Unlisted) != 1 || with.Unlisted[0].Spread != KeyMade || with.Unlisted[0].IP != runner {
		t.Errorf("apart from the timeline: %+v, and with harmless actions %+v", with.Unlisted, without.Unlisted)
	}
	with.Unlisted = without.Unlisted
	// Whom a new key or a new member is followed for goes by the kind too.
	with.Followed = without.Followed

	// Without the names of the actions and their kinds, the two
	// timelines are one.
	for _, report := range []*Report{&with, &without} {
		for i := range report.Lines {
			if report.Lines[i].Source != activity.Trap {
				report.Lines[i].Action, report.Lines[i].Spread = "", ""
			}
		}
	}
	if !reflect.DeepEqual(with, without) {
		t.Errorf("the timeline of actions that spread an attack differs from that of harmless ones:\n%+v\n%+v", with, without)
	}

	// The record is as it was given, and the check of the key that made
	// the new one says what it said: used from an unfamiliar address.
	if !reflect.DeepEqual(spreading, given) {
		t.Errorf("the timeline changed the record")
	}
	for i := range spreading {
		if spreading[i].Source == activity.AWS && spreading[i].Account == user {
			spreading[i].KeyID = accessKey
		}
	}
	uses, err := keyuse.Check(spreading, []keyuse.Key{{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: accessKey}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if f := uses.Findings[0]; f.State != keyuse.Unfamiliar || f.Uses != 4 || len(f.Unfamiliar) != 2 || f.AsBefore != 1 {
		t.Errorf("the check of the key gives %s: %d uses, %d unfamiliar places, %d as before", f.State, f.Uses, len(f.Unfamiliar), f.AsBefore)
	}
}

// The made-up record: the thief's push, the member added without an
// address, the role the thief asked for and was refused, and the push of
// the member that was added.
func TestTheKindsOfTheMadeUpRecord(t *testing.T) {
	var got []string
	for _, line := range sampleReport(t).Lines {
		if line.Spread != "" {
			got = append(got, line.At.Format("15:04:05")+" "+line.Action+": "+string(line.Spread)+map[bool]string{true: "", false: ", refused"}[line.MayHaveSpread()])
		}
	}
	want := []string{
		"10:34:52 git.push: code push",
		"10:40:00 org.add_member: new member",
		"10:42:30 Microsoft.Authorization/roleAssignments/write: new member, refused",
		"11:15:30 git.push: code push",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// The list of operations: every log but the trap-key listener's has
// operations of each of the four kinds, each operation is of one kind,
// and each is a name that the timeline keeps whole, so that it can be
// found.
func TestTheListOfOperationsThatSpreadAnAttack(t *testing.T) {
	if want := []Spread{"new key", "new member", "code push", "package release"}; !reflect.DeepEqual(Spreads, want) {
		t.Errorf("the kinds are %q", Spreads)
	}
	var sources []string
	for source := range spreading {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	if want := []string{activity.AWS, activity.Azure, activity.GCP, activity.GitHub}; !reflect.DeepEqual(sources, want) {
		t.Errorf("the list has operations of %q", sources)
	}
	for source, byKind := range spreading {
		names := 0
		for _, kind := range Spreads {
			if len(byKind[kind]) == 0 {
				t.Errorf("%s has no operation that is a %s", source, kind)
			}
			for _, name := range byKind[kind] {
				names++
				if got := operation(name); got != name {
					t.Errorf("%s %s is kept as %q, and would not be found", source, name, got)
				}
				if got := spread(source, name); got != kind {
					t.Errorf("%s %s is a %s in the list and is said to be %q", source, name, kind, got)
				}
				if line := listed(t, stolen(source, name, thief, false)); line.Spread != kind {
					t.Errorf("%s %s in a timeline is said to be %q, expected %q", source, name, line.Spread, kind)
				}
			}
		}
		if len(byKind) != len(Spreads) {
			t.Errorf("%s has operations of %d kinds", source, len(byKind))
		}
		// A name under two kinds, or twice in different letters, would be
		// one entry here.
		if len(kinds[source]) != names {
			t.Errorf("%s: %d names are listed, and %d different ones", source, names, len(kinds[source]))
		}
	}
	if spread(activity.Trap, activity.TrapKeyUsed) != "" || spread("", "git.push") != "" || spread(activity.GitHub, "") != "" {
		t.Errorf("something is of a kind without a log or a name")
	}
}
