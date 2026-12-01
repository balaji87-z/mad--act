package timeline

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
)

// did is one event of the small made-up records below: so many minutes
// after the incident began, in the log of a source, an operation by an
// account from an address, done to something.
func did(at int, source, action, account, ip, resource string) activity.Event {
	return activity.Event{At: after(at), Source: source, Action: action, Account: account, IP: ip, Resource: resource}
}

// The accounts and what they usually do, in the log of each source.
const (
	bot       = "acme-build-bot"
	builder   = "deploy@acme-prod.iam.gserviceaccount.com"
	principal = "3f2a1b0c-0000-4000-8000-0000000000aa"
	helper    = "arn:aws:iam::123456789012:user/ops-helper"
)

// usually is what the build did at each source ten hours before the
// incident began, from its own machine: what the later actions are
// compared with.
func usually() []activity.Event {
	return []activity.Event{
		did(-600, activity.GitHub, "git.push", bot, runner, "acme/checkout-api"),
		did(-600, activity.AWS, "sts:GetCallerIdentity", user, runner, "account 123456789012"),
		did(-600, activity.GCP, "storage.objects.create", builder, runner, "projects/_/buckets/acme-prod-site/objects/app.js"),
		did(-600, activity.Azure, "Microsoft.Web/sites/write", principal, runner, "/subscriptions/0000/resourceGroups/prod/providers/Microsoft.Web/sites/acme-shop"),
	}
}

func followed(t *testing.T, events []activity.Event) Report {
	t.Helper()
	report, err := Of(events, keyuse.Options{Since: since, Until: until, Logs: whole()})
	if err != nil {
		t.Fatal(err)
	}
	if report.Followed == nil {
		t.Errorf("what is followed is no list")
	}
	for _, f := range report.Followed {
		// What holds of every entry: it is made by an action of a kind
		// that went through, its trail says what its actions are, and
		// they come in the order they happened, none before the first
		// action that made it.
		switch {
		case len(f.By) == 0 || f.Actions == nil,
			f.Trail == Unnamed && (f.Account != "" || len(f.Actions) != 0 || len(f.By) != 1 || f.Before != 0),
			f.Trail == Silent && (f.Account == "" || len(f.Actions) != 0),
			f.Trail == Acted && (f.Account == "" || len(f.Actions) == 0),
			f.Trail != Unnamed && f.Trail != Silent && f.Trail != Acted:
			t.Errorf("followed: %+v", f)
		}
		for i, making := range f.By {
			if !makes(making.Spread) || making.Spread != spread(f.Source, making.Action) || i > 0 && making.At.Before(f.By[i-1].At) {
				t.Errorf("made by %+v", making)
			}
		}
		for i, action := range f.Actions {
			if action.At.Before(f.By[0].At) || i > 0 && action.At.Before(f.Actions[i-1].At) || action.Spread != spread(f.Source, action.Action) {
				t.Errorf("%s did afterwards: %+v", f.Account, action)
			}
		}
	}
	return report
}

// trail says an entry in a few words: "aws user ops-helper: acted
// afterwards, 2 before, 12 iam:ListUsers + 14 s3:GetObject (refused)".
func trail(f Followed) string {
	var by, actions []string
	for _, making := range f.By {
		by = append(by, fmt.Sprintf("%d %s", int(making.At.Sub(since).Minutes()), making.Action))
	}
	for _, action := range f.Actions {
		text := fmt.Sprintf("%d %s", int(action.At.Sub(since).Minutes()), action.Action)
		if action.Refused {
			text += " (refused)"
		}
		if action.Listed {
			text += " (line)"
		}
		actions = append(actions, text)
	}
	return fmt.Sprintf("%s %s by %s: %s, %d before, %s", f.Source, f.Account, strings.Join(by, " + "), f.Trail, f.Before, strings.Join(actions, " + "))
}

func trails(report Report) []string {
	out := []string{}
	for _, f := range report.Followed {
		out = append(out, trail(f))
	}
	return out
}

// The made-up record: the member that the thief added clones two
// projects from the thief's address and pushes to one from another. The
// role that Azure refused made nothing, and nothing is followed from it.
func TestTheMadeUpRecordFollowsTheNewMember(t *testing.T) {
	report := sampleReport(t)
	if len(report.Followed) != 1 {
		t.Fatalf("followed: %+v", report.Followed)
	}
	f := report.Followed[0]
	if f.Source != activity.GitHub || f.Account != "new-helper-9" || f.Trail != Acted || f.Before != 0 || len(f.By) != 1 || len(f.Actions) != 3 {
		t.Fatalf("followed: %+v", f)
	}
	if by := f.By[0]; by.Action != "org.add_member" || by.Account != bot || by.IP != "" || by.Resource != "acme, user new-helper-9" ||
		by.Spread != MemberAdded || !by.Listed || !by.At.Equal(after(65)) {
		t.Errorf("made by %+v", by)
	}
	var got []string
	for _, action := range f.Actions {
		got = append(got, fmt.Sprintf("%s %s on %s by %s from %s, %q, line %v, refused %v", action.At.Format("15:04:05"), action.Action, action.Resource,
			action.Account, action.IP, action.Spread, action.Listed, action.Refused))
	}
	want := []string{
		`10:46:10 git.clone on acme/checkout-api by new-helper-9 from 203.0.113.66, "", line true, refused false`,
		`10:47:05 git.clone on acme/billing-api by new-helper-9 from 203.0.113.66, "", line true, refused false`,
		`11:15:30 git.push on acme/billing-api by new-helper-9 from 192.0.2.44, "code push", line true, refused false`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("afterwards:\n got %q\nwant %q", got, want)
	}
}

// Whom an action added or made a key for is read from what it was done
// to, in the form each log names an account there, and whoever acts
// later is that account or is not.
func TestWhoIsFollowed(t *testing.T) {
	const (
		serviceAccount = "new-sa@acme-prod.iam.gserviceaccount.com"
		subscription   = "/subscriptions/00000000-0000-4000-8000-000000000001"
	)
	for _, c := range []struct {
		name           string
		source, action string
		by, to         string
		later          string
		trail          Trail
		account        string
	}{
		// GitHub names the person after the organisation.
		{name: "a member of an organisation", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, user new-helper-9",
			later: "new-helper-9", trail: Acted, account: "new-helper-9"},
		{name: "a login in other letters", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, user new-helper-9",
			later: "New-Helper-9", trail: Acted, account: "new-helper-9"},
		{name: "a person alone", source: activity.GitHub, action: "org.add_outside_collaborator", by: bot, to: "user New-Helper-9",
			later: "new-helper-9", trail: Acted, account: "New-Helper-9"},
		{name: "an app", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, user release-app[bot]",
			later: "release-app[bot]", trail: Acted, account: "release-app[bot]"},
		{name: "a token of a person", source: activity.GitHub, action: "personal_access_token.access_granted", by: "acme-owner", to: "acme, user dana-dev",
			later: "dana-dev", trail: Acted, account: "dana-dev"},
		{name: "a login that begins the same", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, user new-helper-9",
			later: "new-helper-90", trail: Silent, account: "new-helper-9"},
		{name: "a login that ends the same", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, user new-helper-9",
			later: "helper-9", trail: Silent, account: "new-helper-9"},
		{name: "an organisation alone", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme", later: "acme", trail: Unnamed},
		{name: "a project", source: activity.GitHub, action: "repo.add_member", by: bot, to: "acme/checkout-api", later: "checkout-api", trail: Unnamed},
		{name: "a team", source: activity.GitHub, action: "team.add_member", by: bot, to: "team release-managers", later: "release-managers", trail: Unnamed},
		{name: "a word that ends in user", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, poweruser new-helper-9", later: "new-helper-9", trail: Unnamed},
		{name: "a person and more", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, user new-helper-9, role admin", later: "new-helper-9", trail: Unnamed},
		{name: "the ID of a key for a login", source: activity.GitHub, action: "org.add_member", by: bot, to: "acme, user " + accessKey, later: accessKey, trail: Unnamed},

		// AWS names the user or the role, by a word or by an ARN.
		{name: "a user", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper", later: helper, trail: Acted, account: "user ops-helper"},
		{name: "a key for a user", source: activity.AWS, action: "iam:CreateAccessKey", by: user, to: "user ops-helper", later: helper, trail: Acted, account: "user ops-helper"},
		{name: "a password for a user", source: activity.AWS, action: "iam:CreateLoginProfile", by: user, to: "user ops-helper", later: helper, trail: Acted, account: "user ops-helper"},
		{name: "a user under a path", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper",
			later: "arn:aws:iam::123456789012:user/teams/ops/ops-helper", trail: Acted, account: "user ops-helper"},
		{name: "a user in other letters", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user Ops-Helper",
			later: "ARN:AWS:IAM::123456789012:USER/OPS-HELPER", trail: Acted, account: "user Ops-Helper"},
		{name: "a user named by an ARN", source: activity.AWS, action: "iam:CreateUser", by: user, to: helper, later: helper, trail: Acted, account: helper},
		{name: "a user in a part of AWS of its own", source: activity.AWS, action: "iam:CreateUser", by: "arn:aws-us-gov:iam::123456789012:user/ci-deploy", to: "user ops-helper",
			later: "arn:aws-us-gov:iam::123456789012:user/ops-helper", trail: Acted, account: "user ops-helper"},
		{name: "a role", source: activity.AWS, action: "iam:CreateRole", by: user, to: "role deploy-admin",
			later: "arn:aws:sts::123456789012:assumed-role/deploy-admin/build-7", trail: Acted, account: "role deploy-admin"},
		{name: "a role made by a role", source: activity.AWS, action: "iam:CreateRole", by: role + "build-4411", to: "role deploy-admin",
			later: "arn:aws:sts::123456789012:assumed-role/deploy-admin/build-7", trail: Acted, account: "role deploy-admin"},
		{name: "a user made by what is in no account", source: activity.AWS, action: "iam:CreateUser", by: "cloudformation.amazonaws.com", to: "user ops-helper",
			later: helper, trail: Acted, account: "user ops-helper"},
		{name: "a user of the same name in another account", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper",
			later: "arn:aws:iam::999999999999:user/ops-helper", trail: Silent, account: "user ops-helper"},
		{name: "an ARN of another account", source: activity.AWS, action: "iam:CreateUser", by: user, to: "arn:aws:iam::999999999999:user/ops-helper",
			later: helper, trail: Silent, account: "arn:aws:iam::999999999999:user/ops-helper"},
		{name: "a user whose name is longer", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper",
			later: helper + "-2", trail: Silent, account: "user ops-helper"},
		{name: "a path that ends in the name", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper",
			later: "arn:aws:iam::123456789012:user/ops-helper/dana", trail: Silent, account: "user ops-helper"},
		{name: "a role of the name of a user", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper",
			later: "arn:aws:sts::123456789012:assumed-role/ops-helper/build-7", trail: Silent, account: "user ops-helper"},
		{name: "a user of the name of a role", source: activity.AWS, action: "iam:CreateRole", by: user, to: "role deploy-admin",
			later: "arn:aws:iam::123456789012:user/deploy-admin", trail: Silent, account: "role deploy-admin"},
		{name: "a role that is named and not taken on", source: activity.AWS, action: "iam:CreateRole", by: user, to: "role deploy-admin",
			later: "arn:aws:iam::123456789012:role/deploy-admin", trail: Silent, account: "role deploy-admin"},
		{name: "a role that is named, of the name of a user", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user deploy-admin",
			later: "arn:aws:iam::123456789012:role/deploy-admin", trail: Silent, account: "user deploy-admin"},
		{name: "an ARN of the user and more", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper",
			later: helper + " (console)", trail: Silent, account: "user ops-helper"},
		{name: "a key for whoever asks", source: activity.AWS, action: "iam:CreateAccessKey", by: user, to: "account 123456789012", later: user, trail: Unnamed},
		{name: "a key pair", source: activity.AWS, action: "ec2:CreateKeyPair", by: user, to: "instance i-0abc1234", later: "i-0abc1234", trail: Unnamed},
		{name: "a word that ends in user, in the words of AWS", source: activity.AWS, action: "iam:CreateUser", by: user, to: "poweruser ops-helper", later: helper, trail: Unnamed},
		{name: "a user and more", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user ops-helper, group admins", later: helper, trail: Unnamed},
		{name: "an ARN and more", source: activity.AWS, action: "iam:CreateUser", by: user, to: helper + ", group admins", later: helper, trail: Unnamed},
		{name: "a group", source: activity.AWS, action: "iam:CreateUser", by: user, to: "group ops-helper", later: helper, trail: Unnamed},
		{name: "the ID of a key for a name", source: activity.AWS, action: "iam:CreateUser", by: user, to: "user " + accessKey,
			later: "arn:aws:iam::123456789012:user/" + accessKey, trail: Unnamed},

		// Google Cloud names a service account by its address, or by a
		// number that no later action is done by.
		{name: "a key of a service account", source: activity.GCP, action: "google.iam.admin.v1.CreateServiceAccountKey", by: builder,
			to: "projects/-/serviceAccounts/" + serviceAccount, later: serviceAccount, trail: Acted, account: serviceAccount},
		{name: "a service account in other letters", source: activity.GCP, action: "google.iam.admin.v1.CreateServiceAccountKey", by: builder,
			to: "//iam.googleapis.com/projects/acme-prod/serviceAccounts/New-SA@acme-prod.iam.gserviceaccount.com", later: serviceAccount, trail: Acted,
			account: "New-SA@acme-prod.iam.gserviceaccount.com"},
		{name: "who may act as a service account", source: activity.GCP, action: "google.iam.admin.v1.SetIAMPolicy", by: builder,
			to: "projects/acme-prod/serviceAccounts/" + serviceAccount, later: serviceAccount, trail: Acted, account: serviceAccount},
		{name: "another service account", source: activity.GCP, action: "google.iam.admin.v1.CreateServiceAccountKey", by: builder,
			to: "projects/-/serviceAccounts/" + serviceAccount, later: "old-" + serviceAccount, trail: Silent, account: serviceAccount},
		{name: "a service account by its number", source: activity.GCP, action: "google.iam.admin.v1.CreateServiceAccountKey", by: builder,
			to: "projects/-/serviceAccounts/112233445566778899000", later: "112233445566778899000", trail: Unnamed},
		{name: "a project", source: activity.GCP, action: "cloudresourcemanager:SetIamPolicy", by: builder, to: "projects/acme-prod", later: "acme-prod", trail: Unnamed},
		{name: "an address that is no service account", source: activity.GCP, action: "google.iam.admin.v1.CreateServiceAccount", by: builder,
			to: "projects/acme-prod/members/" + serviceAccount, later: serviceAccount, trail: Unnamed},

		// Azure names what was made by a path, and who acts by an ID.
		{name: "a role of Azure", source: activity.Azure, action: "Microsoft.Authorization/roleAssignments/write", by: principal,
			to: subscription + "/providers/Microsoft.Authorization/roleAssignments/00000000-0000-4000-8000-0000000000d1", later: "00000000-0000-4000-8000-0000000000d1", trail: Unnamed},
		{name: "an identity of Azure", source: activity.Azure, action: "Microsoft.ManagedIdentity/userAssignedIdentities/write", by: principal,
			to: subscription + "/resourceGroups/prod/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer", later: "deployer", trail: Unnamed},
		{name: "a user in the words of AWS, in the log of Azure", source: activity.Azure, action: "Microsoft.Authorization/roleAssignments/write", by: principal,
			to: "user ops-helper", later: helper, trail: Unnamed},
	} {
		events := append(usually(),
			did(10, c.source, c.action, c.by, thief, c.to),
			did(20, c.source, usualAction[c.source], c.later, thief, ""))
		report := followed(t, events)
		if len(report.Followed) != 1 {
			t.Errorf("%s: followed %q", c.name, trails(report))
			continue
		}
		f := report.Followed[0]
		if f.Trail != c.trail || f.Account != c.account || f.Source != c.source || len(f.By) != 1 || f.By[0].Action != c.action || !f.By[0].Listed {
			t.Errorf("%s: %s", c.name, trail(f))
		}
		if c.trail != Acted {
			continue
		}
		if len(f.Actions) != 1 || f.Actions[0].Account != c.later || f.Actions[0].Action != usualAction[c.source] || !f.Actions[0].Listed || f.Actions[0].IP != thief {
			t.Errorf("%s: afterwards %+v", c.name, f.Actions)
		}

		// The same later action in the log of another source is by another
		// account, whatever it is called.
		elsewhere := activity.GitHub
		if c.source == activity.GitHub {
			elsewhere = activity.AWS
		}
		events[len(events)-1].Source, events[len(events)-1].Action = elsewhere, usualAction[elsewhere]
		if report := followed(t, events); len(report.Followed) != 1 || report.Followed[0].Trail != Silent {
			t.Errorf("%s, with the later action at %s: %q", c.name, elsewhere, trails(report))
		}
	}
}

// Two mentions are of one account when the name and the kind are the
// same, and the AWS account where both say it.
func TestTwoMentionsOfOneAccount(t *testing.T) {
	const here, there = "123456789012", "999999999999"
	for _, c := range []struct {
		name string
		p, q party
		same bool
	}{
		{"a login", party{name: "new-helper-9"}, party{name: "new-helper-9"}, true},
		{"two logins", party{name: "new-helper-9"}, party{name: "new-helper-90"}, false},
		{"no account", party{}, party{}, false},
		{"a user in one account", party{kind: "user", name: "ops-helper", home: here}, party{kind: "user", name: "ops-helper", home: here}, true},
		{"a user in two accounts", party{kind: "user", name: "ops-helper", home: here}, party{kind: "user", name: "ops-helper", home: there}, false},
		{"a user and a role", party{kind: "user", name: "ops-helper", home: here}, party{kind: "role", name: "ops-helper", home: here}, false},
		{"a user whose account the first does not say", party{kind: "user", name: "ops-helper"}, party{kind: "user", name: "ops-helper", home: here}, true},
		{"a user whose account the second does not say", party{kind: "user", name: "ops-helper", home: here}, party{kind: "user", name: "ops-helper"}, true},
		{"a user and a role, in no account that is said", party{kind: "user", name: "ops-helper"}, party{kind: "role", name: "ops-helper"}, false},
	} {
		if c.p.same(c.q) != c.same || c.q.same(c.p) != c.same {
			t.Errorf("%s: %+v and %+v are the same: %v and %v", c.name, c.p, c.q, c.p.same(c.q), c.q.same(c.p))
		}
	}
}

// What follows is what the account did from the first action that made
// it on: that action is not among it, what the account did earlier is
// counted, and what it did later is there whether it went through, stands
// out, or came after the end of the time to check.
func TestWhatFollowsIsFromTheMakingOn(t *testing.T) {
	end := int(until.Sub(since).Minutes())
	for _, c := range []struct {
		name   string
		events []activity.Event
		want   []string
	}{
		{
			name: "a user that is new to the record",
			events: []activity.Event{
				did(10, activity.AWS, "iam:CreateUser", user, thief, "user ops-helper"),
				did(12, activity.AWS, "iam:ListUsers", helper, thief, "account 123456789012"),
				did(14, activity.AWS, "s3:GetObject", helper, runner, "arn:aws:s3:::acme-builds/app.tgz"),
			},
			want: []string{"aws user ops-helper by 10 iam:CreateUser: acted afterwards, 0 before, 12 iam:ListUsers (line) + 14 s3:GetObject (line)"},
		},
		{
			// The build made a key for itself, from its own machine: what
			// it did before is counted, and what it does from then on is
			// followed though none of it stands out.
			name: "a key for an account that was there before",
			events: []activity.Event{
				did(-30, activity.AWS, "s3:PutObject", user, runner, "arn:aws:s3:::acme-builds/app.tgz"),
				did(5, activity.AWS, "s3:PutObject", user, runner, "arn:aws:s3:::acme-builds/app.tgz"),
				did(10, activity.AWS, "iam:CreateAccessKey", user, runner, "user ci-deploy"),
				did(12, activity.AWS, "s3:PutObject", user, runner, "arn:aws:s3:::acme-builds/app.tgz"),
				did(13, activity.AWS, "iam:ListUsers", user, thief, "account 123456789012"),
			},
			want: []string{"aws user ci-deploy by 10 iam:CreateAccessKey: acted afterwards, 3 before, 12 s3:PutObject + 13 iam:ListUsers (line)"},
		},
		{
			name: "an account that does nothing afterwards",
			events: []activity.Event{
				did(-20, activity.AWS, "iam:ListUsers", helper, runner, "account 123456789012"),
				did(10, activity.AWS, "iam:CreateAccessKey", user, thief, "user ops-helper"),
			},
			want: []string{"aws user ops-helper by 10 iam:CreateAccessKey: nothing afterwards in the record, 1 before, "},
		},
		{
			name: "actions that were refused, and one after the end of the time to check",
			events: []activity.Event{
				did(10, activity.GitHub, "org.add_member", bot, thief, "acme, user new-helper-9"),
				{At: after(11), Source: activity.GitHub, Action: "git.clone", Account: "new-helper-9", IP: thief, Resource: "acme/payments", Refused: true},
				did(end+90, activity.GitHub, "git.push", "new-helper-9", thief, "acme/checkout-api"),
			},
			want: []string{fmt.Sprintf("github new-helper-9 by 10 org.add_member: acted afterwards, 0 before, 11 git.clone (refused) (line) + %d git.push (line)", end+90)},
		},
		{
			// One account, added and then given a key: one entry, from the
			// first of the two on. The second is by the account itself, and
			// is among what it did.
			name: "an account that is made twice",
			events: []activity.Event{
				did(10, activity.AWS, "iam:CreateUser", user, thief, "user ops-helper"),
				did(11, activity.AWS, "sts:GetCallerIdentity", helper, thief, "account 123456789012"),
				did(12, activity.AWS, "iam:CreateAccessKey", helper, thief, "user ops-helper"),
				did(13, activity.AWS, "s3:GetObject", helper, thief, "arn:aws:s3:::acme-builds/app.tgz"),
			},
			want: []string{"aws user ops-helper by 10 iam:CreateUser + 12 iam:CreateAccessKey: acted afterwards, 0 before, 11 sts:GetCallerIdentity (line) + 12 iam:CreateAccessKey (line) + 13 s3:GetObject (line)"},
		},
		{
			name: "two accounts, and an action that names none",
			events: []activity.Event{
				did(10, activity.AWS, "iam:CreateRole", user, thief, "role deploy-admin"),
				did(11, activity.AWS, "ec2:CreateKeyPair", user, thief, "account 123456789012"),
				did(12, activity.AWS, "iam:CreateUser", user, thief, "user ops-helper"),
				did(13, activity.AWS, "s3:GetObject", helper, thief, "arn:aws:s3:::acme-builds/app.tgz"),
				did(14, activity.AWS, "s3:GetObject", "arn:aws:sts::123456789012:assumed-role/deploy-admin/one", thief, "arn:aws:s3:::acme-builds/app.tgz"),
				did(15, activity.AWS, "s3:GetObject", "arn:aws:sts::123456789012:assumed-role/deploy-admin/two", thief, "arn:aws:s3:::acme-builds/app.tgz"),
			},
			want: []string{
				"aws role deploy-admin by 10 iam:CreateRole: acted afterwards, 0 before, 14 s3:GetObject (line) + 15 s3:GetObject (line)",
				"aws  by 11 ec2:CreateKeyPair: account not named, 0 before, ",
				"aws user ops-helper by 12 iam:CreateUser: acted afterwards, 0 before, 13 s3:GetObject (line)",
			},
		},
		{
			// What happened in the same second as the making is not
			// before it.
			name: "an action in the second of the making",
			events: []activity.Event{
				did(10, activity.AWS, "iam:CreateUser", user, thief, "user ops-helper"),
				did(10, activity.AWS, "a:First", helper, thief, "account 123456789012"),
			},
			want: []string{"aws user ops-helper by 10 iam:CreateUser: acted afterwards, 0 before, 10 a:First (line)"},
		},
	} {
		report := followed(t, append(usually(), c.events...))
		if got := trails(report); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// Only an action that made something is followed: one of the lines or of
// what is kept apart, of a kind that leaves a key or a member behind, that
// went through.
func TestWhatIsNotFollowed(t *testing.T) {
	later := did(20, activity.AWS, "s3:GetObject", helper, thief, "arn:aws:s3:::acme-builds/app.tgz")
	refused := did(10, activity.AWS, "iam:CreateUser", user, thief, "user ops-helper")
	refused.Refused = true
	for name, making := range map[string]activity.Event{
		"a try that was refused":             refused,
		"an action before the incident":      did(-10, activity.AWS, "iam:CreateUser", user, runner, "user ops-helper"),
		"a code push":                        did(10, activity.AWS, "codecommit:GitPush", user, thief, "user ops-helper"),
		"a package release":                  did(10, activity.AWS, "ecr:PutImage", user, thief, "user ops-helper"),
		"an action of no kind":               did(10, activity.AWS, "iam:GetUser", user, thief, "user ops-helper"),
		"a name that reads like a making":    did(10, activity.AWS, "iam:CreateUserProfile", user, thief, "user ops-helper"),
		"an operation of another log":        did(10, activity.AWS, "org.add_member", user, thief, "user ops-helper"),
		"the use of a trap key by that name": {At: after(10), Source: activity.Trap, Action: activity.TrapKeyUsed, IP: thief, Resource: "user ops-helper"},
	} {
		if report := followed(t, append(usually(), making, later)); len(report.Followed) != 0 {
			t.Errorf("%s is followed: %q", name, trails(report))
		}
	}

	// A making that does not stand out is kept apart from the timeline,
	// and is followed like one that is a line. Before the time given for
	// the incident, one from an address that had used a trap key is a
	// line, and is followed from where it stands.
	apart := followed(t, append(usually(), did(10, activity.AWS, "iam:CreateUser", user, runner, "user ops-helper"), later))
	if len(apart.Unlisted) != 1 || len(apart.Followed) != 1 || apart.Followed[0].By[0].Listed || !apart.Followed[0].Actions[0].Listed {
		t.Errorf("a making that does not stand out: %q, with %d kept apart", trails(apart), len(apart.Unlisted))
	}
	early := followed(t, append(usually(), trapUse(-60, thief),
		did(-50, activity.AWS, "iam:CreateUser", user, thief, "user ops-helper"),
		did(-40, activity.AWS, "s3:GetObject", helper, runner, "arn:aws:s3:::acme-builds/app.tgz"), later))
	if got, want := trails(early), []string{"aws user ops-helper by -50 iam:CreateUser: acted afterwards, 0 before, -40 s3:GetObject + 20 s3:GetObject (line)"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a making before the time given, from an address that had used a trap key:\n got %q\nwant %q", got, want)
	}
}

// What is followed decides nothing: the same record, with each making
// action done to something that names no account, has the same lines,
// the same actions apart, and says the same of each source.
func TestWhatIsFollowedChangesNothingElse(t *testing.T) {
	opts := keyuse.Options{Since: since, Until: until, Logs: sampleLogs()}
	events := append(sampleRecord(t),
		did(40, activity.AWS, "iam:CreateUser", user, runner, "user ops-helper"),
		did(41, activity.AWS, "iam:CreateAccessKey", user, thief, "user ops-helper"),
		did(42, activity.AWS, "s3:GetObject", helper, runner, "arn:aws:s3:::acme-builds/app.tgz"),
		did(43, activity.AWS, "iam:CreateAccessKey", user, runner, "user ci-deploy"),
		did(44, activity.GCP, "google.iam.admin.v1.CreateServiceAccountKey", builder, runner, "projects/-/serviceAccounts/"+builder))
	given := append([]activity.Event(nil), events...)
	with, err := Of(events, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, given) {
		t.Errorf("the timeline changed the record")
	}
	// In the order they were made: the two of the cloud account, the
	// service account, and the member of the record itself.
	if got := trails(with); len(got) != 4 || !strings.HasPrefix(got[0], "aws user ops-helper by 40 iam:CreateUser + 41 iam:CreateAccessKey: acted afterwards, 0 before, 42 s3:GetObject (line)") ||
		!strings.HasPrefix(got[1], "aws user ci-deploy by 43 iam:CreateAccessKey: acted afterwards, 13 before, 56 sts:GetCallerIdentity (line) + ") ||
		got[2] != "gcp "+builder+" by 44 google.iam.admin.v1.CreateServiceAccountKey: nothing afterwards in the record, 3 before, " || !strings.HasPrefix(got[3], "github new-helper-9 by 65 org.add_member: ") {
		t.Fatalf("followed: %q", got)
	}

	nameless := map[string]string{activity.GitHub: "acme", activity.AWS: "account 123456789012", activity.GCP: "projects/acme-prod"}
	plain := append([]activity.Event(nil), events...)
	changed := map[string]bool{}
	for i, e := range plain {
		if !e.At.Before(since) && makes(SpreadOf(e.Source, e.Action)) && !e.Refused {
			plain[i].Resource = nameless[e.Source]
			changed[e.Source+" "+e.Action+" "+e.At.Format("15:04:05")] = true
		}
	}
	without, err := Of(plain, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 5 || len(without.Followed) != 5 {
		t.Fatalf("%d actions were changed, and %q is followed", len(changed), trails(without))
	}
	for _, f := range without.Followed {
		if f.Trail != Unnamed {
			t.Errorf("without a name, followed: %s", trail(f))
		}
	}
	// But for what the changed actions were done to, all else is one.
	same := 0
	for i := range with.Lines {
		if line := with.Lines[i]; changed[line.Source+" "+line.Action+" "+line.At.Format("15:04:05")] {
			with.Lines[i].Resource = without.Lines[i].Resource
			same++
		}
	}
	for i := range with.Unlisted {
		if u := with.Unlisted[i]; changed[u.Source+" "+u.Action+" "+u.At.Format("15:04:05")] {
			with.Unlisted[i].Resource = without.Unlisted[i].Resource
			same++
		}
	}
	with.Followed = without.Followed
	if same != 5 || !reflect.DeepEqual(with, without) {
		t.Errorf("but for what is followed, the two timelines differ (%d actions were set alike):\n%+v\n%+v", same, with, without)
	}
}

// Each action that follows is traced to its event, and the timeline is
// the same whatever order the record is in.
func TestEachActionThatFollowsIsTracedToItsEvent(t *testing.T) {
	events := append(sampleRecord(t),
		did(40, activity.AWS, "iam:CreateUser", user, runner, "user ops-helper"),
		did(42, activity.AWS, "s3:GetObject", helper, runner, "arn:aws:s3:::acme-builds/app.tgz"),
		did(42, activity.AWS, "s3:GetObject", helper, runner, "arn:aws:s3:::acme-builds/app.tgz"),
		did(43, activity.AWS, "iam:CreateAccessKey", user, runner, "user ci-deploy"))
	// Two of one moment that differ only in what the timeline does not
	// read.
	events[len(events)-3].ID, events[len(events)-2].ID = "made-up-twin-1", "made-up-twin-2"
	opts := keyuse.Options{Since: since, Until: until, Logs: sampleLogs()}
	want, err := Of(events, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(want.Followed) != 3 {
		t.Fatalf("followed: %q", trails(want))
	}

	random := rand.New(rand.NewSource(5))
	for round := 0; round < 20; round++ {
		random.Shuffle(len(events), func(i, j int) { events[i], events[j] = events[j], events[i] })
		got, places, err := Placed(events, opts)
		if err != nil {
			t.Fatal(err)
		}
		whole, from, aside, err := TracedWhole(events, opts)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(whole, want) || !reflect.DeepEqual(from, places.Lines) || !reflect.DeepEqual(aside, places.Unlisted) {
			t.Fatalf("the timeline differs with how it is made")
		}
		if len(places.Followed) != len(got.Followed) {
			t.Fatalf("%d are followed, and %d are traced", len(got.Followed), len(places.Followed))
		}
		traced := 0
		for i, f := range got.Followed {
			if len(places.Followed[i]) != len(f.Actions) {
				t.Fatalf("%s: %d actions, and %d are traced", f.Account, len(f.Actions), len(places.Followed[i]))
			}
			used := map[int]bool{}
			for j, action := range f.Actions {
				at := places.Followed[i][j]
				if at < 0 || at >= len(events) || used[at] {
					t.Fatalf("%s: action %d is traced to event %d", f.Account, j+1, at)
				}
				used[at] = true
				traced++
				e := events[at]
				resource, _ := place(e.Resource)
				if !action.At.Equal(e.At) || f.Source != e.Source || action.IP != e.IP || action.Refused != e.Refused ||
					action.Action != operation(e.Action) || action.Account != identity(e.Account) || action.Resource != resource {
					t.Fatalf("%s: action %d, %+v, is traced to %+v", f.Account, j+1, action, e)
				}
				// Whether it is a line is what the lines say.
				line := false
				for _, event := range places.Lines {
					line = line || event == at
				}
				if action.Listed != line {
					t.Fatalf("%s: action %d is said to be a line: %v", f.Account, j+1, action.Listed)
				}
			}
		}
		if traced < 10 {
			t.Fatalf("only %d actions are traced", traced)
		}
	}

	events[3].Source = "somewhere"
	if got, places, err := Placed(events, opts); err == nil || places.Lines != nil || places.Unlisted != nil || places.Followed != nil || !reflect.DeepEqual(got, Report{}) {
		t.Errorf("an event of no source gave %v, %+v and %+v", err, places, got)
	}
	if got, places, err := Placed(nil, keyuse.Options{Since: since, Until: until}); err != nil || len(places.Followed) != 0 || got.Followed == nil || len(got.Followed) != 0 {
		t.Errorf("no events gave %v, %+v and %+v", err, places, got)
	}
}

// What is followed is held to what a line is held to: no name of a key,
// nothing that a word says is a secret, and nothing of the key, the
// program and the entry of an event.
func TestWhatIsFollowedHoldsNoKeyAndNoSecret(t *testing.T) {
	const planted = "PLANTED-hunter2"
	joined := "arn:aws:iam::123456789012:user/apiToken@" + planted
	events := append(usually(),
		// A user whose name ends in what reads like a value.
		did(10, activity.AWS, "iam:CreateUser", user, thief, "user apiToken@"+planted),
		activity.Event{At: after(11), Source: activity.AWS, Action: "secretsmanager:GetSecretValue", Account: joined, IP: thief,
			Resource: "secret prod/" + planted, KeyID: accessKey, Agent: "PLANTED-program/1.0", ID: "PLANTED-entry"},
		// A user with the ID of a key where its name belongs, and one
		// with a name that says "key".
		did(12, activity.AWS, "iam:CreateUser", user, thief, "user "+sessionID),
		did(13, activity.AWS, "s3:GetObject", "arn:aws:iam::123456789012:user/"+sessionID, thief, "arn:aws:s3:::acme-builds/app.tgz"),
		did(14, activity.AWS, "iam:CreateAccessKey", user, thief, "user deploy-key-bot"),
		activity.Event{At: after(15), Source: activity.AWS, Action: "kms:Decrypt", Account: "arn:aws:iam::123456789012:user/deploy-key-bot", IP: thief,
			Resource: "arn:aws:kms:eu-west-1:123456789012:key/" + keyUUID, KeyID: accessKey},
		// A service account under the full name of one of its keys.
		did(16, activity.GCP, "google.iam.admin.v1.CreateServiceAccountKey", builder, thief, googleKey),
		activity.Event{At: after(17), Source: activity.GCP, Action: "storage.objects.get", Account: builder, IP: thief,
			Resource: "projects/_/buckets/acme-prod-site/objects/app.js", KeyID: googleKey})
	for i, e := range events {
		if err := e.Check(); err != nil {
			t.Fatalf("event %d is not one of a record: %v", i+1, err)
		}
	}
	report := followed(t, events)
	want := []string{
		"aws user apiToken [removed] by 10 iam:CreateUser: acted afterwards, 0 before, 11 secretsmanager:GetSecretValue (line)",
		"aws  by 12 iam:CreateUser: account not named, 0 before, ",
		"aws user deploy-key-bot by 14 iam:CreateAccessKey: acted afterwards, 0 before, 15 kms:Decrypt (line)",
		"gcp " + builder + " by 16 google.iam.admin.v1.CreateServiceAccountKey: acted afterwards, 1 before, 17 storage.objects.get (line)",
	}
	if got := trails(report); !reflect.DeepEqual(got, want) {
		t.Fatalf("followed:\n got %q\nwant %q", got, want)
	}
	first := report.Followed[0]
	if by, action := first.By[0], first.Actions[0]; by.Resource != "user" || !by.NameLeftOut || action.Account != "arn:aws:iam::123456789012:user/apiToken [removed]" ||
		action.Resource != "" || !action.NameLeftOut {
		t.Errorf("the first: made by %+v, and then %+v", by, action)
	}
	out, err := json.Marshal(report.Followed)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []string{planted, "PLANTED", "hunter2", accessKey, sessionID, "AKIA", "ASIA", keyUUID, "/keys/", "0a1b2c3d4e5f", "key_id", "user_agent"} {
		if strings.Contains(string(out), hidden) {
			t.Errorf("what is followed holds %q:\n%s", hidden, out)
		}
	}

	// An entry, a making action and an action that follows have a place
	// for what a line says of an action, and for nothing of a key.
	for kind, want := range map[reflect.Type][]string{
		reflect.TypeOf(Followed{}):  {"source", "account", "made_by", "actions_before", "afterwards", "actions"},
		reflect.TypeOf(Making{}):    {"at", "action", "account", "ip", "resource", "secret_or_key_name_left_out", "could_spread", "in_timeline"},
		reflect.TypeOf(Following{}): {"at", "action", "account", "ip", "resource", "secret_or_key_name_left_out", "refused", "could_spread", "in_timeline"},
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
