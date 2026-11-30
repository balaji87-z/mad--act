package timeline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
)

// Everything below that looks like a key, a token or a password is made
// up. The ones with a telling shape are put together here, so that no
// file holds the shape of one.
var (
	accessKey = "AKIA" + "IOSFODNN7EXAMPLE"
	sessionID = "ASIA" + "Y34FZKBOKMUTVV7A"
	hex32     = strings.Repeat("0f", 16)
	hex40     = strings.Repeat("3a", 20)
	hex64     = strings.Repeat("9c", 32)
	googleKey = "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com/keys/0a1b2c3d4e5f"
	keyUUID   = "0a1b2c3d-1111-4222-8333-444455556666"
	pairs     = "1f:51:ae:28:bf:89:e9:d8:1f:25:5d:37:2d:7d:b8:ca"
)

// secrets are things a record never holds: each has the shape of a
// secret or an access token.
func secrets() map[string]string {
	return map[string]string{
		"a GitHub token":                "gh" + "p_" + strings.Repeat("aB3dE6gH9", 4),
		"an npm token":                  "np" + "m_" + strings.Repeat("aB3dE6gH9", 4),
		"a signed token":                "ey" + "J" + strings.Repeat("hbGciOi", 3) + "." + strings.Repeat("zdWIiOi", 3) + ".PLANTEDsignature",
		"a private key":                 "-----BEGIN " + "PRIVATE KEY-----MIIEvPLANTEDkey-----END PRIVATE KEY-----",
		"a password in a web address":   "https://ci:PLANTED-password@example.com/hooks/deploy",
		"a signed web address":          "https://acme-builds.s3.amazonaws.com/app.tgz?X-Amz-Signature=PLANTED" + strings.Repeat("a1", 20),
		"a header":                      "Authorization: Bearer PLANTED-bearer-value",
		"a value named as a secret":     "client_secret=PLANTED-value",
		"the secret half of an AWS key": "k9Xq2Lm7Vb4Tz8Rw3Np6" + "Yh1Jc5Gd0Fs/Ae+U2oiB",
		"a chat webhook":                "https://hooks.slack.com/services/T000/B000/PLANTEDhook",
	}
}

// later is an action after the incident began, from an address the log
// does not show before: it is in the timeline whatever its texts are.
func later() activity.Event {
	return activity.Event{At: after(10), Source: activity.AWS, Action: "sts:GetCallerIdentity", Account: user, IP: thief, Resource: "account 123456789012"}
}

// judge makes the timeline of what the build did before the incident
// and one later event.
func judge(e activity.Event) (Report, error) {
	return Of([]activity.Event{made{at: -600, ip: runner}.event(), e}, keyuse.Options{Since: since, Until: until, Logs: whole()})
}

// An event that holds something shaped like a secret is not put in a
// timeline, whichever of its fields holds it: also the three fields the
// timeline goes by nothing of. No timeline is made, and the message does
// not repeat what was refused.
func TestAnEventThatHoldsASecretIsRefused(t *testing.T) {
	fields := map[string]func(e *activity.Event, secret string){
		"action":     func(e *activity.Event, secret string) { e.Action += " " + secret },
		"account":    func(e *activity.Event, secret string) { e.Account += " " + secret },
		"resource":   func(e *activity.Event, secret string) { e.Resource += " " + secret },
		"id":         func(e *activity.Event, secret string) { e.ID = "entry " + secret },
		"user_agent": func(e *activity.Event, secret string) { e.Agent = "curl/8.4.0 " + secret },
		"key_id":     func(e *activity.Event, secret string) { e.KeyID = secret },
	}
	for what, secret := range secrets() {
		for field, put := range fields {
			e := later()
			put(&e, secret)
			report, err := judge(e)
			if err == nil {
				t.Errorf("%s in the %s of an event: a timeline was made", what, field)
				continue
			}
			if !strings.Contains(err.Error(), "event 2 cannot be put in a timeline: its "+field) {
				t.Errorf("%s in the %s of an event: %v", what, field, err)
			}
			said := err.Error() + fmt.Sprintf("%+v", report)
			if strings.Contains(said, secret) || strings.Contains(said, secret[len(secret)-10:]) || strings.Contains(said, "PLANTED") {
				t.Errorf("%s in the %s of an event: the answer repeats it: %s", what, field, said)
			}
			if !reflect.DeepEqual(report, Report{}) {
				t.Errorf("%s in the %s of an event: something was made of the record: %+v", what, field, report)
			}
		}
	}

	// A key in the place of its name, a password with no shape at all:
	// the record knows the name of a key by its form.
	e := later()
	e.KeyID = "PLANTED-hunter2"
	if report, err := judge(e); err == nil || strings.Contains(err.Error(), "PLANTED") || !reflect.DeepEqual(report, Report{}) {
		t.Errorf("a password as the key of an event gave %v and %+v", err, report)
	}
}

// named are texts that a record keeps and a timeline must not hold all
// of: each names a key or a secret, or holds what a word says is one.
// planted is what must not be in the timeline.
var named = []struct {
	text    string
	planted string
}{
	// The names keys go by.
	{"user ci-deploy, AccessKey " + accessKey, accessKey},
	{"session " + sessionID, sessionID},
	{"token sha256:" + hex64, hex64},
	{"dana SHA256:" + hex64, hex64},
	{"dana MD5:" + pairs, pairs},
	{"dana, fingerprint " + pairs, pairs},
	{googleKey, "0a1b2c3d4e5f"},
	{"arn:aws:kms:eu-west-1:123456789012:key/" + keyUUID, keyUUID},
	{"keyId " + keyUUID, keyUUID},
	// A digest with nothing that says what it is: the SHA-256 of a token,
	// the ID of a Google key, the password of a trap key.
	{"dana " + hex64, hex64},
	{"dana " + hex40, hex40},
	{"dana " + hex32, hex32},
	// The names of secrets.
	{"acme/checkout-api, secret PLANTED_WEBHOOK_URL", "PLANTED"},
	{"arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/PLANTED-db-AbCdEf", "PLANTED"},
	{"SecretId prod/PLANTED-db", "PLANTED"},
	{"acme-vault, secretName PLANTED-db", "PLANTED"},
	// What a word says is a secret, however the two are put together.
	{"dana password: PLANTED-hunter2", "PLANTED"},
	{"dana --password PLANTED-hunter2", "PLANTED"},
	{"dana -pass PLANTED-hunter2", "PLANTED"},
	{`{"user":"dana","password":"PLANTED-hunter2"}`, "PLANTED"},
	{"dana (token) PLANTED-hunter2", "PLANTED"},
	{"dana password|PLANTED-hunter2", "PLANTED"},
	{"dana pwd PLANTED-hunter2", "PLANTED"},
	{"dana pass=PLANTED-hunter2", "PLANTED"},
	{"dana passphrase 'PLANTED correct horse'", "PLANTED"},
	{"x-api-key PLANTED-hunter2", "PLANTED"},
	{"AccountKey=PLANTED-hunter2", "PLANTED"},
	{"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=PLANTED-hunter2;EndpointSuffix=core.windows.net", "PLANTED"},
	{"acme/checkout-api, deploy_key PLANTED-12", "PLANTED"},
	{"acme, credentials PLANTED-hunter2", "PLANTED"},
	// A field named in one word, with more after the word that says a
	// secret comes next.
	{"dana secretBinary PLANTED-hunter2", "PLANTED"},
	{`{"user":"dana","clientSecretBase64":"PLANTED-hunter2"}`, "PLANTED"},
	{"acme/checkout-api, apiTokenV2: PLANTED-12", "PLANTED"},
	{"dana accessTokenExpiresAt PLANTED-12", "PLANTED"},
	// A value joined to its name by an "@".
	{"dana apiToken@PLANTED-hunter2", "PLANTED"},
	{"acme/checkout-api, password@PLANTED-hunter2", "PLANTED"},
	{"dana@example.com token@PLANTED-12", "PLANTED"},
}

// What a record keeps of the names of keys and secrets is not kept by
// the timeline, in whichever of its three texts it stands. Most of these
// events pass the record's check, so the timeline's own guard is what is
// tried. The rest the record refuses (a value behind an equals sign or a
// colon, a long number in hexadecimal that nothing says is a digest),
// and then no timeline is made, and the message repeats nothing.
func TestNoNameOfAKeyAndNoAnnouncedSecretIsKept(t *testing.T) {
	fields := map[string]func(e *activity.Event, text string){
		// Something after the name of the operation.
		"action":   func(e *activity.Event, text string) { e.Action += " " + text },
		"account":  func(e *activity.Event, text string) { e.Account = text },
		"resource": func(e *activity.Event, text string) { e.Resource = text },
	}
	guarded, refused := 0, 0
	for _, c := range named {
		for field, put := range fields {
			e := later()
			put(&e, c.text)
			report, err := judge(e)
			if e.Check() != nil {
				refused++
				if err == nil || !strings.Contains(err.Error(), "event 2 cannot be put in a timeline: its "+field) || strings.Contains(err.Error(), c.planted) || !reflect.DeepEqual(report, Report{}) {
					t.Errorf("%q as %s is refused by the record, and gave %v and %+v", c.text, field, err, report)
				}
				continue
			}
			guarded++
			if err != nil {
				t.Errorf("%q as %s: %v", c.text, field, err)
				continue
			}
			if len(report.Lines) != 1 {
				t.Fatalf("%q as %s: %d lines", c.text, field, len(report.Lines))
			}
			out, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(out, []byte(c.planted)) {
				t.Errorf("%q as %s: the timeline holds %q: %+v", c.text, field, c.planted, report.Lines[0])
			}
		}
	}
	if guarded < 60 || refused < 30 {
		t.Errorf("%d texts reached the timeline's guard and %d were refused by the record: one of the two is hardly tried", guarded, refused)
	}
}

func TestWhatIsKeptOfAnAction(t *testing.T) {
	// The name of an operation is kept as the source wrote it, with the
	// words that say a secret or a key was handled.
	for _, action := range []string{
		"sts:GetCallerIdentity", "secretsmanager:GetSecretValue", "iam:CreateAccessKey", "iamcredentials:GenerateAccessToken",
		"kms:Decrypt", "git.push", "org.add_member", "org.update_actions_secret", "personal_access_token.access_granted",
		"google.iam.admin.v1.CreateServiceAccountKey", "storage.objects.create", "Microsoft.KeyVault/vaults/secrets/read",
		"Microsoft.Storage/storageAccounts/listKeys/action", "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", activity.TrapKeyUsed,
	} {
		if got := operation(action); got != action {
			t.Errorf("%q gives %q", action, got)
		}
	}
	for action, want := range map[string]string{
		"sts:GetCallerIdentity " + accessKey:      "sts:GetCallerIdentity [removed]",
		"iam:CreateAccessKey/" + accessKey:        "iam:CreateAccessKey [removed]",
		"login password hunter2":                  "login [removed]",
		"login, password hunter2":                 "login [removed]",
		"login?password=[removed]":                "login [removed]",
		`{"action":"login","password":"hunter2"}`: "[removed]",
		accessKey:                                   "[removed]",
		"sha256:" + hex64:                           "[removed]",
		"git.push " + hex40:                         "git.push [removed]",
		"List Storage Account Keys":                 "List [removed]",
		"sts:GetCallerIdentity [removed]":           "sts:GetCallerIdentity [removed]",
		"[removed]":                                 "[removed]",
		"sts:GetCallerIdentity (dana, from a tool)": "sts:GetCallerIdentity [removed]",
	} {
		if got := operation(action); got != want {
			t.Errorf("%q gives %q, expected %q", action, got, want)
		}
	}
}

func TestWhatIsKeptOfAnAccount(t *testing.T) {
	// Who acted is kept as the log names them, also where the name has
	// a word such as "key" in it.
	for _, account := range []string{
		"", "acme-build-bot", "github-actions[bot]", "deploy_key", "dana-dev", "Root", user,
		"arn:aws:iam::123456789012:user/key-rotator",
		"arn:aws:iam::123456789012:role/SecretsReader",
		"arn:aws:sts::123456789012:assumed-role/release-publisher/build-4411",
		"arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_SecretsReader_0a1b2c3d/dana@example.com",
		"deploy@acme-prod.iam.gserviceaccount.com",
		"deploy-key@acme-prod.iam.gserviceaccount.com",
		"serviceAccount:secret-reader@acme-prod.iam.gserviceaccount.com",
		"AWS service secretsmanager.amazonaws.com",
		"AWS service cloudtrail.amazonaws.com",
		"3f2a1b0c-0000-4000-8000-0000000000aa",
		"application 3f2a1b0c-0000-4000-8000-0000000000aa",
	} {
		if got := identity(account); got != account {
			t.Errorf("%q gives %q", account, got)
		}
	}
	for account, want := range map[string]string{
		"dana " + accessKey:       "dana [removed]",
		accessKey:                 "[removed]",
		"dana sha256:" + hex64:    "dana [removed]",
		"dana " + hex32 + " (ci)": "dana [removed] (ci)",
		googleKey:                 "//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com[removed]",
		"dana password: hunter2":  "dana password:[removed]",
		"dana, token ghs-12":      "dana, token [removed]",
		"dana AccountKey=hunter2": "dana AccountKey=[removed]",
		`{"password":"hunter2"}`:  `{"password [removed]`,
		"arn:aws:sts::123456789012:assumed-role/secrets-reader/build-4411": "arn:aws:sts::123456789012:assumed-role/secrets-reader/[removed]",
		"dana password:[removed]": "dana password:[removed]",
	} {
		if got := identity(account); got != want {
			t.Errorf("%q gives %q, expected %q", account, got, want)
		}
	}
}

// A role whose name says "secrets" loses the name of its session, and is
// still one account: what it does from the address it used before is as
// before.
func TestARoleNamedAfterSecretsIsStillOneAccount(t *testing.T) {
	const reader = "arn:aws:sts::123456789012:assumed-role/secrets-reader/"
	report, err := Of([]activity.Event{
		made{at: -600, account: reader + "build-4411", ip: runner}.event(),
		made{at: 10, account: reader + "build-4502", ip: runner}.event(),
		made{at: 20, account: reader + "build-4503", ip: thief}.event(),
	}, keyuse.Options{Since: since, Until: until, Logs: whole()})
	if err != nil {
		t.Fatal(err)
	}
	aws := source(t, report, activity.AWS)
	if aws.AsBefore != 1 || len(report.Lines) != 1 {
		t.Fatalf("got %+v and %+v", aws, report.Lines)
	}
	if line := report.Lines[0]; line.Account != reader+"[removed]" || !reflect.DeepEqual(line.Why, []Reason{NewAddress}) {
		t.Errorf("got %+v", line)
	}
}

func TestWhatIsKeptOfAResource(t *testing.T) {
	for resource, want := range map[string]string{
		`{"password":"hunter2"}`:                                     "",
		"AccountKey=hunter2":                                         "",
		"vault acme-vault; password=[removed]":                       "vault acme-vault",
		"SecretId prod/payments-db":                                  "",
		"acme-vault, secretName db":                                  "acme-vault",
		"acme-vault (keyId " + keyUUID + ")":                         "acme-vault",
		"acme, tokenValue x":                                         "acme",
		"acme, pass hunter2":                                         "acme",
		"user ci-deploy, fingerprint SHA256:" + hex64:                "user ci-deploy, fingerprint",
		"user ci-deploy, " + pairs:                                   "user ci-deploy",
		"user ci-deploy, ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 dana@host": "user ci-deploy",
		"user " + sessionID:                                          "user",
		"github-actions[bot], secret DEPLOY_WEBHOOK_URL":             "github-actions[bot]",
	} {
		got, leftOut := place(resource)
		if got != want || !leftOut {
			t.Errorf("%q gives %q (left out: %v), expected %q", resource, got, leftOut, want)
		}
	}
	// A long number in hexadecimal is removed where it stands, and the
	// rest of the resource stays: it may be a commit.
	for resource, want := range map[string]string{
		"arn:aws:s3:::acme-builds/" + hex40 + "/app.tgz": "arn:aws:s3:::acme-builds/[removed]/app.tgz",
		"acme/checkout-api, commit " + hex40:             "acme/checkout-api, commit [removed]",
		hex32:                                            "[removed]",
	} {
		got, leftOut := place(resource)
		if got != want || leftOut {
			t.Errorf("%q gives %q (left out: %v), expected %q", resource, got, leftOut, want)
		}
	}
	// Words that only begin like one of the naming words, or pass by.
	for _, resource := range []string{"acme/bypass-proxy", "acme/compass", "acme/passport-service", "acme/tokenizer", "acme/keyring-tools", "acme/secretary-bot"} {
		if got, leftOut := place(resource); got != resource || leftOut {
			t.Errorf("%q gives %q (left out: %v)", resource, got, leftOut)
		}
	}
}

// fieldNames are names that programs give the field that holds a
// credential: written in one word, with a capital where the next word
// begins. No sign stands between the words to split the name at, so the
// word that says a secret comes next has to be found at its end.
var fieldNames = []string{"clientSecret", "secretAccessKey", "apiToken", "accessToken"}

// spellings are the ways one such name is written: as it is, with a
// capital first, all in capitals and all in small letters.
func spellings(name string) []string {
	return []string{name, strings.ToUpper(name[:1]) + name[1:], strings.ToUpper(name), strings.ToLower(name)}
}

// A field named in one word says that a secret comes next, however it is
// spelt, in the plural and with the endings and numbers that logs add,
// and the part that says so is the name and nothing more.
func TestAFieldNamedInOneWordAnnouncesWhatFollows(t *testing.T) {
	for _, name := range fieldNames {
		for _, spelt := range spellings(name) {
			for _, ending := range []string{"", "s", "Value", "Id", "2"} {
				field := spelt + ending
				if !names(field) {
					t.Errorf("%q is not taken for the name of a secret", field)
				}
				const before = "dana, "
				if start, end := announced(before + field + ": made-up"); start != len(before) || end != len(before)+len(field) {
					t.Errorf("%q is found from %d to %d", field, start, end)
				}
			}
		}
	}
}

// signs are what joins a value to the name of its field, and befores
// what stands before the name.
var (
	signs   = []string{" ", ": ", ":", "=", " = ", `":"`, `": "`, "|", ") ", "/", ",", ";", "\t", "' '", ">", "%3D", "@"}
	befores = []string{"", "dana ", "dana, ", `{"user":"dana","`, "login?", "scope=read&", "<", "dana@example.com ", "x@"}
)

// What follows a field named in one word is kept in none of the three
// texts, whatever joins the two and whatever stands before the name. In
// an action it stands after the name of the operation.
func TestTheValueOfAFieldNamedInOneWordIsNotKept(t *testing.T) {
	const planted = "PLANTED-value"
	for _, name := range fieldNames {
		for _, spelt := range spellings(name) {
			for _, sign := range signs {
				for _, before := range befores {
					text := before + spelt + sign + planted
					where, leftOut := place(text)
					if !leftOut {
						t.Errorf("%q as resource: nothing is said to be left out", text)
					}
					for what, kept := range map[string]string{"action": operation("sts:GetCallerIdentity " + text), "account": identity(text), "resource": where} {
						if strings.Contains(kept, "PLANTED") {
							t.Errorf("%q as %s keeps %q", text, what, kept)
						}
					}
				}
			}
		}
	}

	// What is kept instead: the operation, who acted with the name of the
	// field, and the place up to the name of the field.
	for action, want := range map[string]string{
		"login clientSecret " + planted:                             "login [removed]",
		"sts:AssumeRole, secretAccessKey: " + planted:               "sts:AssumeRole [removed]",
		`token.create {"apiToken":"` + planted + `"}`:               "token.create [removed]",
		"iamcredentials:GenerateAccessToken accessToken " + planted: "iamcredentials:GenerateAccessToken [removed]",
	} {
		if got := operation(action); got != want {
			t.Errorf("%q gives %q, expected %q", action, got, want)
		}
	}
	for account, want := range map[string]string{
		"dana clientSecret: " + planted:                "dana clientSecret:[removed]",
		"dana, secretAccessKey " + planted:             "dana, secretAccessKey [removed]",
		`{"user":"dana","apiToken":"` + planted + `"}`: `{"user":"dana","apiToken [removed]`,
		"dana accessToken=" + planted + " (ci)":        "dana accessToken=[removed]",
	} {
		if got := identity(account); got != want {
			t.Errorf("%q gives %q, expected %q", account, got, want)
		}
	}
	for resource, want := range map[string]string{
		"acme/checkout-api, clientSecret " + planted:      "acme/checkout-api",
		"acme-vault (secretAccessKey " + planted + ")":    "acme-vault",
		`{"apiToken":"` + planted + `"}`:                  "",
		"acme/checkout-api?accessToken=" + planted + "&x": "acme/checkout-api",
	} {
		if got, leftOut := place(resource); got != want || !leftOut {
			t.Errorf("%q gives %q (left out: %v), expected %q", resource, got, leftOut, want)
		}
	}

	// The names of operations that are written the same way are names,
	// and stay whole.
	for _, action := range []string{"oauth2.accessToken", "sts:GetSessionToken", "iam:UpdateAccessKey", "apps.rotateClientSecret"} {
		if got := operation(action); got != action {
			t.Errorf("%q gives %q", action, got)
		}
	}
}

// longNames are names of the same kind in which the word that says a
// secret comes next is not the last one: a kind, a form, a version or a
// time is named after it. "secretBinary" and "keyMaterial" are fields of
// AWS, and "privateKeyData" is where Google writes the key of a service
// account.
var longNames = []string{"secretBinary", "clientSecretBase64", "apiTokenV2", "accessTokenExpiresAt", "privateKeyData", "keyMaterial"}

// A field named in one word says that a secret comes next also where the
// word that says so stands before the end of the name, and the part that
// says so is the name and nothing more. Written with a sign between its
// words, the same name says so as well.
func TestAFieldNamedWithMoreAfterTheWordAnnouncesWhatFollows(t *testing.T) {
	for _, name := range longNames {
		words := humps(name)
		spelt := []string{name, name + "s", name + "2"}
		for _, sign := range []string{"_", "-", "."} {
			joined := strings.Join(words, sign)
			spelt = append(spelt, strings.ToLower(joined), strings.ToUpper(joined))
		}
		for _, field := range spelt {
			if !names(field) {
				t.Errorf("%q is not taken for the name of a secret", field)
			}
			const before = "dana, "
			if start, end := announced(before + field + ": made-up"); start != len(before) || end != len(before)+len(field) {
				t.Errorf("%q is found from %d to %d", field, start, end)
			}
		}
	}
	for name, want := range map[string][]string{
		"secretBinary":         {"secret", "Binary"},
		"clientSecretBase64":   {"client", "Secret", "Base64"},
		"apiTokenV2":           {"api", "Token", "V2"},
		"accessTokenExpiresAt": {"access", "Token", "Expires", "At"},
		"clientIDTokenHint":    {"client", "ID", "Token", "Hint"},
		"oauth2TokenURL":       {"oauth2", "Token", "URL"},
		"sha256KEYData":        {"sha256", "KEY", "Data"},
		"token":                {"token"},
		"TOKEN":                {"TOKEN"},
		"x":                    {"x"},
	} {
		if got := humps(name); !reflect.DeepEqual(got, want) {
			t.Errorf("%q is split into %q, expected %q", name, got, want)
		}
	}
	for _, name := range []string{"clientIDTokenHint", "oauth2TokenURL", "dbPasswordHashSalt", "userPassHash", "sshKeysFile", "x.secretBinary", "acme-apiTokenV2", "Dana@apiTokenV2.example.com"} {
		if !names(name) {
			t.Errorf("%q is not taken for the name of a secret", name)
		}
	}
}

// What follows such a field is kept in none of the three texts, whatever
// joins the two and whatever stands before the name.
func TestTheValueOfAFieldNamedWithMoreAfterTheWordIsNotKept(t *testing.T) {
	const planted = "PLANTED-value"
	for _, name := range longNames {
		for _, sign := range signs {
			for _, before := range befores {
				text := before + name + sign + planted
				where, leftOut := place(text)
				if !leftOut {
					t.Errorf("%q as resource: nothing is said to be left out", text)
				}
				for what, kept := range map[string]string{"action": operation("sts:GetCallerIdentity " + text), "account": identity(text), "resource": where} {
					if strings.Contains(kept, "PLANTED") {
						t.Errorf("%q as %s keeps %q", text, what, kept)
					}
				}
			}
		}
	}
	for action, want := range map[string]string{
		"secretsmanager:PutSecretValue secretBinary " + planted: "secretsmanager:PutSecretValue [removed]",
		`token.create {"apiTokenV2":"` + planted + `"}`:         "token.create [removed]",
	} {
		if got := operation(action); got != want {
			t.Errorf("%q gives %q, expected %q", action, got, want)
		}
	}
	for account, want := range map[string]string{
		"dana secretBinary " + planted:                           "dana secretBinary [removed]",
		"dana clientSecretBase64: " + planted:                    "dana clientSecretBase64:[removed]",
		`{"user":"dana","apiTokenV2":"` + planted + `"}`:         `{"user":"dana","apiTokenV2 [removed]`,
		"dana accessTokenExpiresAt=2026-01-12T10:00:00Z (ci)":    "dana accessTokenExpiresAt=[removed]",
		"dana keyMaterial/" + planted:                            "dana keyMaterial/[removed]",
		"dana secretBinary [removed]":                            "dana secretBinary [removed]",
		"arn:aws:sts::123456789012:assumed-role/ciTokenBroker/x": "arn:aws:sts::123456789012:assumed-role/ciTokenBroker/[removed]",
	} {
		if got := identity(account); got != want {
			t.Errorf("%q gives %q, expected %q", account, got, want)
		}
	}
	for resource, want := range map[string]string{
		"acme/checkout-api, secretBinary " + planted:           "acme/checkout-api",
		"acme-vault (clientSecretBase64 " + planted + ")":      "acme-vault",
		`{"apiTokenV2":"` + planted + `"}`:                     "",
		"acme/checkout-api?accessTokenExpiresAt=never&x":       "acme/checkout-api",
		"projects/acme-prod, privateKeyData " + planted:        "projects/acme-prod",
		"user ci-deploy, keyMaterial " + planted + " and more": "user ci-deploy",
	} {
		if got, leftOut := place(resource); got != want || !leftOut {
			t.Errorf("%q gives %q (left out: %v), expected %q", resource, got, leftOut, want)
		}
	}
}

// A name that begins with a capital is the name of a product or of a
// role, and one that only has a naming word inside a longer word is a
// name like any other: neither says that a secret comes next, and what
// follows stays. "keyRings" is where Google keeps its keys, and the name
// of a key ring stays too.
func TestANameThatIsNoFieldAnnouncesNothing(t *testing.T) {
	for _, name := range []string{
		"KeyVault", "Microsoft.KeyVault", "SecretsReader", "AWSReservedSSO_SecretsReader_0a1b2c3d", "SecretsManagerReadWrite", "TokenBrokerRole",
		"PasswordPolicy", "KEYVAULT", "keyvault", "keyRings", "keyRing", "resourceGroups", "storageAccounts", "serviceAccounts",
		"userAssignedIdentities", "bypassProxy", "compassRose", "tokenizerService", "secretaryBot", "keyringTools", "2faTokenValue9x",
	} {
		if names(name) {
			t.Errorf("%q is taken for the name of a secret", name)
		}
	}
	for _, account := range []string{
		"arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_SecretsReader_0a1b2c3d/dana@example.com",
		"arn:aws:sts::123456789012:assumed-role/KeyRotatorRole/build-4411",
		"arn:aws:sts::123456789012:assumed-role/TokenBrokerRole/dana@example.com",
		"arn:aws:iam::123456789012:role/apiTokenBroker",
		"application KeyVault 3f2a1b0c-0000-4000-8000-0000000000aa",
	} {
		if got := identity(account); got != account {
			t.Errorf("%q gives %q", account, got)
		}
	}
	const vault = "/subscriptions/3f2a1b0c-0000-4000-8000-0000000000aa/resourceGroups/acme-prod/providers/Microsoft.KeyVault/vaults/prod-vault"
	const ring = "projects/acme-prod/locations/global/keyRings/prod-ring"
	for _, resource := range []string{vault, strings.ToUpper(vault), ring, "arn:aws:iam::123456789012:role/SecretsReader", "acme/KeyVaultTools"} {
		if got, leftOut := place(resource); got != resource || leftOut {
			t.Errorf("%q gives %q (left out: %v)", resource, got, leftOut)
		}
	}
	// The name of a secret in the vault and of a key on the ring are left
	// out as before, and the vault and the ring stay.
	for resource, want := range map[string]string{
		vault + "/secrets/PLANTED-db":       vault,
		vault + "/keys/PLANTED-signing":     vault,
		ring + "/cryptoKeys/PLANTED-key":    ring,
		ring + "/cryptoKeyVersions/PLANTED": ring,
	} {
		if got, leftOut := place(resource); got != want || !leftOut {
			t.Errorf("%q gives %q (left out: %v), expected %q", resource, got, leftOut, want)
		}
	}
}

// A value joined to its name by an "@" is not kept: the "@" ends the
// name like any other sign, unless what follows it is the name of a host.
func TestAValueJoinedToItsNameByAnAtIsNotKept(t *testing.T) {
	const planted = "PLANTED-value"
	words := append(append(append([]string{"pass", "accessKeys", "client_secret", "SecretId", "API-TOKEN", "db.password2"}, naming...), fieldNames...), longNames...)
	for _, word := range words {
		for _, before := range befores {
			for _, behind := range []string{"", " (ci)", "/versions/3", "@example.com", ":x", "_2", ".", ".x-", "@", ".example.com@x"} {
				text := before + word + "@" + planted + behind
				where, leftOut := place(text)
				if !leftOut {
					t.Errorf("%q as resource: nothing is said to be left out", text)
				}
				for what, kept := range map[string]string{"action": operation("sts:GetCallerIdentity " + text), "account": identity(text), "resource": where} {
					if strings.Contains(kept, "PLANTED") {
						t.Errorf("%q as %s keeps %q", text, what, kept)
					}
				}
			}
		}
	}
	for account, want := range map[string]string{
		"dana apiToken@" + planted:               "dana apiToken [removed]",
		"dana, password@" + planted + " (ci)":    "dana, password [removed]",
		"token@" + planted:                       "token [removed]",
		"x@apiToken@" + planted:                  "x@apiToken [removed]",
		"dana@example.com key@" + planted:        "dana@example.com key [removed]",
		"dana@example.com@key@" + planted:        "dana@example.com@key [removed]",
		"deploy-key@" + planted + "@example.com": "deploy-key [removed]",
		"dana apiToken [removed]":                "dana apiToken [removed]",
		"dana secretBinary@" + planted + "/x":    "dana secretBinary [removed]",
		"deploy-key@acme.example.com@" + planted: "deploy-key [removed]",
		"deploy-key@acme.example.com_" + planted: "deploy-key [removed]",
	} {
		if got := identity(account); got != want {
			t.Errorf("%q gives %q, expected %q", account, got, want)
		}
	}
	for resource, want := range map[string]string{
		"acme/checkout-api, apiToken@" + planted:    "acme/checkout-api",
		"acme-vault (password@" + planted + ")":     "acme-vault",
		"token@" + planted:                          "",
		"dana@example.com, secret@" + planted:       "dana@example.com",
		"user dana@example.com@pwd@" + planted:      "user dana@example.com",
		"acme/checkout-api@secretBinary@" + planted: "acme/checkout-api",
	} {
		if got, leftOut := place(resource); got != want || !leftOut {
			t.Errorf("%q gives %q (left out: %v), expected %q", resource, got, leftOut, want)
		}
	}
}

// An address is one name, also where the word before its "@" is one of
// the naming words: who acted is kept whole, and so is what stands
// behind the address. (A naming word that a sign parts from the rest of
// the name, as in "secret-reader@...", says that a secret comes next,
// as it does without the address.)
func TestAnAddressIsOneName(t *testing.T) {
	addresses := []string{
		"dana@example.com", "deploy-key@acme-prod.iam.gserviceaccount.com", "terraform-credentials@acme-prod.iam.gserviceaccount.com", "Dana.Key@Contoso.onmicrosoft.com", "key@example.com", "ci_token@builds.example.org", "deployKey@acme-prod.example.com",
		"deploy-key@xn--acme-9ua.example", "deploy-key@acme.com.",
	}
	for _, address := range addresses {
		if got := part(address); got != len(address) {
			t.Errorf("%q is one part up to %d", address, got)
		}
		for _, account := range []string{address, "serviceAccount:" + address, "user " + address, address + "/build-4411", address + " (ci)",
			"arn:aws:sts::123456789012:assumed-role/release-publisher/" + address} {
			if got := identity(account); got != account {
				t.Errorf("%q gives %q", account, got)
			}
		}
		for _, resource := range []string{address, "projects/-/serviceAccounts/" + address, "acme, user " + address, "user " + address + ", repository acme/checkout-api"} {
			if got, leftOut := place(resource); got != resource || leftOut {
				t.Errorf("%q gives %q (left out: %v)", resource, got, leftOut)
			}
		}
	}
	// Where the part ends: at the first "@" that no host follows.
	for stretch, want := range map[string]int{
		"":                          0,
		"dana":                      4,
		"dana@":                     4,
		"@dana":                     0,
		"dana@example":              4,
		"dana@example.com":          16,
		"dana@example.com.":         17,
		"dana@example.c":            4,
		"dana@example.c0m":          4,
		"dana@exam_ple.com":         4,
		"dana@-example.com":         4,
		"dana@example-.com":         4,
		"dana@.com":                 4,
		"dana@example..com":         4,
		"dana@example.com-":         4,
		"dana@example.com@x":        4,
		"x@dana@example.com":        1,
		"dana@10.0.0.7":             4,
		"dana@EXAMPLE.COM":          16,
		"dana@a.b.c.example.museum": 25,
	} {
		if got := part(stretch); got != want {
			t.Errorf("the first part of %q ends at %d, expected %d", stretch, got, want)
		}
	}
}

// An event whose text holds a field named in one word is judged like any
// other: it is in the timeline for the address it came from and for
// nothing else, the source is suspicious, and the check of the exposed
// key finds the same use. Only what followed the name of the field is
// gone. Written as name=value or with a colon and a space, the record
// itself refuses it, and so does the timeline.
func TestAnEventWithAFieldNamedInOneWordIsStillJudged(t *testing.T) {
	const planted = "PLANTED-value"
	fields := map[string]func(e *activity.Event, text string){
		"action":   func(e *activity.Event, text string) { e.Action += " " + text },
		"account":  func(e *activity.Event, text string) { e.Account += " " + text },
		"resource": func(e *activity.Event, text string) { e.Resource += ", " + text },
	}
	opts := keyuse.Options{Since: since, Until: until, Logs: whole()}
	key := keyuse.Key{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: accessKey}
	// Each name is tried with a space after it and with an "@".
	var written []string
	for _, name := range append(append([]string(nil), fieldNames...), longNames...) {
		written = append(written, name+" ", name+"@")
	}
	for _, name := range written {
		for field, put := range fields {
			// The build wrote the same field before the incident, with
			// another value: without the values the two texts are one.
			before, e := made{at: -600, ip: runner}.event(), later()
			before.KeyID, e.KeyID = accessKey, accessKey
			put(&before, name+"PLANTED-earlier")
			put(&e, name+planted)
			for _, event := range []activity.Event{before, e} {
				if err := event.Check(); err != nil {
					t.Fatalf("%s in the %s is refused by the record, and tries nothing here: %v", name, field, err)
				}
			}
			events := []activity.Event{before, e}
			given := append([]activity.Event(nil), events...)

			report, err := Of(events, opts)
			if err != nil {
				t.Errorf("%s in the %s: %v", name, field, err)
				continue
			}
			if len(report.Lines) != 1 {
				t.Fatalf("%s in the %s: %d lines", name, field, len(report.Lines))
			}
			line := report.Lines[0]
			if line.IP != thief || !reflect.DeepEqual(line.Why, []Reason{NewAddress}) || !line.At.Equal(e.At) {
				t.Errorf("%s in the %s: the line is %+v", name, field, line)
			}
			if aws := source(t, report, activity.AWS); report.State != Suspicious || aws.State != Suspicious || aws.Suspicious != 1 {
				t.Errorf("%s in the %s: the report is %s and the source %+v", name, field, report.State, aws)
			}
			out, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(out, []byte("PLANTED")) || bytes.Contains(out, []byte(accessKey)) {
				t.Errorf("%s in the %s: the timeline holds what followed it, or the key: %+v", name, field, line)
			}

			// The record is as it was, and the check of the key reads it
			// as before: used from an address it was never used from.
			if !reflect.DeepEqual(events, given) {
				t.Errorf("%s in the %s: the timeline changed the record", name, field)
			}
			uses, err := keyuse.Check(events, []keyuse.Key{key}, opts)
			if err != nil {
				t.Fatalf("%s in the %s: %v", name, field, err)
			}
			if f := uses.Findings[0]; f.State != keyuse.Unfamiliar || f.Uses != 1 || len(f.Unfamiliar) != 1 {
				t.Errorf("%s in the %s: the check of the key gives %s, %d uses, %d places", name, field, f.State, f.Uses, len(f.Unfamiliar))
			}

			for _, sign := range []string{"=", ": ", `":"`} {
				refused := later()
				put(&refused, strings.TrimRight(name, " @")+sign+planted)
				none, err := judge(refused)
				if err == nil || !strings.Contains(err.Error(), "event 2 cannot be put in a timeline: its "+field) {
					t.Errorf("%s%svalue in the %s gave %v", name, sign, field, err)
					continue
				}
				if strings.Contains(err.Error(), "PLANTED") || !reflect.DeepEqual(none, Report{}) {
					t.Errorf("%s%svalue in the %s: the answer repeats it, or something was made of the record: %v, %+v", name, sign, field, err, none)
				}
			}
		}
	}
}

// What a report prints beside a timeline goes through the same guard as
// the lines: the three entrances for it keep what a line keeps.
func TestTheGuardForWhatStandsBesideATimeline(t *testing.T) {
	for _, c := range named {
		for what, kept := range map[string]string{"action": Action("sts:GetCallerIdentity " + c.text), "account": Account(c.text)} {
			if strings.Contains(kept, c.planted) {
				t.Errorf("%q as %s keeps %q", c.text, what, kept)
			}
		}
		if Action(c.text) != operation(c.text) || Account(c.text) != identity(c.text) {
			t.Errorf("%q is not kept as a line keeps it", c.text)
		}
	}
	for _, text := range []string{accessKey, sessionID, "key " + accessKey, hex32, "x" + hex64, "sha256:" + hex64, "MD5:" + pairs, pairs, googleKey} {
		if !NamesKey(text) {
			t.Errorf("%q is not taken for the name of a key", text)
		}
	}
	// The names a team gives its keys are names.
	for _, text := range []string{"", "AWS_DEPLOY_KEY", "RELEASE_BOT_TOKEN", "AZURE_CREDENTIALS", "deploy key 2", "npm token / publish", "prod.db-password", keyUUID} {
		if NamesKey(text) {
			t.Errorf("%q is taken for the name of a key", text)
		}
	}

	// The kind of an action, as a line of the same action says it.
	for _, c := range []struct {
		source, action string
		want           Spread
	}{
		{activity.AWS, "iam:CreateAccessKey", KeyMade},
		{activity.AWS, "iam:CreateAccessKey " + accessKey, KeyMade},
		{activity.AWS, "iam:CreateAccessKey/" + accessKey, KeyMade},
		{activity.GitHub, "git.push (forced)", CodePushed},
		{activity.Azure, "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", MemberAdded},
		{activity.AWS, "sts:GetCallerIdentity", ""},
		{activity.AWS, "git.push", ""},
		{activity.AWS, accessKey, ""},
		{activity.Trap, activity.TrapKeyUsed, ""},
	} {
		if got := SpreadOf(c.source, c.action); got != c.want {
			t.Errorf("%s %q is said to be %q, expected %q", c.source, c.action, got, c.want)
		}
		if c.source != activity.Trap {
			if line := listed(t, stolen(c.source, c.action, thief, false)); line.Spread != SpreadOf(c.source, c.action) {
				t.Errorf("%s %q: the line says %q", c.source, c.action, line.Spread)
			}
		}
	}
}

// Whatever a resource holds, what is kept of it is its beginning, and
// holds neither a word that says a secret or a key is named next nor the
// name of a key.
func FuzzWhere(f *testing.F) {
	for _, seed := range []string{
		"acme/checkout-api, secret DEPLOY_WEBHOOK_URL", "secret prod/payments-db", "arn:aws:kms:eu-west-1:123456789012:key/0a1b",
		"user ci-deploy, AccessKey AKIAIOSFODNN7EXAMPLE", "projects/acme-prod/secrets/stripe-live/versions/3", "acme/checkout-api", "", " , /:",
		`{"password":"x"}`, "a=b;AccountKey=c", "x sha256:" + hex64, hex32 + "AKIAIOSFODNN7EXAMPLE", "MD5:" + pairs, googleKey,
		"dana secretBinary x", "acme, apiToken@x", "deploy-key@acme.example.com/keys/x", "x@y.com@token@z.com", "a@b.co_" + accessKey, "token@b.co" + sessionID,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, resource string) {
		where, leftOut := Where(resource)
		if !strings.HasPrefix(resource, where) || leftOut == (where == resource) {
			t.Fatalf("%q gives %q (left out: %v)", resource, where, leftOut)
		}
		if keyName.MatchString(where) {
			t.Fatalf("%q keeps the name of a key: %q", resource, where)
		}
		if start, _ := announced(where); start >= 0 {
			t.Fatalf("%q keeps %q", resource, where)
		}
		if again, _ := Where(where); again != where {
			t.Fatalf("%q gives %q, and that gives %q", resource, where, again)
		}
	})
}

// Whatever a text holds, what the timeline keeps of it holds nothing in
// the form of a key's name, and is kept as it is when it comes again.
func FuzzKept(f *testing.F) {
	for _, c := range named {
		f.Add(c.text)
	}
	for _, seed := range []string{"", "sts:GetCallerIdentity", user, "github-actions[bot]", "[removed]", "key", "key ", " key x", hex32 + accessKey, "ssh-rsa AAAA", "a/keys/0a1b2c3d4e", "tokeY" + hex32} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		where, _ := place(text)
		for what, kept := range map[string]string{"action": operation(text), "account": identity(text), "resource": where} {
			if keyName.MatchString(kept) || digest.MatchString(kept) {
				t.Fatalf("%q as %s keeps the name of a key: %q", text, what, kept)
			}
			var again string
			switch what {
			case "action":
				again = operation(kept)
			case "account":
				again = identity(kept)
			case "resource":
				again, _ = place(kept)
			}
			if again != kept {
				t.Fatalf("%q as %s gives %q, and that gives %q", text, what, kept, again)
			}
		}
		if start, _ := announced(where); start >= 0 {
			t.Fatalf("%q as resource keeps %q", text, where)
		}
		// Of an account, nothing follows the word that announces but the
		// mark that something was removed.
		account := identity(text)
		if _, end := announced(account); end >= 0 {
			if rest := strings.TrimLeft(account[end:], "/:= "); rest != "" && rest != removed && strings.ContainsAny(rest, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
				t.Fatalf("%q as account keeps %q after the word", text, rest)
			}
		}
		// An action is the name of an operation, with or without the mark.
		if action := operation(text); action != removed && operationName.FindString(strings.TrimSuffix(action, " "+removed)) != strings.TrimSuffix(action, " "+removed) {
			t.Fatalf("%q as action gives %q", text, action)
		}
	})
}

// A value that a naming word announces is not kept, whatever stands
// before and after and whatever sign joins the two.
func FuzzAnnounced(f *testing.F) {
	signs := []string{" ", ": ", "=", `":"`, "|", ") ", "/", ",", ";", "\t", " = ", "' '", "@"}
	f.Add("dana", uint8(0), uint8(0), "")
	f.Add("acme/checkout-api,", uint8(3), uint8(1), " and more")
	f.Add("", uint8(9), uint8(6), "/versions/3")
	f.Add(`{"user":"dana","`, uint8(3), uint8(3), `"}`)
	for i := range append(append([]string(nil), fieldNames...), longNames...) {
		f.Add("dana,", uint8(16+i), uint8(1), "")
		f.Add(`{"`, uint8(16+i), uint8(3), `"}`)
		f.Add("dana@example.com", uint8(16+i), uint8(12), "/versions/3")
	}
	f.Add("x@", uint8(9), uint8(12), "@example.com")
	f.Add("", uint8(6), uint8(12), ".example")
	f.Fuzz(func(t *testing.T, before string, word, sign uint8, behind string) {
		const planted = "PLANTED"
		if strings.Contains(before+behind, "PLANT") {
			t.Skip()
		}
		words := append(append(append([]string{"pass", "accessKeys", "client_secret", "SecretId", "API-TOKEN", "db.password2"}, naming...), fieldNames...), longNames...)
		joined := signs[int(sign)%len(signs)]
		text := before + " " + words[int(word)%len(words)] + joined + planted + behind
		// Behind an "@", what reads like the name of a host is the rest of
		// an address, and stays.
		if joined == "@" {
			rest := planted + behind
			if end := strings.IndexFunc(rest, func(r rune) bool { return r < 0x80 && !joins(byte(r)) }); end >= 0 {
				rest = rest[:end]
			}
			if host.MatchString(rest) {
				t.Skip()
			}
		}
		where, _ := place(text)
		for what, kept := range map[string]string{"action": operation(text), "account": identity(text), "resource": where} {
			if strings.Contains(kept, planted) {
				t.Fatalf("%q as %s keeps %q", text, what, kept)
			}
		}
	})
}
