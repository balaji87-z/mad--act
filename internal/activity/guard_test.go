package activity

import (
	"bytes"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The made-up secrets of these tests are put together from pieces, so that
// no file of the project holds a text with the whole shape of a token.
var (
	letters = "q7RtY2uWx9ZaB4cD"
	// mixed reads like a key without a telling beginning, such as the
	// secret half of an AWS key: 40 letters, digits and signs.
	mixed = "wJ4lrXUtnFE7I/K7MDeNG/bPxRfi3YzQ8mN1pL5v"

	secrets = map[string]string{
		"a GitHub token":              "ghp_" + strings.Repeat(letters, 2) + "1234",
		"a GitHub token of an app":    "ghs_" + strings.Repeat(letters, 2),
		"a fine-grained GitHub token": "github_pat_" + letters + "_" + strings.Repeat(letters, 3),
		"an npm token":                "npm_" + strings.Repeat(letters, 2) + "abcd",
		"a PyPI token":                "pypi-" + strings.Repeat(letters, 4),
		"a GitLab token":              "glpat-" + letters + "wxyz",
		"a Docker Hub token":          "dckr_" + "pat_" + letters + "wxyz",
		"a Slack token":               "xoxb-" + "123456789012-" + letters,
		"a Google API key":            "AIza" + strings.Repeat(letters, 2) + "abc",
		"a Google access token":       "ya29." + strings.Repeat(letters, 3),
		"a Stripe key":                "sk_" + "live_" + letters + letters,
		"a signed token":              "eyJ" + letters + "." + "eyJ" + letters + "." + letters,
		"a key with no beginning":     mixed,
		"a session token":             strings.Repeat(mixed, 6),
		"a private key":               "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQ" + letters + "\n-----END " + "PRIVATE KEY-----",
	}
)

func TestScrubTakesOutWhatIsShapedLikeASecret(t *testing.T) {
	for what, secret := range secrets {
		for _, around := range []string{"%s", "curl/8.4.0 %s", "arn:aws:s3:::acme-builds/%s", "x (%s) y", "acme/checkout-api, %s"} {
			text := strings.Replace(around, "%s", secret, 1)
			got := clean(text)
			if strings.Contains(got, secret) || strings.Contains(got, secret[len(secret)/2:]) || !strings.Contains(got, removed) {
				t.Errorf("%s in %q: kept as %q", what, around, got)
			}
			if again := clean(got); again != got {
				t.Errorf("%s: cleaning a second time changed %q to %q", what, got, again)
			}
		}
	}

	secret := "Hunter2" + letters
	for _, c := range []struct{ in, want string }{
		// A web address: the user name and password go, and so does what
		// follows the path, where signed addresses keep the signature.
		{"https://deploy:" + secret + "@files.example.com/builds/app.tgz", "https://files.example.com/builds/app.tgz"},
		{"https://acme-builds.s3.amazonaws.com/app.tgz?X-Amz-Credential=x&X-Amz-Signature=" + secret, "https://acme-builds.s3.amazonaws.com/app.tgz"},
		{"https://acmeprodfiles.blob.core.windows.net/c/app.tgz?sv=2022&sig=" + secret, "https://acmeprodfiles.blob.core.windows.net/c/app.tgz"},
		{"postgres://app:" + secret + "@db.example.com:5432/shop", "postgres://db.example.com:5432/shop"},
		{"https://hooks.slack.com/services/T000/B000/" + secret, "https://hooks.slack.com/" + removed},
		// A header and a setting that say what they carry.
		{"curl/8.4.0 Authorization: Bearer " + secret, "curl/8.4.0 Authorization: " + removed},
		{"tool/1.0 bearer " + secret, "tool/1.0 bearer " + removed},
		{"deploy --password=" + secret + " --region=eu", "deploy --password=" + removed + " --region=eu"},
		{"DB_PASSWORD=" + secret, "DB_PASSWORD=" + removed},
		{"client_secret=" + secret + "&grant_type=x", "client_secret=" + removed + "&grant_type=x"},
		{"sig=" + secret, "sig=" + removed},
	} {
		if got := clean(c.in); got != c.want {
			t.Errorf("clean(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

// Names are not secrets. The texts that logs really hold in the fields
// that are read must come through as they are.
func TestScrubLeavesNamesAlone(t *testing.T) {
	for _, name := range []string{
		"git.push", "org.update_actions_secret", "personal_access_token.access_granted", "repository_secret.create",
		"secretsmanager:GetSecretValue", "sts:AssumeRoleWithWebIdentity", "iam:CreateAccessKey", "kms:GenerateDataKey",
		"google.iam.admin.v1.CreateServiceAccountKey", "Microsoft.Storage/storageAccounts/listKeys/action",
		"Microsoft.KeyVault/vaults/secrets/write",
		"acme/checkout-api", "acme, user new-helper-9", "dana-dev", "deploy@acme-prod.iam.gserviceaccount.com",
		"arn:aws:iam::123456789012:user/ci-deploy",
		"arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/dana@acme.example",
		"arn:aws:iam::123456789012:role/service-role/AWSCodePipelineServiceRole-us-east-1-checkoutApiProd2",
		"arn:aws:iam::123456789012:role/service-role/AWSCodePipelineServiceRoleForCheckoutApiProduction2026",
		"arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/payments-db-AbCdEf",
		"arn:aws:s3:::acme-builds/releases/2026/01/12/checkoutApi/build/output/bundle.tgz",
		"arn:aws:s3:::acmeBuilds2026/releases/checkoutApi/build0042/output/bundleForProduction",
		"arn:aws:lambda:us-east-1:123456789012:function:checkoutApiOrderProcessorProduction2026Blue",
		"secret prod/payments-db", "bucket acme-builds/releases/checkout-api.tgz",
		"projects/_/buckets/acme-prod-backups/objects/db/2026-01-11.sql.gz",
		"projects/acme-prod/secrets/db-password/versions/3",
		"projects/-/serviceAccounts/112233445566778899000",
		"/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/prodRg01/providers/Microsoft.Storage/storageAccounts/acmeprodfiles",
		"/subscriptions/1f2e3d4c-5b6a-7980-a1b2-c3d4e5f60718/resourceGroups/rgProd01/providers/Microsoft.Compute/virtualMachines/buildAgent07",
		"/SUBSCRIPTIONS/1F2E3D4C-5B6A-7980-A1B2-C3D4E5F60718/RESOURCEGROUPS/PROD/PROVIDERS/MICROSOFT.STORAGE/STORAGEACCOUNTS/ACMEPRODFILES",
		"builds/0a1b2c3d4e5f60718293a4b5c6d7e8/checkoutApi/app.tgz",
		// A digest that says what it is, and the short form of a commit.
		"image acme/checkout-api@sha256:d2f9fa9d99bb30b2b67fc6b0ea2694f345c0961596e0fd82561010b4f7570c2d",
		"acme/checkout-api, commit 4b825dc",
		"00000000-0000-4000-8000-000000000002",
		// The names secrets and keys go by, and a name with one of the
		// words in it that gives no value to anything.
		"user ci-deploy, AccessKey AKIAIOSFODNN7EXAMPLE", "acme/checkout-api, secret DEPLOY_WEBHOOK_URL", "key 0a1b2c3d-1111-4222-8333-444455556666",
		"arn:aws:kms:eu-west-1:123456789012:key/0a1b2c3d-1111-4222-8333-444455556666", "iamcredentials:GenerateAccessToken",
		"serviceAccount:secret-reader@acme-prod.iam.gserviceaccount.com", "deploy-key@acme-prod.iam.gserviceaccount.com",
		"arn:aws:iam::123456789012:user/key-rotator", "acme/token-service", "team secrets-admins", "apikeys:CreateKey",
		"projects/acme-prod/locations/global/keyRings/prod-ring/cryptoKeys/deploy", "bypass=1", "compass: north", "passport:7",
		"team deploy-key rotation", "acme, x-api-key 17",
		// Long names that change like a name: with words in them, or
		// nearly all in capitals. And names shorter than a key.
		"arn:aws:iam::123456789012:role/ACMEProdEKSNodeIAMRoleForUSEast1AndEUWest2",
		"ACMEPRODUCTIONBUILD2026RELEASE01v2CANDIDATE3b",
		"entry aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA3cD6", "tasks/01hq8zk3j9x2m7q1w8e5r4t6y0u2", "TASKS/01HQ8ZK3J9X2M7Q1W8E5R4T6Y0",
		// Names in small letters and digits, and a path of numbered parts.
		"checkoutapiorderprocessorproduction2026blue", "arn:aws:s3:::acmebuilds/run42/step7/job19/out3/log8/part5/x2y/abc9",
		"git/2.39.2", "TruffleHog", "python-requests/2.31.0",
		"aws-cli/2.15.10 md/awscrt#0.19.19 ua/2.0 os/linux#6.5 md/arch#x86_64 lang/python#3.11.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/prompt#off md/command#sts.get-caller-identity",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"google-cloud-sdk gcloud/460.0.0 command/gcloud.iam.service-accounts.keys.create",
		"https://github.com/acme/checkout-api",
	} {
		if got := clean(name); got != name {
			t.Errorf("clean changed a name:\n was %q\n got %q", name, got)
		}
	}
}

func TestCleanKeepsPlainTextOfALimitedLength(t *testing.T) {
	if got := clean("  caf\u00e9 \x1b[31mred\x00\n "); got != "caf?? ?[31mred??" {
		t.Errorf("got %q", got)
	}
	long := clean(strings.Repeat("word ", 200))
	if len(long) != longest || !strings.HasSuffix(long, "...") || clean(long) != long {
		t.Errorf("got %d characters: %q", len(long), long)
	}
	// The end of a cut text is not read as something else: a key that
	// the cut runs through is not kept by halves.
	cut := clean(strings.Repeat("x", longest-25) + " " + mixed)
	if strings.Contains(cut, mixed[:12]) {
		t.Errorf("got %q", cut)
	}
}

// A key is named, never kept.
func TestKeyNames(t *testing.T) {
	for _, name := range []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ASIAIOSFODNN7EXAMPLE",
		"sha256:d2f9fa9d99bb30b2b67fc6b0ea2694f345c0961596e0fd82561010b4f7570c2d",
		"sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=",
		"sha256:EH4L8o6PfCqipALbL+QT62lyqUtnI7ql0SPbkaQnjv8",
		"//iam.googleapis.com/projects/acme-prod/serviceAccounts/deploy@acme-prod.iam.gserviceaccount.com/keys/0a1b2c3d4e5f60718293a4b5c6d7e8f901234567",
	} {
		if got := keyName(name); got != name {
			t.Errorf("keyName(%q) = %q", name, got)
		}
	}
	for what, secret := range secrets {
		if got := keyName(secret); got != "" {
			t.Errorf("%s was taken for the name of a key", what)
		}
	}
	for _, not := range []string{
		mixed, "KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=", "sha256:" + mixed, "sha256:abc", "AKIA", "akiaiosfodnn7example",
		"AKIAIOSFODNN7EXAMPLE " + mixed, "key 17", "//iam.googleapis.com/projects/acme/serviceAccounts/x/keys/" + mixed,
	} {
		if got := keyName(not); got != "" {
			t.Errorf("keyName(%q) = %q, expected nothing", not, got)
		}
	}
	if got := hashed("KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ="); got != "sha256:KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ=" {
		t.Errorf("got %q", got)
	}
	if got := hashed("ghp_" + letters + letters); got != "" {
		t.Errorf("a token where its hash belongs was kept as %q", got)
	}
}

// planted is in every made-up password of the tests below.
const plantedValue = "PLANTED-hunter2"

// secretNames are names that say their value is a secret, as programs
// and people write them.
var secretNames = []string{
	"password", "Password", "PASSWORD", "db_password", "db.password2", "passwd", "pwd", "passphrase", "passcode", "pass", "db_pass", "DB-PASS",
	"secret", "client_secret", "clientSecret", "secretBinary", "token", "apiToken", "accessTokenExpiresAt", "x-auth-token",
	"signature", "credential", "credentials", "key", "AccountKey", "SharedAccessKey", "api_key", "apikey", "keyMaterial", "privateKeyData",
}

// A value that its name says is a secret is taken out, however the two
// are joined: by an equals sign, by a colon behind a quotation mark or
// before a space or a quotation mark, or, written as an option of a
// command, by a space. What stands around them stays.
func TestScrubTakesOutAValueThatItsNameSaysIsASecret(t *testing.T) {
	joined := []string{"=", " = ", `="`, "='", `"="`, `'='`, `":"`, `": "`, `" : "`, ": ", " : ", `:"`, `: "`, ": '", `\":\"`}
	for _, name := range secretNames {
		for _, sign := range joined {
			for _, before := range []string{"", "dana ", "dana, ", `{"user":"dana","`, "login?", "scope=read&", "vault acme-vault; "} {
				text := before + name + sign + plantedValue
				got := clean(text)
				if strings.Contains(got, "PLANTED") || strings.Contains(got, "hunter2") {
					t.Errorf("%q is kept as %q", text, got)
				}
				if !strings.HasPrefix(got, strings.TrimSpace(before+name)) || !strings.HasSuffix(got, removed) {
					t.Errorf("%q gives %q: the name is to stay, and the mark to stand for the value", text, got)
				}
				if again := scrub(got); again != got {
					t.Errorf("%q: scrubbing %q a second time gives %q", text, got, again)
				}
			}
		}
		// As an option of a command.
		for _, dashes := range []string{"-", "--"} {
			text := "deploy " + dashes + name + " " + plantedValue + " --region eu"
			if got, want := clean(text), "deploy "+dashes+name+" "+removed+" --region eu"; got != want {
				t.Errorf("%q gives %q, expected %q", text, got, want)
			}
		}
	}
	// A colon with nothing around it gives a value to a name that ends in
	// one of the words.
	for _, name := range []string{"password", "db_password", "pwd", "pass", "db_pass", "secret", "clientSecret", "token", "apiToken", "credential", "key", "AccountKey", "api_key"} {
		for _, before := range []string{"", "dana ", "dana, ", "login?", "vault acme-vault; "} {
			text := before + name + ":" + plantedValue + " and more"
			if got, want := clean(text), before+name+":"+removed+" and more"; got != want {
				t.Errorf("%q gives %q, expected %q", text, got, want)
			}
		}
	}
	for _, c := range []struct{ in, want string }{
		{"dana password: " + plantedValue, "dana password: " + removed},
		{"dana password: PLANTED correct horse battery, next", "dana password: " + removed + ", next"},
		{`{"user":"dana","password":"` + plantedValue + `"}`, `{"user":"dana","password":` + removed + `}`},
		{`{"password": "PLANTED correct horse", "mfa": true}`, `{"password": ` + removed + `, "mfa": true}`},
		{`{\"password\":\"` + plantedValue + `\"}`, `{\"password\":` + removed},
		{`dana password:"PLANTED correct horse" (ci)`, "dana password:" + removed + " (ci)"},
		{"dana password='PLANTED correct horse' (ci)", "dana password=" + removed + " (ci)"},
		{`dana pass:"PLANTED correct horse" (ci)`, "dana pass:" + removed + " (ci)"},
		{"dana db_pass:'PLANTED correct horse' (ci)", "dana db_pass:" + removed + " (ci)"},
		{`dana pass :"PLANTED correct horse" (ci)`, "dana pass :" + removed + " (ci)"},
		{`dana passwords :"PLANTED correct horse" (ci)`, "dana passwords :" + removed + " (ci)"},
		{"AccountKey=" + plantedValue, "AccountKey=" + removed},
		{"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + plantedValue + ";EndpointSuffix=core.windows.net",
			"DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + removed + ";EndpointSuffix=core.windows.net"},
		{"deploy --password " + plantedValue + " --region eu", "deploy --password " + removed + " --region eu"},
		{"dana -pass " + plantedValue, "dana -pass " + removed},
		{"dana pass=" + plantedValue, "dana pass=" + removed},
		{"token: " + plantedValue + ", repository acme/checkout-api", "token: " + removed + ", repository acme/checkout-api"},
		{"password: " + removed + "}", "password: " + removed + "}"},
	} {
		if got := clean(c.in); got != c.want {
			t.Errorf("clean(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

// A long number in hexadecimal that nothing says is a digest is taken
// out: many keys are written as one, and so is the password of a trap
// key. A digest that says what it is, with the length it has, is the name
// of something and stays, and so does the name of an entry.
func TestScrubTakesOutABareDigest(t *testing.T) {
	hex := func(n int) string { return strings.Repeat("0f3a9c", n)[:n] }
	for _, n := range []int{32, 40, 64, 128} {
		for _, digest := range []string{hex(n), strings.ToUpper(hex(n)), hex(n/2) + strings.ToUpper(hex(n/2))} {
			for around, want := range map[string]string{
				"%s":                                removed,
				"dana %s":                           "dana " + removed,
				"arn:aws:s3:::acme-builds/%s/a.tgz": "arn:aws:s3:::acme-builds/" + removed + "/a.tgz",
				"acme/checkout-api, commit %s":      "acme/checkout-api, commit " + removed,
				"curl/8.4.0 (%s)":                   "curl/8.4.0 (" + removed + ")",
				"x%sy":                              "x" + removed + "y",
				"md5:%s":                            "md5:" + removed,
				"sha256=%s":                         "sha256=" + removed,
				"xsha256:%s":                        "xsha256:" + removed,
			} {
				text := strings.Replace(around, "%s", digest, 1)
				if got := clean(text); got != want {
					t.Errorf("clean(%q) = %q, expected %q", text, got, want)
				}
			}
		}
	}
	// With what says which digest it is, and the length that one has.
	for label, n := range map[string]int{"sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96, "sha512": 128, "SHA256": 64, "sha-256": 64} {
		for _, around := range []string{"%s", "token %s", "image acme/checkout-api@%s", "(%s)"} {
			name := strings.Replace(around, "%s", label+":"+hex(n), 1)
			if got := clean(name); got != name {
				t.Errorf("clean changed %q to %q", name, got)
			}
			short := strings.Replace(around, "%s", label+":"+hex(n-8), 1)
			if got := clean(short); strings.Contains(got, hex(n-8)) {
				t.Errorf("a digest of another length was kept: %q", got)
			}
		}
	}
	// Shorter numbers, and numbers in parts, are names.
	for _, name := range []string{hex(31), "0a1b2c3d-1111-4222-8333-444455556666", "commit 4b825dc642cb6eb9a060e54bf8d692", hex(16) + "-" + hex(16), hex(20) + "/" + hex(20)} {
		if got := clean(name); got != name {
			t.Errorf("clean changed %q to %q", name, got)
		}
	}

	// In an event: refused in a text, and kept as the name of the entry.
	good := Event{At: time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC), Source: AWS, Action: "sts:GetCallerIdentity", IP: "203.0.113.66", ID: hex(32)}
	if err := good.Check(); err != nil || good.tidy() != good {
		t.Errorf("an entry named by a long number: %v, %+v", err, good.tidy())
	}
	// A name that cannot be kept for another reason says that reason.
	odd := good
	odd.ID += "\x1b"
	if err := odd.Check(); err == nil || !strings.Contains(err.Error(), "its id is not plain text") {
		t.Errorf("an entry named by a long number and a sign that is not text: %v", err)
	}
	for field, change := range map[string]func(*Event){
		"action":     func(e *Event) { e.Action += " " + hex(40) },
		"account":    func(e *Event) { e.Account = "dana " + hex(32) },
		"resource":   func(e *Event) { e.Resource = "bucket acme-builds/" + hex(64) },
		"user_agent": func(e *Event) { e.Agent = "curl/8.4.0 " + hex(40) },
	} {
		bad := good
		change(&bad)
		err := bad.Check()
		if err == nil || !strings.Contains(err.Error(), "its "+field+" holds something shaped like a secret") || strings.Contains(err.Error(), hex(32)) {
			t.Errorf("a digest in the %s: %v", field, err)
		}
		if kept := bad.tidy(); strings.Contains(kept.Action+kept.Account+kept.Resource+kept.Agent, hex(32)) || kept.Check() != nil {
			t.Errorf("a digest in the %s is kept: %+v", field, kept)
		}
	}
}

// A key with little variety in it is taken for a key too: one that
// changes between capitals, small letters and digits less often than a
// random one, and one written in small letters and digits alone, or in
// capitals and digits alone.
func TestKeysWithLittleVarietyAreTakenForKeys(t *testing.T) {
	// The secret half of the key AWS prints in its documentation.
	documented := "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
	for _, key := range []string{
		documented, strings.ReplaceAll(documented, "/", "+"),
		"k3j9x2m7q1w8e5r4t6y0u2i9o3p5a7s1", "K3J9X2M7Q1W8E5R4T6Y0U2I9O3P5A7S1", "key-" + "k3j9x2m7q1w8e5r4t6y0u2i9o3p5a7s1d8f6",
		// A key with a slash after every second character changes from
		// one kind to another mostly at its slashes.
		"KQ/zx/7W/pm/3R/hv/9T/gk/" + "5N/jw/2M/qz/8L/rv/4H/ys",
	} {
		for _, around := range []string{"%s", "user ci-deploy %s", "arn:aws:s3:::acme-builds/%s", "x (%s) y"} {
			text := strings.Replace(around, "%s", key, 1)
			if got := clean(text); strings.Contains(got, key[len(key)-12:]) || !strings.Contains(got, removed) {
				t.Errorf("%q is kept as %q", text, got)
			}
		}
	}

	source := rand.New(rand.NewSource(20260112))
	for _, c := range []struct {
		what, alphabet string
		length         int
	}{
		{"small letters and digits", "abcdefghijklmnopqrstuvwxyz0123456789", 32},
		{"small letters and digits", "abcdefghijklmnopqrstuvwxyz0123456789", 40},
		{"capitals and digits", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 32},
		{"capitals and digits", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 64},
	} {
		const tries = 2000
		missed := 0
		for i := 0; i < tries; i++ {
			key := make([]byte, c.length)
			for j := range key {
				key[j] = c.alphabet[source.Intn(len(c.alphabet))]
			}
			if got := clean("user ci-deploy " + string(key)); got != "user ci-deploy "+removed {
				missed++
			}
		}
		if missed*100 > tries*5 {
			t.Errorf("%d of %d made-up keys of %d %s were kept", missed, tries, c.length, c.what)
		}
	}
}

// What the record refuses of these, it refuses in every text of an event,
// when it is written and when it is read; a reader cleans it. The
// message says which text, and repeats nothing of it.
func TestTheRecordRefusesOrCleansEachOfThem(t *testing.T) {
	documented := "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
	digest := strings.Repeat("0f", 16)
	bad := map[string]string{
		"a password behind a colon":         "dana password: " + plantedValue,
		"a password in JSON":                `{"user":"dana","password":"` + plantedValue + `"}`,
		"the key of a storage account":      "AccountKey=" + plantedValue,
		"a password as an option":           "deploy --password " + plantedValue,
		"a bare digest":                     "dana " + digest,
		"a key with little variety":         "user ci-deploy " + documented,
		"a key in small letters and digits": "user k3j9x2m7q1w8e5r4t6y0u2i9o3p5a7s1",
	}
	good := Event{At: time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC), Source: AWS, Action: "sts:GetCallerIdentity", Account: "dana", IP: "203.0.113.66", Resource: "account 123456789012"}
	hidden := []string{"PLANTED", "hunter2", digest, documented[20:], "q1w8e5r4t6y0"}
	holds := func(text string) bool {
		for _, h := range hidden {
			if strings.Contains(text, h) {
				return true
			}
		}
		return false
	}
	for what, text := range bad {
		for field, put := range map[string]func(*Event){
			"action":     func(e *Event) { e.Action += " " + text },
			"account":    func(e *Event) { e.Account = text },
			"resource":   func(e *Event) { e.Resource = text },
			"user_agent": func(e *Event) { e.Agent = "curl/8.4.0 " + text },
		} {
			e := good
			put(&e)
			var out bytes.Buffer
			err := Write(&out, []Event{good, e})
			if err == nil || out.Len() != 0 || holds(err.Error()) || !strings.Contains(err.Error(), "event 2 cannot be written down: its "+field+" holds something shaped like a secret") {
				t.Errorf("%s in the %s: written as %q, with %v", what, field, out.String(), err)
			}
			line, encodeErr := json.Marshal(e)
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			events, err := Read(bytes.NewReader(append(line, '\n')))
			if err == nil || events != nil || holds(err.Error()) || !strings.Contains(err.Error(), "line 1 is not an event of an activity record: its "+field) {
				t.Errorf("%s in the %s: read as %+v, with %v", what, field, events, err)
			}
			kept := e.tidy()
			if holds(kept.Action+kept.Account+kept.Resource+kept.Agent) || kept.Check() != nil {
				t.Errorf("%s in the %s is kept after cleaning: %+v", what, field, kept)
			}
		}

		// From a log: the name a request gives, and the program that
		// made it, are fields that are read.
		quoted, err := json.Marshal(text)
		if err != nil {
			t.Fatal(err)
		}
		log := `{"Records":[{"eventTime":"2026-01-12T10:35:02Z","eventSource":"iam.amazonaws.com","eventName":"GetUser","sourceIPAddress":"203.0.113.66",
			"eventID":"made-up","userAgent":` + string(quoted) + `,"userIdentity":{"userName":` + string(quoted) + `},"requestParameters":{"userName":` + string(quoted) + `}}]}`
		batch, err := FromAWS(strings.NewReader(log))
		if err != nil || len(batch.Events) != 1 {
			t.Fatalf("%s in a log: %v, %+v", what, err, batch)
		}
		e := batch.Events[0]
		if holds(e.Account+e.Resource+e.Agent) || e.Check() != nil || !strings.Contains(e.Account, removed) || !strings.Contains(e.Resource, removed) || !strings.Contains(e.Agent, removed) {
			t.Errorf("%s in a log is read as %+v", what, e)
		}
	}
}

// A log holds texts that strangers sent, of any length. The two steps
// that go through a text part by part take time in step with its length,
// whatever it is made of: each of these would take minutes if every part
// were looked at once for every other.
func TestALongTextIsLookedThroughInTime(t *testing.T) {
	digest := strings.Repeat("0f", 16)
	for what, look := range map[string]func(){
		"slashes":               func() { random(strings.Repeat("/", 400000)) },
		"parts in hexadecimal":  func() { random(strings.Repeat("a/", 200000)) },
		"short parts of a path": func() { random(strings.Repeat("ab/", 130000)) },
		"long parts of a path":  func() { random(strings.Repeat(strings.Repeat("ab", 200)+"/", 1000)) },
		"bare digests":          func() { bare(strings.Repeat(digest+" ", 12000)) },
		"digests that say so":   func() { bare(strings.Repeat("sha256:"+digest+digest+" ", 6000)) },
	} {
		start := time.Now()
		look()
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%s took %v", what, took)
		}
	}
}

// Two entries whose names something was removed from are not taken for
// one entry.
func TestAnEntryNameThatWasCleanedTellsNothingApart(t *testing.T) {
	moment := time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC)
	token := secrets["a GitHub token"]
	first := Event{At: moment, Source: AWS, Action: "sts:GetCallerIdentity", ID: "entry " + token}.tidy()
	second := Event{At: moment.Add(time.Minute), Source: AWS, Action: "iam:ListUsers", ID: "entry " + secrets["an npm token"]}.tidy()
	if first.ID != second.ID || !strings.Contains(first.ID, removed) {
		t.Fatalf("the names are %q and %q", first.ID, second.ID)
	}
	if got := Unique([]Event{first, second, first}); len(got) != 2 {
		t.Errorf("%d events are left: %+v", len(got), got)
	}
}

// Write is the last guard: an event that some other code built with a
// secret in it is not written, and the message does not repeat the secret.
func TestWriteRefusesAnEventWithASecret(t *testing.T) {
	good := Event{At: time.Date(2026, 1, 12, 10, 0, 0, 0, time.UTC), Source: AWS, Action: "sts:GetCallerIdentity", IP: "203.0.113.66"}
	token := secrets["a GitHub token"]
	for field, change := range map[string]func(*Event){
		"action":     func(e *Event) { e.Action = "push with " + token },
		"account":    func(e *Event) { e.Account = token },
		"resource":   func(e *Event) { e.Resource = "https://x:" + token + "@example.com/" },
		"id":         func(e *Event) { e.ID = mixed },
		"user_agent": func(e *Event) { e.Agent = "curl Authorization: Bearer " + token },
		"key_id":     func(e *Event) { e.KeyID = token },
	} {
		bad := good
		change(&bad)
		var out bytes.Buffer
		err := Write(&out, []Event{good, bad})
		switch {
		case err == nil:
			t.Errorf("%s: an event with a secret was written:\n%s", field, out.String())
		case out.Len() != 0:
			t.Errorf("%s: part of the record was written:\n%s", field, out.String())
		case strings.Contains(err.Error(), token) || strings.Contains(err.Error(), mixed) || !strings.Contains(err.Error(), "event 2") || !strings.Contains(err.Error(), field):
			t.Errorf("%s: the message is %q", field, err)
		}
	}

	for why, change := range map[string]func(*Event){
		"no time":            func(e *Event) { e.At = time.Time{} },
		"no action":          func(e *Event) { e.Action = "" },
		"an unknown source":  func(e *Event) { e.Source = "gitlab" },
		"a name for an IP":   func(e *Event) { e.IP = "cloudtrail.amazonaws.com" },
		"an IP with a port":  func(e *Event) { e.IP = "203.0.113.66:443" },
		"a control sequence": func(e *Event) { e.Account = "dana\x1b[2J" },
		"a very long text":   func(e *Event) { e.Resource = strings.Repeat("a/", 400) },
	} {
		bad := good
		change(&bad)
		if err := Write(&bytes.Buffer{}, []Event{bad}); err == nil {
			t.Errorf("an event with %s was written", why)
		}
	}
}

// A record is read strictly: a line that holds more than an event does,
// such as the whole entry of a log, or a secret, stops the reading.
func TestReadRefusesWhatIsNotARecord(t *testing.T) {
	const line = `{"at":"2026-01-12T10:31:07Z","source":"aws","action":"sts:GetCallerIdentity","account":"arn:aws:iam::123456789012:user/ci-deploy","ip":"203.0.113.66","resource":"account 123456789012"}`
	events, err := Read(strings.NewReader("\n" + line + "\n\n" + strings.Replace(line, "10:31:07Z", "12:31:08+02:00", 1) + "\n"))
	if err != nil || len(events) != 2 {
		t.Fatalf("got %+v, %v", events, err)
	}
	if at := events[1].At; at.Location() != time.UTC || !at.Equal(events[0].At.Add(time.Second)) {
		t.Errorf("a time with a zone was read as %v", at)
	}

	token := secrets["an npm token"]
	for what, bad := range map[string]string{
		"a field an event does not have": strings.Replace(line, `"source"`, `"raw":{"sessionToken":"`+token+`"},"source"`, 1),
		"a secret in the resource":       strings.Replace(line, "account 123456789012", "https://u:"+token+"@example.com/", 1),
		"a token as the key":             strings.Replace(line, `"ip"`, `"key_id":"`+token+`","ip"`, 1),
		"an unknown source":              strings.Replace(line, `"aws"`, `"gitlab"`, 1),
		"no time":                        strings.Replace(line, `"at":"2026-01-12T10:31:07Z",`, "", 1),
		"a time that is none":            strings.Replace(line, "2026-01-12T10:31:07Z", token, 1),
		"a name for an IP":               strings.Replace(line, "203.0.113.66", "sts.amazonaws.com", 1),
		"two events on a line":           line + line,
		"half a line":                    line[:len(line)/2],
		"a number for the account":       strings.Replace(line, `"arn:aws:iam::123456789012:user/ci-deploy"`, "7", 1),
		"text that is not JSON":          token,
	} {
		events, err := Read(strings.NewReader(line + "\n" + bad + "\n"))
		switch {
		case err == nil:
			t.Errorf("%s was read: %+v", what, events)
		case events != nil:
			t.Errorf("%s: events came with the mistake: %+v", what, events)
		case strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "line 2"):
			t.Errorf("%s: the message is %q", what, err)
		}
	}
}

// What the readers make of the sample logs is in the form the record
// keeps: tidying it again changes nothing, and Write takes all of it.
func TestEventsOfTheReadersAreInTheFormTheRecordKeeps(t *testing.T) {
	for _, e := range everything(t) {
		if again := e.tidy(); again != e {
			t.Errorf("tidying again changed\n %+v\n to\n %+v", e, again)
		}
		if err := e.Check(); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
}

// Keys are told from names by how often they change between capitals,
// small letters and digits. Made-up keys of the length and letters of the
// secret half of an AWS key must nearly all be taken for keys.
func TestRandomTextsAreTakenForKeys(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	source := rand.New(rand.NewSource(20260112))
	const tries = 5000
	missed := 0
	for i := 0; i < tries; i++ {
		key := make([]byte, 40)
		for j := range key {
			key[j] = alphabet[source.Intn(len(alphabet))]
		}
		if got := clean("user ci-deploy " + string(key)); got != "user ci-deploy "+removed {
			missed++
		}
	}
	if missed*100 > tries {
		t.Errorf("%d of %d made-up keys were kept", missed, tries)
	}
}

// Whatever a log holds, a cleaned text is plain, short and settled.
func FuzzClean(f *testing.F) {
	for _, secret := range secrets {
		f.Add("curl/8.4.0 " + secret)
	}
	f.Add("https://u:p@example.com/a?b=c#d")
	for _, name := range secretNames {
		f.Add("dana " + name + ": x y, z")
		f.Add(`{"` + name + `":"x"} ` + name + "=y --" + name + " z " + name + ":w")
	}
	f.Add("dana " + strings.Repeat("0f", 16) + " sha256:" + strings.Repeat("9c", 32) + " SHA1:" + strings.Repeat("3a", 20))
	f.Add("wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY k3j9x2m7q1w8e5r4t6y0u2i9o3p5a7s1")
	f.Add(strings.Repeat("aB3/", 200))
	f.Add("caf\u00e9 \x1b[31m https://example.com/caf\u00e9/menu")
	f.Fuzz(func(t *testing.T, text string) {
		got := clean(text)
		if len(got) > longest {
			t.Fatalf("%d characters were kept", len(got))
		}
		for i := 0; i < len(got); i++ {
			if got[i] < 0x20 || got[i] >= 0x7f {
				t.Fatalf("%q is not plain text", got)
			}
		}
		if again := clean(got); again != got {
			t.Fatalf("cleaning a second time changed %q to %q", got, again)
		}
		if again := cleanName(cleanName(text)); again != cleanName(text) {
			t.Fatalf("cleaning the name of an entry a second time changed %q to %q", cleanName(text), again)
		}
	})
}

// Whatever a file holds, a reader gives events that the record takes, or
// says that the file is no log.
func FuzzFrom(f *testing.F) {
	for _, log := range sampleLogs {
		raw, err := os.ReadFile(filepath.Join(samples, log.file))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(raw))
	}
	f.Fuzz(func(t *testing.T, log string) {
		for _, source := range []string{GitHub, AWS, GCP, Azure} {
			batch, err := From(source, strings.NewReader(log))
			if err != nil {
				continue
			}
			if len(batch.Events)+batch.Starts+len(batch.Unread) != batch.Entries {
				t.Fatalf("%s: %d entries gave %d events, %d starts and %d that were not read", source, batch.Entries, len(batch.Events), batch.Starts, len(batch.Unread))
			}
			if err := Write(io.Discard, batch.Events); err != nil {
				t.Fatalf("%s: %v", source, err)
			}
		}
	})
}
