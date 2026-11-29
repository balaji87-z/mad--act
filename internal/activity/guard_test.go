package activity

import (
	"bytes"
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
		"builds/0a1b2c3d4e5f60718293a4b5c6d7e8f9/checkoutApi/app.tgz",
		// A commit and a hash, in small letters.
		"4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		"d2f9fa9d99bb30b2b67fc6b0ea2694f345c0961596e0fd82561010b4f7570c2d",
		"00000000-0000-4000-8000-000000000002",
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
			if len(batch.Events)+len(batch.Unread) != batch.Entries {
				t.Fatalf("%s: %d entries gave %d events and %d that were not read", source, batch.Entries, len(batch.Events), len(batch.Unread))
			}
			if err := Write(io.Discard, batch.Events); err != nil {
				t.Fatalf("%s: %v", source, err)
			}
		}
	})
}
