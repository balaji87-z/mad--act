package keyuse

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/activity"
)

const keyList = "../../testdata/keyuse-report/exposed-keys.json"

// The list of testdata/keyuse-report holds the six exposed keys of the
// made-up record, and read from it they get the answers they get when
// they are written out in code.
func TestTheListOfExposedKeysIsRead(t *testing.T) {
	in, err := os.Open(keyList)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	keys, err := ReadKeys(in)
	if err != nil {
		t.Fatal(err)
	}
	var want []Key
	for _, e := range exposed {
		want = append(want, e.key)
	}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("the list gives\n%+v, want\n%+v", keys, want)
	}
	report, err := Check(sampleRecord(t), keys, Options{Since: since, Until: until, Logs: whole()})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(report, sampleReport(t)) {
		t.Errorf("the keys of the list are judged otherwise than the keys of the test:\n%+v", report)
	}

	// A list may be empty, and may hold a key that is found by its
	// account alone.
	for list, want := range map[string]int{
		`[]`:    0,
		" [\n]": 0,
		`[{"name": "AZURE_CREDENTIALS", "source": "azure", "account": "3f2a1b0c-0000-4000-8000-0000000000aa"}]`: 1,
	} {
		if keys, err := ReadKeys(strings.NewReader(list)); err != nil || len(keys) != want {
			t.Errorf("%s gives %d keys, %v", list, len(keys), err)
		}
	}
}

// A list of exposed keys holds names. What is not one where a name
// belongs may be the key itself, and so may anything in a field that a
// key does not have: such a list gives no keys, and the message names
// the entry by its place and repeats nothing of the list.
func TestAListThatHoldsMoreThanNamesIsRefused(t *testing.T) {
	// Made up, and put together here so that no line holds one whole.
	token := "ghp_" + strings.Repeat("q7RtY2uWx9ZaB4cD", 2) + "1234"
	secretHalf := strings.Repeat("wJa1rXu9", 5)
	password := "made-up-" + "pass-7391"
	good := `{"name": "AWS_BACKUP_KEY", "source": "aws", "key_id": "AKIAI44QH8DHBEXAMPLE"}`
	q := strconv.Quote

	for why, c := range map[string]struct{ entry, want string }{
		"a token as the key_id":             {`{"name": "RELEASE_BOT_TOKEN", "source": "github", "key_id": ` + q(token) + `}`, "its key_id is not the name of a key in a form the record knows"},
		"the secret half as the key_id":     {`{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": ` + q(secretHalf) + `}`, "The key itself must not be given"},
		"a password as the key_id":          {`{"name": "DB", "source": "aws", "key_id": ` + q(password) + `}`, "its key_id is not the name of a key"},
		"a hash without sha256:":            {`{"name": "RELEASE_BOT_TOKEN", "source": "github", "key_id": "KaN1d3G2N6+BeB8ZLHDP6/Jkw2iRmEGzAAfWvnLNzXQ="}`, "its key_id is not the name of a key"},
		"a token as the name":               {`{"name": ` + q(token) + `, "source": "github", "account": "acme-build-bot"}`, "its name is not a plain name"},
		"the secret half as the name":       {`{"name": ` + q(secretHalf) + `, "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE"}`, "its name is not a plain name"},
		"a name=value as the name":          {`{"name": ` + q("API_KEY="+password) + `, "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE"}`, "its name is not a plain name"},
		"no name":                           {`{"source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE"}`, "its name is not a plain name"},
		"a token in the account":            {`{"name": "RELEASE_BOT_TOKEN", "source": "github", "account": ` + q("bot "+token) + `}`, "its account is not plain text, or holds something shaped like a secret"},
		"a password in a web address":       {`{"name": "HOOK", "source": "github", "account": ` + q("https://ci:"+password+"@example.com") + `}`, "its account is not plain text"},
		"the value in a field of its own":   {`{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE", "value": ` + q(secretHalf) + `}`, "it has a field a key does not have"},
		"a field named after the secret":    {`{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE", ` + q(secretHalf) + `: true}`, "the key itself, a password or a token is never given"},
		"a name in capitals for the field":  {`{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE", "Secret": ` + q(token) + `}`, "it has a field a key does not have"},
		"a list where a text belongs":       {`{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": [` + q(token) + `]}`, "its key_id is not a text"},
		"a number as the name":              {`{"name": 7391, "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE"}`, "its name is not a text"},
		"a text where an entry belongs":     {q(token), "is not an entry for a key"},
		"nothing where an entry belongs":    {`null`, "cannot be looked for"},
		"neither an ID nor an account":      {`{"name": "AWS_DEPLOY_KEY", "source": "aws"}`, "it has neither a key_id nor an account to find it by"},
		"a source without a log":            {`{"name": "NPM_TOKEN", "source": "npm", "account": "acme"}`, "its source is not one of github, aws, gcp, azure"},
		"a trap key":                        {`{"name": "DEPLOY_WEBHOOK_URL", "source": "trap", "key_id": "sha256:` + strings.Repeat("ab", 32) + `"}`, "a trap key is not an exposed key"},
		"an account that is not plain text": {`{"name": "AZURE_CREDENTIALS", "source": "azure", "account": "app\u001b[2J"}`, "its account is not plain text"},
	} {
		keys, err := ReadKeys(strings.NewReader("[" + good + ",\n " + c.entry + "]"))
		switch {
		case err == nil:
			t.Errorf("%s was read: %+v", why, keys)
			continue
		case len(keys) != 0:
			t.Errorf("%s: keys came with the mistake", why)
		}
		message := err.Error()
		if !strings.HasPrefix(message, "exposed key 2 of the list ") || !strings.Contains(message, c.want) {
			t.Errorf("%s: the message is %q, want %q", why, message, c.want)
		}
		for _, held := range []string{token, secretHalf, password, "AKIA", "KaN1d3G2", "RELEASE_BOT", "AWS_DEPLOY", "NPM_TOKEN", "WEBHOOK", "AZURE_CRED", "acme", "\x1b"} {
			if strings.Contains(message, held) {
				t.Errorf("%s: the message repeats %q: %q", why, held, message)
			}
		}
	}

	// What is not a list of entries at all.
	for why, list := range map[string]string{
		"nothing":                      "",
		"one entry that is not listed": good,
		"a token":                      token,
		"a text":                       strconv.Quote(token),
		"a list that breaks off":       "[" + good + ", {\"name\": " + q(token),
		"a list with something after":  "[" + good + "] " + q(token),
		"two lists":                    "[" + good + "]\n[" + good + "]",
		"a record of activity":         `{"at":"2026-01-12T10:31:07Z","source":"aws","action":"s3:GetObject"}`,
		"an entry that is not JSON":    "[" + good + ", {name: " + token + "}]",
		"more than 1 MB":               "[" + good + strings.Repeat(",\n"+good, mostKeys/len(good)) + "]",
	} {
		keys, err := ReadKeys(strings.NewReader(list))
		switch {
		case err == nil:
			t.Errorf("%s was read as a list: %d keys", why, len(keys))
		case len(keys) != 0 || !strings.HasPrefix(err.Error(), "the list of exposed keys ") || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "AKIA"):
			t.Errorf("%s: %d keys, and the message is %q", why, len(keys), err)
		}
	}
}

// The check of step D2 says what it said: reading a list took the
// reasons apart, and the check puts them together as before, with the
// name of the key once that name is known to be one.
func TestTheCheckStillNamesTheKeyItRefuses(t *testing.T) {
	const refused = "exposed key 1 cannot be looked for: "
	for _, c := range []struct {
		key  Key
		want string
	}{
		{Key{Name: "KEY=x", Source: activity.AWS, KeyID: awsKey},
			"its name is not a plain name of at most 100 letters, digits, spaces and . _ / -, or is shaped like a secret"},
		{Key{Name: "DEPLOY_WEBHOOK_URL", Source: activity.Trap, KeyID: "sha256:" + strings.Repeat("ab", 32)},
			"DEPLOY_WEBHOOK_URL: a trap key is not an exposed key; its use is in the record already"},
		{Key{Name: "NPM_TOKEN", Source: "npm", Account: "acme"},
			"NPM_TOKEN: its source is not one of github, aws, gcp, azure"},
		{Key{Name: "AWS_DEPLOY_KEY", Source: activity.AWS},
			"AWS_DEPLOY_KEY: it has neither a key_id nor an account to find it by"},
		{Key{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: "not-an-id"},
			"AWS_DEPLOY_KEY: its key_id is not the name of a key in a form the record knows: the ID of an AWS access key, the name of a Google service account key, or sha256: and the SHA-256 of a token. The key itself must not be given"},
		{Key{Name: "AZURE_CREDENTIALS", Source: activity.Azure, Account: "app\x1b[2J"},
			"AZURE_CREDENTIALS: its account is not plain text, or holds something shaped like a secret"},
	} {
		if _, err := Check(nil, []Key{c.key}, Options{Since: since, Until: until, Logs: whole()}); err == nil || err.Error() != refused+c.want {
			t.Errorf("the check says %q, want %q", err, refused+c.want)
		}
	}

	// And a list is as strict as the check: what the one refuses, the
	// other does.
	for _, key := range []Key{
		{Name: "KEY=x", Source: activity.AWS, KeyID: awsKey},
		{Name: "NPM_TOKEN", Source: "npm", Account: "acme"},
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS},
		{Name: "AWS_DEPLOY_KEY", Source: activity.AWS, KeyID: "not-an-id"},
	} {
		list, err := json.Marshal([]Key{key})
		if err != nil {
			t.Fatal(err)
		}
		if keys, err := ReadKeys(bytes.NewReader(list)); err == nil {
			t.Errorf("a key the check refuses was read from a list: %+v", keys)
		}
	}
}
