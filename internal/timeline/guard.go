package timeline

import (
	"regexp"
	"strings"
)

// What the timeline keeps of the texts of an event.
//
// The record never holds a secret or an access token, and an event that
// a record would not keep does not reach this code: take refuses it. The
// record does keep the names keys and secrets go by: the ID of an access
// key, the SHA-256 of a token, "secret prod/payments-db". The timeline
// keeps none of them. Each of the three texts it takes has its own form:
//
//   - the action is the name of an operation, in one word;
//   - the account is who acted, up to the first word that says a secret
//     or a key comes next;
//   - the resource is where the thing is, up to the name of a secret or a
//     key.
//
// In all three, whatever has the form of a key's name is removed. The
// words and forms are a guard against what a word or a form gives away.
// A password that stands alone, with nothing that says what it is, reads
// like any other name.

// removed stands where something was taken out of a text.
const removed = "[removed]"

// naming are the words after which a text gives a secret, or the name of
// a secret or a key: "secret prod/payments-db", ".../secrets/db-password",
// "...:key/1234abcd", ".../accessKeys/...", "password: ...". Parameters
// are here because that is where AWS keeps secrets that are not in its
// secrets manager.
var naming = []string{"secret", "key", "token", "password", "passwd", "pwd", "passphrase", "passcode", "credential", "parameter"}

// announces matches a word that is, or ends in, one of the naming words,
// in the singular or the plural, so that "accessKeys" and "deploy-token"
// are caught; that also takes "monkey" for a key, and what follows it is
// left out without need. The fields of a log that name a secret count
// too: "secretId", "keyName", "tokenValue". A number at the end changes
// nothing: "key2". "pass" counts only as a word of its own, since too
// many words end in it.
var announces = regexp.MustCompile(`^pass$|(?:` + strings.Join(naming, "|") + `)s?(?:ids?|names?|values?|arn|string|hash)?[0-9]*$`)

// keyName is a text in the form of the name of a key, wherever it stands.
// None of the forms looks at what comes before or after it, so a text
// that was cut where the first one begins holds none.
var keyName = regexp.MustCompile(strings.Join([]string{
	// The ID AWS gives an access key (AKIA, ASIA), a token for one of
	// its services (ABIA, ACCA) and a public key (APKA).
	`(?:AKIA|ASIA|ABIA|ACCA|APKA)[A-Z0-9]{12,}`,
	// A digest that says what it is: the SHA-256 of a token as the record
	// writes it, and the fingerprint of an SSH key in either of its forms.
	`(?i:sha-?(?:1|224|256|384|512)|md5)[:=][A-Za-z0-9+/_=:-]{16,}`,
	// A fingerprint written as pairs: 1f:51:ae:...
	`(?i:[0-9a-f]{2}:){15,}[0-9a-f]{2}`,
	// The public half of an SSH key.
	`(?i:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[a-z0-9]+|sk-[a-z0-9-]+@openssh\.com) +AAAA[A-Za-z0-9+/=]*`,
	// The end of the name Google gives a key of a service account.
	`(?i:/keys/)[0-9a-f]{8,}`,
}, "|"))

// digest is a long number in hexadecimal with nothing that says what it
// is. The SHA-256 of a token is one, and so are the ID of a Google key
// and the password of a trap key. A commit and the ID of a task are too,
// and are removed with them.
var digest = regexp.MustCompile(`[0-9A-Fa-f]{32,}`)

// unnamed takes out of a text whatever has the form of a key's name.
func unnamed(s string) string {
	return digest.ReplaceAllString(keyName.ReplaceAllString(s, removed), removed)
}

// Action, Account and NamesKey are the guard for a report that prints a
// timeline next to something else it knows about the same record: what
// it prints beside the lines is held to what the lines are held to.

// Action returns what a timeline keeps of the action of an event: the
// name of the operation, and nothing after it.
func Action(action string) string { return operation(action) }

// Account returns what a timeline keeps of the account of an event: who
// acted, without the name of a key and without what a word says is a
// secret.
func Account(account string) string { return identity(account) }

// NamesKey reports whether a text holds something in the form of a key's
// name: the ID of a key, a digest, a fingerprint, the public half of a
// key or a long number in hexadecimal.
func NamesKey(text string) bool { return unnamed(text) != text }

// operationName is the form of an action: one word, as the sources
// write the names of their operations. "sts:GetCallerIdentity",
// "org.add_member", "Microsoft.Storage/storageAccounts/listKeys/action".
var operationName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]*`)

// operation returns what the timeline keeps of an action: the name of
// the operation. An action stays in the words of the source, so that it
// can be looked up there, and those words say "secret" and "key" where a
// secret or a key was handled: nothing is cut out of the name. What
// stands after it is no part of a name, and is removed.
func operation(action string) string {
	action = unnamed(action)
	name := operationName.FindString(action)
	if name == action {
		return action
	}
	if name = strings.TrimRight(name, "_.:/-"); name == "" {
		return removed
	}
	return name + " " + removed
}

// identity returns what the timeline keeps of an account. Who acted is
// kept as the log names them: "deploy_key" and "key-rotator" are names.
// When a word of the account says that a secret or a key comes next,
// what comes next is removed: the session of a role called
// "secrets-reader" goes that way too, and the role stays.
func identity(account string) string {
	account = unnamed(account)
	_, end := announced(account)
	if end < 0 || strings.IndexFunc(account[end:], func(r rune) bool { return r < 0x80 && joins(byte(r)) || r >= 0x80 }) < 0 {
		return account
	}
	between := " "
	if c := account[end]; c == '/' || c == ':' || c == '=' {
		between = string(c)
	}
	return account[:end] + between + removed
}

// place returns what the timeline keeps of a resource: where the thing
// is. leftOut reports whether the name of a secret or a key was left out.
func place(resource string) (where string, leftOut bool) {
	where, leftOut = Where(resource)
	// Without a number that stood behind it, a word can end in "key".
	for {
		next, cut := Where(digest.ReplaceAllString(where, removed))
		if next == where {
			return where, leftOut
		}
		where, leftOut = next, leftOut || cut
	}
}

// Where returns what a resource says about the place of a thing, without
// the name of a secret or a key: the text up to the first word that says
// a secret or a key is named next, or up to the name of a key. leftOut
// reports whether something was left out. "acme/checkout-api, secret
// DEPLOY_WEBHOOK_URL" gives "acme/checkout-api", and "secret
// prod/payments-db" gives "".
func Where(resource string) (where string, leftOut bool) {
	cut := len(resource)
	if at := keyName.FindStringIndex(resource); at != nil {
		cut = at[0]
	}
	if start, _ := announced(resource[:cut]); start >= 0 {
		cut = start
	}
	if cut == len(resource) {
		return resource, false
	}
	// What joined the place to the name goes with the name.
	end := cut
	for end > 0 && resource[end-1] < 0x80 && !letter(resource[end-1]) && !strings.ContainsRune(")]}>", rune(resource[end-1])) {
		end--
	}
	return resource[:end], true
}

// announced returns where the first part of a text that says a secret or
// a key comes next begins and ends, or -1 and -1. The parts of a text
// are what stands between its signs and spaces: an ARN, a path, a list,
// a text in JSON and a header are all put together with those.
func announced(text string) (start, end int) {
	for i := 0; i < len(text); {
		if !joins(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && joins(text[j]) {
			j++
		}
		for i < j {
			k := i + part(text[i:j])
			if names(text[i:k]) {
				return i, k
			}
			// The "@" that ended the part is a sign like any other.
			i = k + 1
		}
		i = j
	}
	return -1, -1
}

// joins reports whether a character belongs to a part: a letter, a
// digit, or one of the signs that names are written with. The "@" is one
// of them where it is the "@" of an address: part says where it is not.
func joins(c byte) bool {
	return letter(c) || c >= 0x80 || c == '-' || c == '_' || c == '.' || c == '@'
}

func letter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// host is the form of what follows the "@" of an address: the name of a
// host, in words joined by dots, the last of them in letters alone.
var host = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}\.*$`)

// part returns how much of a stretch of letters, digits and signs is
// its first part. An address is one part, so that the account
// "deploy-key@acme-prod.iam.gserviceaccount.com" is a name. Any other
// "@" ends the part, like a space or a colon: in "apiToken@..." it joins
// a value to its name, and what follows it is no host.
func part(stretch string) int {
	for i := 0; i < len(stretch); i++ {
		if stretch[i] == '@' && !host.MatchString(stretch[i+1:]) {
			return i
		}
	}
	return len(stretch)
}

// names reports whether a part of a text says that a secret, or the name
// of a secret or a key, follows.
func names(part string) bool {
	for _, word := range strings.FieldsFunc(strings.ToLower(part), separates) {
		if announces.MatchString(word) {
			return true
		}
	}
	for _, word := range strings.FieldsFunc(part, separates) {
		if field(word) {
			return true
		}
	}
	return false
}

// separates reports whether a sign stands between two words of a part.
func separates(r rune) bool { return r == '-' || r == '_' || r == '.' }

// places are the names of places that are written like the name of a
// field: "keyRings" is where Google keeps keys, and the name of a key
// ring is not the name of a key.
var places = map[string]bool{"keyring": true, "keyrings": true}

// field reports whether a word is written the way programs write the
// name of a field, with a small letter first and a capital where each
// next word begins, and has a naming word before its last one:
// "secretBinary", "clientSecretBase64", "apiTokenV2",
// "accessTokenExpiresAt". A naming word at the end is found by announces
// without this. A name that begins with a capital is the name of a
// product or a role and says nothing about what follows:
// "Microsoft.KeyVault/vaults/...", ".../AWSReservedSSO_SecretsReader_.../".
func field(word string) bool {
	for _, name := range strings.FieldsFunc(word, func(r rune) bool { return r >= 0x80 || !letter(byte(r)) }) {
		if name[0] < 'a' || name[0] > 'z' {
			continue
		}
		words := humps(name)
		for i, w := range words[:len(words)-1] {
			if w = strings.ToLower(w); announces.MatchString(w) && !places[w+strings.ToLower(words[i+1])] {
				return true
			}
		}
	}
	return false
}

// humps returns the words of a name that is written in one: a word
// begins at a capital that follows a small letter or a digit, and at the
// last capital of a run of them when a small letter follows it, as in
// "clientIDToken".
func humps(name string) []string {
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	lower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	var words []string
	from := 0
	for i := 1; i < len(name); i++ {
		if upper(name[i]) && (!upper(name[i-1]) || i+1 < len(name) && lower(name[i+1])) {
			words = append(words, name[from:i])
			from = i
		}
	}
	return append(words, name[from:])
}
