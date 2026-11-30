package activity

import (
	"regexp"
	"strings"
)

// removed stands where scrub took something out.
const removed = "[removed]"

// A shape is one way a secret shows in a text, and what is left of it.
type shape struct {
	re   *regexp.Regexp
	with string
}

// secretName is a name that says its value is a secret: one with one of
// these words in it, in capitals or small letters. "key" is among them
// for "AccountKey", "api_key" and "keyMaterial"; it also takes "monkey"
// for such a name, and the value of that is removed without need.
const secretName = `[A-Za-z0-9_.-]*(?:password|passwd|pwd|passphrase|passcode|secret|token|signature|credential|key)[A-Za-z0-9_.-]*`

// passName is "pass" as a word of its own, alone or as the last word of a
// name: too many words end in it for it to count inside one. The first
// group is what stands before the name.
const passName = `(^|[^A-Za-z0-9_.-])((?:[A-Za-z0-9_.-]*[_.-])?pass)`

// endsName is a name that ends in one of the words, with nothing after
// it, or in "pass" as a word of its own. The first group is what stands
// before the name, which is not a colon: see below.
const endsName = `(^|[^:A-Za-z0-9_.-])([A-Za-z0-9_.-]*(?:password|passwd|pwd|passphrase|passcode|secret|token|signature|credential|key)|(?:[A-Za-z0-9_.-]*[_.-])?pass)`

// A value is given to its name by an equals sign, by a colon, or by a
// space when the name is written as an option of a command ("--password
// ..."). A colon that stands behind a quotation mark or before a space or
// a quotation mark gives a value to any such name. A colon with none of
// these is also how an ARN and the name of an operation are put together
// ("...:secret:prod/payments-db", "secretsmanager:GetSecretValue",
// "iamcredentials:GenerateAccessToken"), so there the name has to end in
// the word and must not stand behind a colon itself. A space alone is how
// the record names a secret ("secret prod/payments-db"): that is a name,
// and stays.
const (
	equals = `\\?["']?\s*=\s*`
	colon  = `\\?["']\s*:\s*|\s*:\s+`
	// quoted is a value in quotation marks, to its end, or the mark of
	// one that was removed.
	quoted = `\[removed\]|"[^"]*"?|'[^']*'?`
	// word is a value up to the next space or sign that ends one, and
	// clause one up to the next sign: a passphrase has spaces in it.
	word   = quoted + `|[^\s&;,]+`
	clause = quoted + `|[^&;,]+`
)

// shapes are tried in this order. The readers take only fields that a log
// uses for names, so these are a second guard: for a web address with a
// password or a signature in it, for a token someone put in a user agent,
// and for a record written by hand.
var shapes = []shape{
	// A private key.
	{regexp.MustCompile(`-----BEGIN[^-]*-----(?s:.*?)(?:-----END[^-]*-----|$)`), removed},
	// The user name and password in a web address.
	{regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/\s@]*@`), "$1"},
	// What follows the path of a web address: signed addresses carry the
	// signature there, and others a token.
	{regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s?#]*)[?#]\S*`), "$1"},
	// A chat webhook is its own password.
	{regexp.MustCompile(`(?i)\b(hooks\.slack\.com|discord(?:app)?\.com/api/webhooks)/\S*`), "$1/" + removed},
	// A request header that carries a credential, with the rest of the text.
	{regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-amz-security-token)\s*:.*`), "$1: " + removed},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9+/_.=~-]{8,}`), "$1 " + removed},
	// name=value, where the name says the value is a secret.
	{regexp.MustCompile(`(?i)(` + secretName + `|\bsig)(` + equals + `)(?:` + word + `)`), "$1$2" + removed},
	{regexp.MustCompile(`(?i)` + passName + `(` + equals + `)(?:` + word + `)`), "$1$2$3" + removed},
	// "name": "value" and name: value.
	{regexp.MustCompile(`(?i)(` + secretName + `)(` + colon + `)(?:` + clause + `)`), "$1$2" + removed},
	{regexp.MustCompile(`(?i)` + passName + `(` + colon + `)(?:` + clause + `)`), "$1$2$3" + removed},
	// name:"value", with nothing between the colon and the mark.
	{regexp.MustCompile(`(?i)(` + secretName + `)(\s*:)(?:` + quoted + `)`), "$1$2" + removed},
	{regexp.MustCompile(`(?i)` + passName + `(\s*:)(?:` + quoted + `)`), "$1$2$3" + removed},
	// name:value, where the name ends in the word.
	{regexp.MustCompile(`(?i)` + endsName + `(:)(?:` + word + `)`), "$1$2$3" + removed},
	// --name value.
	{regexp.MustCompile(`(?i)((?:^|\s)-` + secretName + `)(\s+)(?:` + word + `)`), "$1$2" + removed},
	{regexp.MustCompile(`(?i)((?:^|\s)-(?:[A-Za-z0-9_.-]*[_.-])?pass)(\s+)(?:` + word + `)`), "$1$2" + removed},
	// Tokens that say what they are by how they begin: GitHub, npm, PyPI,
	// GitLab, Docker Hub, Slack, Google, Stripe, and signed tokens (JWT).
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{16,}|glpat-[A-Za-z0-9_-]{16,}|dckr_pat_[A-Za-z0-9_-]{16,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_.-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?)`), removed},
}

// digest is a long number in hexadecimal. Many keys are written as one,
// and so is the password of a trap key.
var digest = regexp.MustCompile(`[0-9A-Fa-f]{32,}`)

// labelled is what stands before a digest that says what it is, with the
// length such a digest has: "sha256:" and 64 characters is the SHA-256
// of something, which names it and is not it.
var labelled = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])sha-?(1|224|256|384|512):$`)

var digestLength = map[string]int{"1": 40, "224": 56, "256": 64, "384": 96, "512": 128}

// bare removes from a text the long numbers in hexadecimal that nothing
// says are a digest. A commit and the hash in the name of a file are such
// numbers too, and go with them.
func bare(s string) string {
	found := digest.FindAllStringIndex(s, -1)
	if found == nil {
		return s
	}
	var b strings.Builder
	from := 0
	for _, at := range found {
		// The label is looked for in the few characters it can stand in.
		if label := labelled.FindStringSubmatch(s[max(0, at[0]-10):at[0]]); label != nil && digestLength[label[1]] == at[1]-at[0] {
			continue
		}
		b.WriteString(s[from:at[0]])
		b.WriteString(removed)
		from = at[1]
	}
	b.WriteString(s[from:])
	return b.String()
}

// run is a stretch of the letters, digits and signs that keys without a
// telling beginning are written in, such as the secret half of an AWS key.
var run = regexp.MustCompile(`[A-Za-z0-9+/=]{32,}`)

// scrub removes from a text what is shaped like a secret or an access
// token. Scrubbing a scrubbed text changes nothing.
func scrub(s string) string { return unkeyed(bare(shaped(s))) }

// scrubName is scrub for the name of an entry, which is often a long
// number in hexadecimal: it stays, because two entries of a log must not
// come to have one name.
func scrubName(s string) string { return unkeyed(shaped(s)) }

func shaped(s string) string {
	for _, shape := range shapes {
		s = shape.re.ReplaceAllString(s, shape.with)
	}
	return s
}

func unkeyed(s string) string {
	return run.ReplaceAllStringFunc(s, func(found string) string {
		if random(found) {
			return removed
		}
		return found
	})
}

// random reports whether a long stretch of letters and digits reads like
// a key and not like a name or a path. The parts of a path that are an ID
// or a hash, written in hexadecimal, are left out of the count: they
// change as often as a key does, and they are not one.
//
// A key of 40 characters or more has capitals, small letters and digits,
// and goes from one of the three to another at about six characters in
// ten. A name made of words does so at two or three in ten. A key that
// changes less often than that, down to one in four, is still told from
// a name by its small letters: in a name they stand in words, and in a
// key one or two at a time. A key can stand behind the parts of a path
// and have a slash in it, so every run of whole parts is looked at.
//
// A key with only small letters and digits, or only capitals and digits,
// is one part of a path of 32 characters or more that goes from a letter
// to a digit or back at one character in five or more often. A name with
// a year or a number in it does so a few times.
func random(s string) bool {
	// What is counted of one part of a path.
	type count struct {
		length, upper, lower, digit int
		// changes are the places where one kind of character follows
		// another, and words the stretches of small letters.
		changes, words int
		// first and last are the kinds of its first and last character
		// that is a letter or a digit, or 0 when it has none.
		first, last int
	}
	var parts []count
	for _, part := range strings.Split(s, "/") {
		c := count{length: len(part)}
		if hexadecimal.MatchString(part) {
			parts = append(parts, c)
			continue
		}
		for i := 0; i < len(part); i++ {
			kind := 0
			switch ch := part[i]; {
			case ch >= 'A' && ch <= 'Z':
				kind, c.upper = 1, c.upper+1
			case ch >= 'a' && ch <= 'z':
				kind, c.lower = 2, c.lower+1
				if i == 0 || part[i-1] < 'a' || part[i-1] > 'z' {
					c.words++
				}
			case ch >= '0' && ch <= '9':
				kind, c.digit = 3, c.digit+1
			default:
				continue
			}
			if c.last != 0 && kind != c.last {
				c.changes++
			}
			if c.first == 0 {
				c.first = kind
			}
			c.last = kind
		}
		letters := c.upper + c.lower
		if c.length >= 32 && letters+c.digit == c.length && c.digit > 0 && (c.upper == 0) != (c.lower == 0) && c.changes*5 >= c.length {
			return true
		}
		parts = append(parts, c)
	}
	for from := range parts {
		var length, upper, lower, digit, changes, words, last int
		for to := from; to < len(parts); to++ {
			c := parts[to]
			length += c.length
			if to > from {
				// The slash between two parts.
				length++
			}
			if c.first != 0 {
				if last != 0 && c.first != last {
					changes++
				}
				last = c.last
			}
			upper, lower, digit, changes, words = upper+c.upper, lower+c.lower, digit+c.digit, changes+c.changes, words+c.words
			counted := upper + lower + digit
			if length >= 40 && counted >= 30 && upper > 0 && lower > 0 && digit > 0 && (changes*10 >= counted*4 || changes*4 >= counted && lower <= 2*words) {
				return true
			}
			// A longer run is looked at from each of its parts in turn,
			// except the whole, which is looked at from the first.
			if from > 0 && length >= longest {
				break
			}
		}
	}
	return false
}

var hexadecimal = regexp.MustCompile(`^(?:[0-9a-f]+|[0-9A-F]+)$`)

// keyNames are the forms in which a key is named without being given
// away.
var keyNames = []*regexp.Regexp{
	// The ID of an AWS access key. AWS prints it in its logs and its
	// console; it opens nothing without the secret half.
	regexp.MustCompile(`^(?:AKIA|ASIA)[A-Z0-9]{12,28}$`),
	// The SHA-256 of a token, in hexadecimal or, as GitHub writes it, in
	// base64.
	regexp.MustCompile(`^sha256:(?:[0-9a-f]{64}|[A-Za-z0-9+/]{43}=?)$`),
	// The name Google gives a key of a service account.
	regexp.MustCompile(`^//iam\.googleapis\.com/projects/[A-Za-z0-9:._-]+/serviceAccounts/[A-Za-z0-9@._-]+/keys/[0-9a-f]{8,64}$`),
}

// keyName returns the name of a key when it has one of the forms the
// record knows, and "" otherwise. A text that has none of them may be the
// key itself.
func keyName(s string) string {
	s = strings.TrimSpace(s)
	for _, form := range keyNames {
		if form.MatchString(s) {
			return s
		}
	}
	return ""
}

// KeyName returns the name of a key when it has one of the forms the
// record knows, and "" otherwise: the form an event's KeyID has.
func KeyName(s string) string { return keyName(s) }

// Clean returns a text in the form the record keeps texts in: without
// anything shaped like a secret, in plain ASCII, of a limited length.
func Clean(s string) string { return clean(s) }

// hashed returns the name of a token from its SHA-256 as a log gives it.
func hashed(sum string) string {
	sum = strings.TrimSpace(sum)
	if sum == "" {
		return ""
	}
	return keyName("sha256:" + sum)
}
