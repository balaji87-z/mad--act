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
	{regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:password|passwd|secret|token|signature|api[_-]?key|access[_-]?key|private[_-]?key|credential)[A-Za-z0-9_.-]*|\bsig)=[^\s&;,]+`), "$1=" + removed},
	// Tokens that say what they are by how they begin: GitHub, npm, PyPI,
	// GitLab, Docker Hub, Slack, Google, Stripe, and signed tokens (JWT).
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{16,}|glpat-[A-Za-z0-9_-]{16,}|dckr_pat_[A-Za-z0-9_-]{16,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_.-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?)`), removed},
}

// run is a stretch of the letters, digits and signs that keys without a
// telling beginning are written in, such as the secret half of an AWS key.
var run = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)

// scrub removes from a text what is shaped like a secret or an access
// token. Scrubbing a scrubbed text changes nothing.
func scrub(s string) string {
	for _, shape := range shapes {
		s = shape.re.ReplaceAllString(s, shape.with)
	}
	return run.ReplaceAllStringFunc(s, func(found string) string {
		if random(found) {
			return removed
		}
		return found
	})
}

// random reports whether a long stretch of letters and digits reads like
// a key and not like a name or a path. A key has capitals, small letters
// and digits, and goes from one of the three to another at about six
// characters in ten. A name made of words does so at two or three in ten.
// The parts of a path that are an ID or a hash, written in hexadecimal,
// are left out of the count: they change as often as a key does, and they
// are not one.
func random(s string) bool {
	var upper, lower, digit, counted, changes int
	last := 0
	for _, part := range strings.Split(s, "/") {
		if hexadecimal.MatchString(part) {
			continue
		}
		for i := 0; i < len(part); i++ {
			kind := 0
			switch c := part[i]; {
			case c >= 'A' && c <= 'Z':
				kind, upper = 1, upper+1
			case c >= 'a' && c <= 'z':
				kind, lower = 2, lower+1
			case c >= '0' && c <= '9':
				kind, digit = 3, digit+1
			default:
				continue
			}
			if last != 0 && kind != last {
				changes++
			}
			last = kind
			counted++
		}
	}
	return counted >= 30 && upper > 0 && lower > 0 && digit > 0 && changes*10 >= counted*4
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
