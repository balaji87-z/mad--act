// Package secrets guesses, from a secret's name alone, what it gives access
// to, so the ones that matter most can be replaced first. The tool never sees
// a secret's value, so the name is all there is to go on.
package secrets

import "strings"

// Kind is what a secret appears to be for. A lower Rank is replaced first.
type Kind struct {
	Rank  int    `json:"rank"`
	Label string `json:"kind"`
}

const (
	// RankPowerful secrets let an attacker take over infrastructure or ship
	// code under the team's name, which is how these attacks spread.
	RankPowerful = 1
	// RankData secrets reach customer data or money.
	RankData = 2
	// RankUnrecognised comes before the known low-power kinds, because a
	// name the tool cannot read may be anything.
	RankUnrecognised = 3
	RankService      = 4
	RankNotification = 5
)

var Unrecognised = Kind{RankUnrecognised, "not recognised"}

type rule struct {
	kind  Kind
	words []string
}

// The first rule with a matching word wins, so a narrower meaning comes
// before a broader one: STRIPE_WEBHOOK_SECRET is about payments before it is
// a webhook, and AWS_DEPLOY_KEY is a cloud key before it is a deploy key.
var rules = []rule{
	{Kind{RankData, "payments"}, []string{"STRIPE", "PAYPAL", "BRAINTREE", "RAZORPAY", "ADYEN"}},
	{Kind{RankNotification, "chat or notification"}, []string{"SLACK", "DISCORD", "TEAMS", "TELEGRAM", "MATTERMOST", "WEBHOOK"}},
	{Kind{RankPowerful, "cloud account"}, []string{"AWS", "GCP", "GCLOUD", "GOOGLE", "AZURE", "ARM", "DIGITALOCEAN", "CLOUDFLARE",
		"KUBE", "K8S", "TERRAFORM", "TF", "PULUMI", "HEROKU", "VERCEL", "NETLIFY", "FLY", "LINODE", "HETZNER"}},
	{Kind{RankPowerful, "secret store"}, []string{"VAULT", "DOPPLER", "INFISICAL", "1PASSWORD"}},
	{Kind{RankPowerful, "publishes packages or images"}, []string{"NPM", "NODE_AUTH", "PYPI", "TWINE", "RUBYGEMS", "GEM", "CARGO", "CRATES",
		"NUGET", "MAVEN", "OSSRH", "SONATYPE", "DOCKER", "GHCR", "QUAY", "REGISTRY", "ARTIFACTORY", "PUBLISH", "RELEASE"}},
	{Kind{RankPowerful, "can change code"}, []string{"GH", "GITHUB", "GITLAB", "BITBUCKET", "PAT", "PUSH"}},
	{Kind{RankPowerful, "signs releases"}, []string{"SIGN", "GPG", "PGP", "COSIGN", "CERT", "KEYSTORE", "P12", "APPLE", "NOTARY", "CODESIGN"}},
	{Kind{RankPowerful, "server or deploy access"}, []string{"SSH", "DEPLOY"}},
	{Kind{RankData, "database"}, []string{"DATABASE", "DB", "POSTGRES", "PG", "PGPASSWORD", "MYSQL", "MONGO", "REDIS", "SUPABASE",
		"WAREHOUSE", "SNOWFLAKE", "BIGQUERY"}},
	{Kind{RankService, "monitoring or testing service"}, []string{"SENTRY", "DATADOG", "DD", "NEWRELIC", "SONAR", "CODECOV", "COVERALLS",
		"SNYK", "CODECLIMATE", "CYPRESS", "PERCY", "CHROMATIC", "BROWSERSTACK"}},
}

// Classify guesses what a secret is for from its name.
func Classify(name string) Kind {
	normal, parts := split(name)
	for _, rule := range rules {
		for _, word := range rule.words {
			if matches(normal, parts, word) {
				return rule.kind
			}
		}
	}
	return Unrecognised
}

// split breaks a name into its parts, in capitals, and joins them again
// with underscores.
func split(name string) (normal string, parts []string) {
	parts = strings.FieldsFunc(strings.ToUpper(name), func(r rune) bool {
		return !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9')
	})
	return strings.Join(parts, "_"), parts
}

// matches reports whether the name holds the word as one of its parts. A
// word of four letters or more also matches the start of a part, so KUBE
// finds KUBECONFIG and DOCKER finds DOCKERHUB; shorter words such as DB and
// GH would match far too much that way.
func matches(normal string, parts []string, word string) bool {
	if strings.Contains(word, "_") {
		return normal == word || strings.HasPrefix(normal, word+"_") ||
			strings.HasSuffix(normal, "_"+word) || strings.Contains(normal, "_"+word+"_")
	}
	for _, part := range parts {
		if part == word || (len(word) >= 4 && strings.HasPrefix(part, word)) {
			return true
		}
	}
	return false
}
