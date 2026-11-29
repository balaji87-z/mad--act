package secrets

// Guide says how to replace one kind of secret. Like the kind, it is a
// guess from the name: the tool cannot see who issued a secret.
//
// Replacing a stolen secret is four steps, in this order: cancel the old
// value where it was issued, make a new one, store the new one in GitHub,
// and look for use of the old one. The third is the same for every secret,
// so a guide holds the other three.
type Guide struct {
	ID string `json:"id"`
	// What names the kind of secret the guide is for.
	What   string `json:"what"`
	Cancel string `json:"cancel"`
	New    string `json:"new"`
	// Look says where a use of the old value would show.
	Look string `json:"look"`
	// Better is a way to store no long-lived secret at all, where there
	// is one.
	Better string `json:"better,omitempty"`
	// Source is the issuer's own page about the steps.
	Source string `json:"source,omitempty"`
}

// Store is the step every guide shares.
const Store = "The new value goes into GitHub under the same name: the project's Settings, Secrets and variables, Actions, " +
	"or `gh secret set NAME --repo OWNER/PROJECT`, which asks for the value. A secret of an environment is in that " +
	"environment's settings (add `--env ENVIRONMENT`). An organisation secret is in the organisation's settings: change it " +
	"there, because the command would also set afresh which projects may use it."

const openIDConnect = "https://docs.github.com/en/actions/concepts/security/openid-connect"

var gitHubToken = Guide{
	ID:   "github",
	What: "GitHub token",
	Cancel: "A personal access token: on GitHub click your picture, Settings, Developer settings, Personal access tokens, and delete it. " +
		"The private key of a GitHub App: the App's settings, Private keys, and delete it.",
	New: "Generate new token, on the same page: a fine-grained token limited to the repositories and permissions the build needs, " +
		"with an expiry date. For an App: Generate a private key.",
	Look: "The organisation's audit log (Settings, Logs, Audit log), and in every repository the token could write to, what is new " +
		"since the attack began: workflow files, branches, releases, deploy keys and webhooks.",
	Better: "Where the built-in GITHUB_TOKEN is enough, use it: it stops working when the job ends.",
	Source: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
}

// EverySecret is the guide for a job that is handed all of the repository's
// secrets, when GitHub did not give their names.
var EverySecret = Guide{
	ID:   "every-secret",
	What: "every secret the repository can use",
	Cancel: "The job is handed all of the repository's secrets, so each one counts. List them (the project's Settings, Secrets and " +
		"variables, Actions, or `gh secret list --repo OWNER/PROJECT`), with the organisation's and each environment's, and cancel " +
		"each one where it was issued.",
	New:    "Make a new value for each. `mad-act guide NAME` gives the steps for one name.",
	Look:   "The log of each service, for use of the old value since the attack began.",
	Better: "Name the secrets a job needs one by one in the workflow, in place of `secrets: inherit` or `toJSON(secrets)`.",
}

// entry ties a guide to a kind of secret. Without words it is the guide
// for every secret of that kind that no entry above it matched.
type entry struct {
	kind  string
	words []string
	guide Guide
}

// The entries of one kind are tried in order, so the general guide of a
// kind comes last.
var guides = []entry{
	{"payments", []string{"STRIPE"}, Guide{
		ID:   "stripe",
		What: "Stripe key",
		Cancel: "In the Stripe Dashboard open Developers, API keys, and choose Rotate key on the key, with the old one ending now: " +
			"that revokes it and gives the replacement in one step. A webhook signing secret: the endpoint under Webhooks, its menu, " +
			"Roll secret, with the old one expiring at once.",
		New:    "Rotating already gave the new value.",
		Look:   "Developers, Logs: the requests made with the old key since the attack began, above all payouts, refunds and changes to bank details.",
		Better: "A restricted key gives a build only the permissions it needs.",
		Source: "https://docs.stripe.com/keys",
	}},
	{"payments", nil, Guide{
		ID:     "payments",
		What:   "key of a payment service",
		Cancel: "In the payment service's dashboard, revoke or rotate the key.",
		New:    "Make a new one there, restricted to what the build needs.",
		Look:   "The service's request log since the attack began: payouts, refunds and changes to bank details.",
	}},

	{"chat or notification", []string{"SLACK"}, Guide{
		ID:     "slack",
		What:   "Slack webhook or token",
		Cancel: "At api.slack.com/apps open the app. A webhook: Incoming Webhooks, and remove the address. A token: OAuth & Permissions, Revoke All OAuth Tokens.",
		New:    "A webhook: Add New Webhook to Workspace, on the same page. A token: install the app to the workspace again.",
		Look: "A stolen webhook can only post: look in its channel for messages you did not send. A stolen token can do what the app can: " +
			"read the workspace's access logs.",
		Source: "https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks",
	}},
	{"chat or notification", nil, Guide{
		ID:     "chat",
		What:   "webhook or token of a chat or notification service",
		Cancel: "Delete the webhook or token in the service's settings (Discord: Server Settings, Integrations, Webhooks).",
		New:    "Make a new one there.",
		Look:   "A stolen webhook can usually only post: look in its channel for messages you did not send.",
	}},

	{"cloud account", []string{"AWS"}, Guide{
		ID:   "aws",
		What: "AWS access key",
		Cancel: "In the AWS console open IAM, Users, the user the key belongs to, Security credentials. Make the old access key inactive, " +
			"then delete it (`aws iam update-access-key --user-name USER --access-key-id KEY_ID --status Inactive`, then " +
			"`aws iam delete-access-key --user-name USER --access-key-id KEY_ID`).",
		New: "Create access key, on the same page (`aws iam create-access-key --user-name USER`). A key is two values, often stored " +
			"as two secrets, AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY: replace both.",
		Look: "CloudTrail, Event history, filtered by the old access key ID: calls you do not recognise, above all new users, keys and " +
			"roles. Before the key is deleted, `aws iam get-access-key-last-used --access-key-id KEY_ID` gives its last use.",
		Better: "Let the build sign in to AWS with GitHub's OpenID Connect and a role. Then no long-lived key is stored at all.",
		Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html",
	}},
	{"cloud account", []string{"GCP", "GCLOUD", "GOOGLE"}, Guide{
		ID:   "google-cloud",
		What: "Google Cloud service account key",
		Cancel: "In the Google Cloud console open IAM & Admin, Service accounts, the account, Keys, and delete the old key " +
			"(`gcloud iam service-accounts keys list --iam-account ACCOUNT`, then " +
			"`gcloud iam service-accounts keys delete KEY_ID --iam-account ACCOUNT`).",
		New:    "Add key, on the same page (`gcloud iam service-accounts keys create key.json --iam-account ACCOUNT`).",
		Look:   "Logs Explorer: the audit logs of every project the account can reach, for entries made by that service account since the attack began.",
		Better: "Workload Identity Federation lets a GitHub build sign in without a stored key.",
		Source: "https://cloud.google.com/iam/docs/keys-create-delete",
	}},
	{"cloud account", []string{"AZURE", "ARM"}, Guide{
		ID:   "azure",
		What: "Azure service principal secret",
		Cancel: "In the Azure portal open Microsoft Entra ID, App registrations, the app, Certificates & secrets, and delete the old " +
			"client secret. `az ad app credential reset --id APP_ID` does this and the next step in one go: it makes a new secret and " +
			"removes the old ones.",
		New:    "New client secret, on the same page.",
		Look:   "Microsoft Entra ID, Sign-in logs, Service principal sign-ins, for that app; and the Activity log of each subscription it can reach.",
		Better: "A federated credential lets a GitHub build sign in to Azure without a stored secret.",
		Source: "https://learn.microsoft.com/en-us/cli/azure/ad/app/credential",
	}},
	{"cloud account", []string{"CLOUDFLARE"}, Guide{
		ID:   "cloudflare",
		What: "Cloudflare API token",
		Cancel: "In the Cloudflare dashboard open My Profile, API Tokens, and choose Roll on the token: the old value stops working and " +
			"a new one is shown. Delete removes the token altogether.",
		New:    "Roll already gave the new value. After Delete, use Create Token, with only the permissions the build needs.",
		Look:   "Manage Account, Audit Log, for changes made with that token since the attack began.",
		Source: "https://developers.cloudflare.com/fundamentals/api/how-to/roll-token/",
	}},
	{"cloud account", nil, Guide{
		ID:     "cloud",
		What:   "key or token of a cloud or hosting account",
		Cancel: "In the provider's console, find the key or token (by its name, or the last characters of its value) and delete or revoke it.",
		New:    "Make a new one there, with only the rights the build needs, and an expiry date if the provider offers one.",
		Look: "The provider's audit or activity log, for anything done with the old value since the attack began: above all new users, " +
			"keys and deployments.",
		Better: "Where the provider accepts GitHub's OpenID Connect, the build can sign in without a stored key.",
		Source: openIDConnect,
	}},

	{"secret store", []string{"VAULT"}, Guide{
		ID:   "vault",
		What: "HashiCorp Vault token",
		Cancel: "`vault token revoke TOKEN`, or `vault token revoke -accessor ACCESSOR` when only its accessor is known. The tokens " +
			"made from it are revoked with it.",
		New:    "`vault token create -policy=POLICY`, with a policy that reads only what the build needs.",
		Look:   "Vault's audit log, for what the old token read. Every secret it could read counts as stolen too: replace those as well.",
		Source: "https://developer.hashicorp.com/vault/docs/commands/token/revoke",
	}},
	{"secret store", nil, Guide{
		ID:     "secret-store",
		What:   "token of a secret store",
		Cancel: "Revoke the token in the secret store's settings.",
		New:    "Make a new one there, able to read only what the build needs.",
		Look:   "The store's access log, for what the old token read. Every secret it could read counts as stolen too: replace those as well.",
	}},

	{"publishes packages or images", []string{"NPM", "NODE_AUTH"}, Guide{
		ID:     "npm",
		What:   "npm access token",
		Cancel: "On npmjs.com click your picture, Access Tokens, and delete the token (`npm token list`, then `npm token revoke ID`).",
		New:    "Generate New Token, on the same page: a granular token that can publish only the packages this project publishes, with an expiry date.",
		Look: "The versions of every package the token could publish (`npm view PACKAGE time`). A version you did not publish means the " +
			"attack is spreading under your name: report it to npm and warn the people who use the package.",
		Better: "With trusted publishing a GitHub workflow publishes without any stored token.",
		Source: "https://docs.npmjs.com/revoking-access-tokens",
	}},
	{"publishes packages or images", []string{"PYPI", "TWINE"}, Guide{
		ID:     "pypi",
		What:   "PyPI API token",
		Cancel: "On pypi.org open Account settings, API tokens, and remove the token.",
		New:    "Add API token, on the same page, limited to the one project.",
		Look:   "The release history of every project the token could upload to, for releases and files you did not publish.",
		Better: "With a trusted publisher a GitHub workflow uploads without any stored token.",
		Source: "https://docs.pypi.org/trusted-publishers/",
	}},
	{"publishes packages or images", []string{"DOCKER"}, Guide{
		ID:   "docker-hub",
		What: "Docker Hub access token",
		Cancel: "On Docker Hub click your picture, Account settings, Personal access tokens (or the organisation's access tokens), and delete the " +
			"token. If the secret is the account's password, change the password.",
		New:    "Generate new token, on the same page, with the least access the build needs.",
		Look:   "The tags of every repository the token could push to, for an image pushed since the attack began that no build of yours made.",
		Source: "https://docs.docker.com/security/access-tokens/",
	}},
	{"publishes packages or images", []string{"GHCR", "GH", "GITHUB"}, gitHubToken},
	{"publishes packages or images", nil, Guide{
		ID:     "publishing",
		What:   "token that publishes packages or images",
		Cancel: "In the account settings of the registry it publishes to, delete or revoke the token.",
		New:    "Make a new one there, limited to what this project publishes.",
		Look: "Everything published under the account since the attack began. A version or image you did not publish means the attack " +
			"is spreading under your name.",
	}},

	{"can change code", []string{"GH", "GITHUB", "PAT"}, gitHubToken},
	{"can change code", nil, Guide{
		ID:   "code",
		What: "token or key that can change code",
		Cancel: "Delete it where it was issued: a token in the access-token settings of the account or project, a deploy key under " +
			"the repository's Settings, Deploy keys.",
		New:    "Make a new one there, limited to the one repository, and read-only if the build does not push.",
		Look:   "Every repository it could write to, for what is new since the attack began: commits, branches, build files and releases you did not make.",
		Source: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys",
	}},

	{"signs releases", nil, Guide{
		ID:   "signing",
		What: "key or certificate that signs releases",
		Cancel: "Revoke it where it was issued. A GPG key: publish its revocation certificate. A code-signing certificate, Apple's " +
			"included: revoke it in the account of the issuer.",
		New:  "Make a new key or certificate, and publish its public half where your users check signatures.",
		Look: "Anything signed with the old key since the attack began that you did not release. Tell your users which key no longer counts.",
	}},

	{"server or deploy access", nil, Guide{
		ID:   "ssh",
		What: "SSH or deploy key",
		Cancel: "Take the old public key out of every place that accepts it: `~/.ssh/authorized_keys` on each server, or the " +
			"repository's Settings, Deploy keys.",
		New: "`ssh-keygen -t ed25519` makes a new pair. Put the public half where the old one was, and the private half in the secret.",
		Look: "The sign-in log of each server (`journalctl -u ssh -u sshd`, or `/var/log/auth.log`), for sign-ins with the old key from " +
			"addresses that are not your builds.",
		Source: "https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys",
	}},

	{"database", nil, Guide{
		ID:   "database",
		What: "database password",
		Cancel: "Change the password of the user the build signs in as: that cancels the old one. PostgreSQL: `ALTER ROLE name PASSWORD " +
			"'new'`. MySQL: `ALTER USER`. A hosted database has a reset in its console. Then end that user's open sessions.",
		New:    "The changed password is the new value. If the secret is a whole address, such as DATABASE_URL, the password is inside it, before the @.",
		Look:   "The database's connection log, for sign-ins by that user from addresses that are not your builds.",
		Better: "A build seldom needs the real database. Give it a test database, or a user that can only read.",
		Source: "https://www.postgresql.org/docs/current/sql-alterrole.html",
	}},

	{"monitoring or testing service", nil, Guide{
		ID:     "service",
		What:   "token of a monitoring or testing service",
		Cancel: "Revoke the token in the service's settings.",
		New:    "Make a new one there.",
		Look:   "The service's activity log, if it has one. These tokens can usually only send data in, which is why they come last.",
	}},

	{Unrecognised.Label, nil, Guide{
		ID:   "unrecognised",
		What: "a secret the tool does not recognise",
		Cancel: "First find out what it is for: the workflow step that uses it names the service. Then cancel the old value where it " +
			"was issued.",
		New:  "Make a new one there, with only the rights the build needs.",
		Look: "That service's log, for use of the old value since the attack began.",
	}},
}

// GuideFor picks the guide for a secret from its name. It always agrees
// with Classify about the kind of secret.
func GuideFor(name string) Guide {
	kind := Classify(name).Label
	normal, parts := split(name)
	for _, e := range guides {
		if e.kind != kind {
			continue
		}
		if e.words == nil {
			return e.guide
		}
		for _, word := range e.words {
			if matches(normal, parts, word) {
				return e.guide
			}
		}
	}
	return guides[len(guides)-1].guide
}

// Guides lists every guide once, in the order of the kinds.
func Guides() []Guide {
	var list []Guide
	seen := map[string]bool{}
	for _, e := range guides {
		if !seen[e.guide.ID] {
			seen[e.guide.ID] = true
			list = append(list, e.guide)
		}
	}
	return append(list, EverySecret)
}
