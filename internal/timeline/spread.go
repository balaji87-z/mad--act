package timeline

import (
	"strings"

	"github.com/balaji87-z/mad-act/internal/activity"
)

// Spread is a way an action carries an attack further than the keys that
// were stolen: what it makes or changes is still there when those keys
// have been replaced, or reaches the people who use what the team makes.
//
// It sorts the actions the timeline lists and finds the ones of such a
// kind among those it does not list (see Unlisted), and has no part in
// which actions are listed. It is told from the log an action is from and the
// name of its operation, and from nothing else: not from who did it,
// from where, or to what.
type Spread string

const (
	// KeyMade: a key, a token, a password or a login was made, or one
	// from outside was let in. Whoever holds it gets in without the
	// stolen key.
	KeyMade Spread = "new key"
	// MemberAdded: a person, an account or an app was added, invited or
	// made, or was given a role. Someone new can act in the team's name.
	// The clouds' logs do not say whether a role was given or taken
	// away: either is sorted here.
	MemberAdded Spread = "new member"
	// CodePushed: code was pushed to where the team keeps it, or put
	// where the team's code runs.
	CodePushed Spread = "code push"
	// PackageReleased: a package or an image was published under the
	// team's name, for others to install.
	PackageReleased Spread = "package release"
)

// Spreads are the four, in the order a report names them in.
var Spreads = []Spread{KeyMade, MemberAdded, CodePushed, PackageReleased}

// spreading holds the operations of each kind, for each log, by the name
// the record gives them: GitHub's as its audit log writes them, the
// clouds' with the service before the operation where the log names the
// two apart. Each name is one that the service documents for its log. An
// operation that is not here is of no kind, however its name reads:
// kms:GenerateDataKey makes a key many times an hour and spreads nothing.
var spreading = map[string]map[Spread][]string{
	activity.GitHub: {
		KeyMade: {
			"public_key.create", // an SSH key of an account, or a deploy key of a project
			"personal_access_token.access_granted",
			"org_credential_authorization.grant",
			"ssh_certificate_authority.create",
			"oauth_application.generate_client_secret",
		},
		MemberAdded: {
			"org.add_member", "org.invite_member", "org.restore_member", "org.add_outside_collaborator",
			"repo.add_member", "repository_invitation.create", "team.add_member",
			// An app that is installed or approved acts in the team's name too.
			"integration_installation.create", "org.oauth_app_access_approved",
		},
		CodePushed:      {"git.push", "pull_request.merge"},
		PackageReleased: {"packages.package_published", "packages.package_version_published"},
	},
	activity.AWS: {
		KeyMade: {
			"iam:CreateAccessKey", "iam:CreateServiceSpecificCredential", "iam:UploadSSHPublicKey", "iam:UploadSigningCertificate",
			// The password a user signs in to the console with.
			"iam:CreateLoginProfile", "iam:UpdateLoginProfile",
			"ec2:CreateKeyPair", "ec2:ImportKeyPair",
		},
		MemberAdded: {"iam:CreateUser", "iam:CreateRole"},
		// CloudTrail writes the operations of Lambda with their date.
		CodePushed:      {"codecommit:GitPush", "lambda:CreateFunction20150331", "lambda:UpdateFunctionCode20150331v2"},
		PackageReleased: {"codeartifact:PublishPackageVersion", "ecr:PutImage"},
	},
	activity.GCP: {
		KeyMade: {
			"google.iam.admin.v1.CreateServiceAccountKey", "google.iam.admin.v1.UploadServiceAccountKey",
			"google.api.apikeys.v2.ApiKeys.CreateKey",
		},
		MemberAdded: {
			"google.iam.admin.v1.CreateServiceAccount",
			// Who may do what in a project, and as a service account.
			"cloudresourcemanager:SetIamPolicy", "google.iam.admin.v1.SetIAMPolicy",
		},
		CodePushed: {
			"google.cloud.run.v1.Services.CreateService", "google.cloud.run.v1.Services.ReplaceService",
			"google.cloud.run.v2.Services.CreateService", "google.cloud.run.v2.Services.UpdateService",
		},
		PackageReleased: {"artifactregistry:Docker-PutManifest"},
	},
	activity.Azure: {
		KeyMade: {
			"Microsoft.Storage/storageAccounts/regenerateKey/action",
			// A signed address to the files of a storage account.
			"Microsoft.Storage/storageAccounts/listAccountSas/action", "Microsoft.Storage/storageAccounts/listServiceSas/action",
			"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write",
			"Microsoft.Compute/sshPublicKeys/write", "Microsoft.Compute/sshPublicKeys/generateKeyPair/action",
			"Microsoft.ContainerRegistry/registries/regenerateCredential/action",
			"Microsoft.ContainerRegistry/registries/generateCredentials/action",
			"Microsoft.ContainerRegistry/registries/tokens/write",
		},
		MemberAdded: {
			"Microsoft.Authorization/roleAssignments/write",
			"Microsoft.ManagedIdentity/userAssignedIdentities/write",
		},
		CodePushed: {
			"Microsoft.Web/sites/publish/action", "Microsoft.Web/sites/slots/publish/action",
			"Microsoft.Web/sites/extensions/write", "Microsoft.Web/sites/slots/extensions/write",
			"Microsoft.Web/sites/deployments/write", "Microsoft.Web/sites/slots/deployments/write",
			"Microsoft.Web/sites/sourcecontrols/write", "Microsoft.Web/sites/slots/sourcecontrols/write",
			"Microsoft.Web/sites/functions/write",
		},
		PackageReleased: {
			"Microsoft.ContainerRegistry/registries/push/write",
			"Microsoft.ContainerRegistry/registries/importImage/action",
		},
	},
}

// kinds holds the kind of each operation of spreading, by its log and by
// its name in small letters: Azure writes one operation in capitals in
// one log and in small letters in another.
var kinds = func() map[string]map[string]Spread {
	out := map[string]map[string]Spread{}
	for source, byKind := range spreading {
		out[source] = map[string]Spread{}
		for kind, names := range byKind {
			for _, name := range names {
				out[source][strings.ToLower(name)] = kind
			}
		}
	}
	return out
}()

// spread returns the way an action carries an attack further, or "". The
// action is what the timeline keeps of one: the name of the operation,
// with the mark that something after it was removed. The name has to be
// the whole name of an operation of that log: nothing is told from a
// part of a name, and an operation of one log is none in another.
func spread(source, action string) Spread {
	return kinds[source][strings.ToLower(strings.TrimSuffix(action, " "+removed))]
}

// SpreadOf returns the way an action of a log carries an attack further,
// or "", as a line of a timeline would say it of the same action: the
// action is taken as an event has it, and is sorted by what a timeline
// keeps of it.
func SpreadOf(source, action string) Spread { return spread(source, operation(action)) }
