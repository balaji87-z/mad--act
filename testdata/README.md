# Test data

Everything in this folder is made up for the tests. The package names
(`fast-cache`, `web-kit` and the rest), the build step `acme/release-step`,
the versions, the secrets and the incidents do not describe real attacks.

`org/` is a planted organisation: one folder per project, each built to
produce a known verdict. `incidents/` holds the two made-up incidents the
projects are checked against.

| Project | fast-cache incident | release-step incident | Why |
|---|---|---|---|
| checkout-api | LISTED | CLEAR | npm lockfile names fast-cache 6.0.0 |
| admin-portal | LISTED | CLEAR | Yarn lockfile names it |
| data-pipeline | LISTED | CLEAR | pnpm lockfile names it; the build installs with scripts off |
| locked-down | LISTED | CLEAR | npm lockfile names it; `.npmrc` switches install scripts off |
| mobile-backend | POSSIBLE | CLEAR | no lockfile, and the version rule accepts 6.0.0 |
| tools-image | POSSIBLE | CLEAR | a build runs `npm install -g fast-cache` |
| docs-site | UNKNOWN | CLEAR | no lockfile, package not asked for directly |
| legacy-widget | UNKNOWN | CLEAR | no lockfile; its own rule excludes 6.0.0 but indirect packages are not recorded |
| near-miss | CLEAR | CLEAR | lockfile pins fast-cache 4.5.4 |
| monorepo | CLEAR | CLEAR | a workspace asks for ^6.0.0 but the top lockfile pins 5.2.0 |
| python-service | CLEAR | CLEAR | does not use npm packages |
| release-tools | CLEAR | POSSIBLE | uses acme/release-step by a label that was moved |
| infra-scripts | CLEAR | LISTED | uses acme/release-step pinned to the bad commit |
| careful-app | CLEAR | CLEAR | uses acme/release-step pinned to a good commit |

## Scan

The tests of `mad-act scan` turn the folders of `org/` into git repositories
and serve build records for them from a local server that stands in for
GitHub: builds, jobs, logs and stored secrets, all made up. The scan is run
as of 20 February 2026. `expected-scan-report.txt` is its report. The
records are written out in `cmd/mad-act/scan_test.go`.

| Project | Files alone | With build records | What the records hold |
|---|---|---|---|
| checkout-api | LISTED | CONFIRMED | a build at 09:52 on the commit that took fast-cache 6.0.0; its install finished, and a log shows the malware's web address. One secret has been replaced since, two have not |
| data-pipeline | LISTED | CONFIRMED | a build installed it with install scripts off, so its secret is left off the list |
| admin-portal | LISTED | LISTED | a build started the install and the step failed: "may have installed it" |
| locked-down | LISTED | LISTED | no builds at all, so the answer comes from the files alone |
| mobile-backend | POSSIBLE | POSSIBLE | a build installed packages without a lockfile at 11:20, during the attack |
| tools-image | POSSIBLE | CLEAR | its only build since the attack began ran three days after it ended |
| release-tools | POSSIBLE | CONFIRMED | the log of a build names the bad commit behind the label v2. A later build the same day got a clean commit and is not counted |
| infra-scripts | LISTED | LISTED | pinned to the bad commit, and no build has run since: no build secrets to replace |
| near-miss, python-service | CLEAR | CLEAR | builds during the attack, with nothing in their logs |
| forked-lib, empty | | left out | a copy of someone else's project, and a project with no commits |

The same stand-in serves the tests of the parts that follow a scan:

- `expected-incident-report.md` is what `mad-act report` writes about the two incidents. The fast-cache incident file says when the attack was made public (`reported`), which is where its time to safe is measured from.
- `mad-act tasks --open` opens its tasks as issues on the stand-in, which fails any test in which another command tries to write.
- For the tool's own record of builds (`--state`), a first scan writes the builds down, the stand-in then drops them, and a second scan must reach the same verdicts from the record.
- For the lists of installed packages, the log of a build gets the output of `npm ls --all`. The lists in `internal/scan/lists_test.go` are cut from the logs of real builds.
- For `--rebuild-tree`, a made-up registry in `cmd/mad-act/tree_test.go` says when each version of web-kit, fast-cache and markdown-thing was published and what it asks for. With it docs-site comes out CLEAR, and legacy-widget POSSIBLE through web-kit.

## Drill

The tests of `mad-act drill` use the same stand-in for GitHub. `expected-drill-report.txt` is the fire drill of `fast-cache` over the planted organisation, run as of 16 January 2026, so the 14 days of builds it reads hold the builds of 12 and 15 January and not the ones of 1 December. The stand-in fails any test in which a drill sends a request that is not a read.

A drill does not ask which version was poisoned on one day in the past. It takes every version of the package as poisoned and reads the main branch as it is now, so its answers differ from the scan's:

| Project | Drill of fast-cache | Why |
|---|---|---|
| checkout-api | EXPOSED | the main branch went back to fast-cache 5.2.0, which counts as well; both builds installed fast-cache, each the version its own commit named. The job that installs nothing is not listed, and neither is its secret |
| admin-portal | EXPOSED | the install step of its one build failed, which still counts as a build that ran the install |
| data-pipeline, locked-down | EXPOSED | install scripts are off, so their secrets are listed apart; locked-down has no build in the 14 days and its job is listed all the same |
| mobile-backend, tools-image | EXPOSED | no lockfile, and a build command that fetches the package by name: both would take a new release at the next build |
| near-miss | EXPOSED | its lockfile names 4.5.4, a version the real incident did not name |
| monorepo, legacy-widget | USES IT | the files name it or ask for it, and neither has a workflow |
| docs-site | UNKNOWN | no lockfile, package not asked for directly |
| python-service, release-tools, infra-scripts, careful-app | CLEAR | no file names the package |

With a version, as in `mad-act drill fast-cache@6.0.0`, only that version counts: checkout-api, near-miss and monorepo are then CLEAR, and legacy-widget is UNKNOWN.

`expected-rank-report.txt` is `mad-act drill --rank acme` over the same organisation: the drill for each of its five packages, and the packages in order of what each would expose. One test runs the drill of every package in the ranking and fails when a place and a drill name different projects, jobs or secrets.

| Place | Package | Why |
|---|---|---|
| 1 | fast-cache | the seven projects of the table above, whose jobs hold five secrets of the most powerful kind |
| 2 | web-kit | named by three of them (checkout-api, mobile-backend, data-pipeline), with three such secrets |
| 3 | tiny-queue | named by checkout-api and admin-portal, with two such secrets |
| 4 | some-linter | only fetched by the `npx` command of tools-image, whose job holds one |
| not ranked | markdown-thing | asked for by docs-site, which has no workflow |

## Trap

The tests of `mad-act trap` use the same stand-in for GitHub, and a listener of their own in place of one on a server. A test does what the plan asks of a person: it adds the secret to the stand-in's list for a project, and commits the two lines to the top of the project's workflow files. Then it sends a request with the key, as whoever stole it would, and reads what `trap check` says. No key of a test is a real credential of anything: each is 16 random bytes in an address on this computer. The stand-in fails any test in which `trap new` or `trap check` sends a request that is not a read, and the tests search every plan and every check for the keys they made.

## Feed

`feed/osv/` holds made-up OSV records and `feed/registry/` the made-up
answers of the npm registry for the packages they name. The tests serve both
from a local server, so no test uses the network. The record IDs start with
`MAL-0000-`, which no real record does. `expected-feed-report.txt` is the
report for the planted organisation checked against the two incident files
above and this feed.

| Record | Package | What it tests | Result |
|---|---|---|---|
| MAL-0000-101 | fast-cache 6.0.0 | a record an incident file already covers | left out, named in the opening lines |
| MAL-0000-102 | tiny-queue 2.4.0 | listed versions; the window start comes from the registry | checkout-api and admin-portal LISTED |
| MAL-0000-103 | markdown-thing, every version | a whole package; npm's placeholder version is not a poisoned one | docs-site POSSIBLE |
| MAL-0000-104 | some-linter 1.0.0 up to 1.2.0 | a run of versions instead of a list | tools-image POSSIBLE, through `npx some-linter` |
| MAL-0000-105 | web-kit "2.x" | a record with no exact version | not converted, named in the opening lines |

## Versions

`versions/release-times.json` holds made-up release times for the packages
of the planted organisation, in step with `feed/registry/`. The tests serve
them from a local server in place of the npm registry.
`expected-versions.txt` is the safe-version report for the planted
organisation and three more projects that the test builds as git checkouts,
because a checkout cannot be kept inside this repository. It is judged as of
2026-05-04 12:00 UTC, two days after tiny-queue 2.4.0 was released.

| Project | Result | Why |
|---|---|---|
| checkout-api, admin-portal | POISONED and TOO FRESH | fast-cache 6.0.0 is named in an incident; tiny-queue 2.4.0 is two days old |
| data-pipeline, locked-down | POISONED | fast-cache 6.0.0 |
| infra-scripts | POISONED | a build step pinned to the bad commit |
| release-tools | FINE | the label v2 was moved back when the attack ended |
| quick-shop | TOO FRESH | updated tiny-queue three hours after each release; three updates in its history |
| slow-shop | FINE | two updates, both to versions months old |
| new-shop | FINE | only the first commit of its lockfile, so no updates; its private package, which the registry does not have, is listed as not judged |
| docs-site, legacy-widget, mobile-backend | not recorded | no lockfile |

## New

`new/osv/` and `new/registry/` hold a made-up public record for
`mad-act new`: four OSV records and the npm registry's answers for two
packages. The tests serve both from a local server. `expected-new-incident.yaml`
is the file that `mad-act new fast-cache@6.0.0 acme/release-step@v2` starts
from them, dated 2026-01-13.

| Record | What it tests | Result |
|---|---|---|
| MAL-0000-201 | names fast-cache 6.0.0, the version typed in | used: its summary, its link and the web address the malware contacts |
| MAL-0000-202 | an alias of 201 that names another package, fast-cache-cli, as a run of versions | followed; the run becomes the two versions the registry lists inside it |
| GHSA-0000-made-up02 | an honest bug that covers fast-cache 6.0.0 and is also an alias of 201 | not used, and named in a note |
| GHSA-0000-made-up03 | an advisory for the build step acme/release-step, filed as embedded malicious code | used; the commit it links to is offered in a comment, not taken as the bad one |

The registry's answer for fast-cache says 6.0.0 was published and is gone.
The one for fast-cache-cli says 1.4.1 can still be installed, runs a new
script during the install and pulls in a new package. That script holds a
line break followed by `id: not-a-field`, which must stay inside its comment.

## Activity

`activity/` holds made-up audit logs for the tests of `internal/activity`, the common record of what was done with an account or a key, and of `mad-act keyuse`, which reads the four logs with `--log`. They tell one made-up story, about the hour after the build of checkout-api at 09:52 on 12 January 2026 was robbed: the keys of that build are tried from an address nobody at acme uses, `203.0.113.66`.

| File | What it stands for | What is in it |
|---|---|---|
| `github-audit-log.json` | the audit log of a GitHub organisation, as the API returns it | an ordinary push; then a clone, a new public repository, a push, a new webhook and a new member, all with one token from the thief's address; and one entry without a time |
| `aws-cloudtrail.json` | a log file of AWS CloudTrail | the build asks who it is; then the thief's tool asks the same with the same key, is refused a list of users, reads a secret, takes a role, makes a second key and fetches a file; and one entry by a service of AWS |
| `gcp-audit-log.json` | Google Cloud audit logs, as `gcloud logging read --format json` prints them | a new key for a service account, a backup fetched, a change of access that was refused; and one line of another log |
| `azure-activity-log.json` | the Azure activity log, as `az monitor activity-log list` prints it | the keys of a storage account listed, and a role assignment that failed |
| `azure-activity-export.jsonl` | the same log as Azure writes it to a storage account, one entry a line | a key of the storage account made anew |
| `trap-hits.jsonl` | the record of a trap-key listener | one request with the trap key of checkout-api, and one with a password that is no key |
| `expected-activity.jsonl` | the record | the 21 events all of the above give, in the order they happened |

The account numbers, the key IDs (`AKIAIOSFODNN7EXAMPLE` is the example AWS uses in its own documentation), the addresses and the names are made up, and no file holds a real secret. Where a real log would hold one (the session token in the answer to `AssumeRole`, the address and the secret of a webhook, a signature, a new key) the samples hold a text that begins `PLANTED-SECRET`. A test fails if that text reaches the record. One user agent in the GitHub log carries such a text after `Authorization:`, which a real log would not; it is there to show that it is taken out.

## Key use

`keyuse/` holds a made-up record for the tests of `internal/keyuse`, the check that tells whether an exposed key was used from an unfamiliar address or account. `activity.jsonl` is a record in the form of `activity/expected-activity.jsonl`: a week of what six keys of acme usually do, from its two build machines (`198.51.100.7` and `198.51.100.8`), and then the hours after an incident that began at 09:35 on 12 January 2026. `expected-findings.json` is what the check says about it when the time to check ends at 18:00 that day and a log of each source covers all of it.

| Key | Answer | What the record holds |
|---|---|---|
| AWS_DEPLOY_KEY | UNFAMILIAR | used by the build as ever at 09:53; from 10:31 used four times from `203.0.113.66`, one of them refused, half a minute after the same address used the trap key; refused once from a third address at 12:20 |
| RELEASE_BOT_TOKEN | UNFAMILIAR | a clone and a push from `203.0.113.66`; a member added, for which the log gives no address |
| AZURE_CREDENTIALS | TRIED | two actions from `203.0.113.66`, both refused. The Azure log names no key, so this one is found by its account |
| DOCS_TOKEN | UNKNOWN | used once after the incident began and never before: nothing to compare with |
| GCP_DEPLOY_KEY | FAMILIAR | used after the incident began, from the usual build machine only |
| AWS_BACKUP_KEY | NOT USED | not in the record, and the AWS log covers all of the time to check |

With logs that do not cover all of that time the last two answers change: in one test the AWS log stops at noon and an entry of the Google log was not read, and both keys come out UNKNOWN. The tests of partial logs and of unread entries (a log that ends early or begins late, a gap between two logs, an unread entry with and without a time) are in the same test file, and one of them reads the made-up logs of `activity/` to show what a log proves by itself.

The cases that the story does not hold (an address that was only ever refused before, a use at the very moment the incident began, the team's own addresses, an account that differs only in capitals, and so on) are small records written out in `internal/keyuse/keyuse_test.go`.

## Timeline

`timeline/` holds a made-up record for the tests of `internal/timeline`, which lists what stands out in a record in the order it happened, and of the code in `internal/report` that prints it. `mad-act keyuse` reads it in its tests. `activity.jsonl` is the record of `keyuse/` with ten more events of the cloud account and three of GitHub, 45 in all; the incident begins at 09:35 on 12 January 2026 and the time to check ends at 18:00. `expected-timeline.json` is the timeline, and `expected-timeline.txt` is the same as it is printed, when the log of Google Cloud stops at noon and a log of each other source covers all of the time.

| What the record holds | What the timeline says |
|---|---|
| the trap key of checkout-api used from `203.0.113.66` at 10:30 | the first line; from then on everything from that address is listed |
| nine actions on the cloud account from that address, among them a secret read, a key of the key service used, and five files fetched within ten seconds | nine lines; the names of the secret and of the key are left out; printed, the five files are one entry |
| one more from a third address at 12:20, refused | listed, marked as refused |
| a clone and a push on GitHub from that address | listed |
| a member added on GitHub, with no address | listed as "not compared" |
| a clone on GitHub by an account the log does not show before | listed: new address, new account |
| two clones and a push on GitHub by the member that was added, the clones from that address and the push from the third | listed: new address, new account; the two clones are one entry as printed. They are what follows the new member, and are listed again under the member at the end (`new_keys_and_members`), each as "in the timeline" |
| two actions on Azure from that address, both refused | listed, marked as refused |
| what the build did after 09:35 from its own machines, a role taken on under a new session name, and a service of AWS reading a bucket without an address as it did days before | not listed: as before. One of them, the build's push at 09:53, is a code push, and is kept apart from the lines (`could_spread_not_listed`, and the last entry as printed). The build pushed before the incident too, and the entry says so (`operation_before_the_incident`) |
| one action on Google Cloud from the build machine, and a log that stops at noon | not listed; the source is UNKNOWN, with the afternoon named as not covered |

The record says which key each action was done with, by which program and under which entry name, and its resources name a secret, a key and the secret the trap key is stored as. None of that is in either expected file, and two tests fail if it gets there.

What the timeline refuses and what it leaves out is tried in `internal/timeline/guard_test.go` and at the end of `internal/report/timeline_test.go`, with made-up tokens, keys and passwords that are put together in the tests, so that no file here holds the shape of one: an event with one of ten kinds of secret in any of its six texts gives no timeline and a message that does not repeat it, and thirty texts that a record would keep (the ID of an access key, the SHA-256 of a token, `password: ...`, `AccountKey=...`) come out of the timeline without the name or the value, as JSON and as printed.

The cases that the story does not hold (an address or an account that was only ever refused before, the moment the incident began, the team's own addresses, a new account from a known address, actions without an address, a trap key used before the time given, partial logs and unread entries) are small records written out in `internal/timeline/timeline_test.go`.

The record holds one account that is followed, the member that was added. Who else is followed, and who is not, is in small records written out in `internal/timeline/follow_test.go`: a person, a user, a role and a service account under each form their logs name them in, accounts that only read like the one that was made (a longer name, another AWS account, a role of the name of a user), actions that name no account, a key for an account that was there before, an account made twice, a making that was refused or came before the incident, and names that hold what a line must not keep.

The record holds one action that is kept apart from the lines. The rest of what can be kept apart, and what must not be, is in small records written out in `internal/timeline/unlisted_test.go`, with nothing added to this folder:

| What the small records hold | What the tests say of them |
|---|---|
| each of the 66 operations on the list, done by the build from its own machine | kept apart with its kind; from a new address, a line and not kept apart |
| an action left out because its role has a new session name, its login is written in other capitals, it names no account, or its address is IPv6; and the same with a log that stops early, an unread entry or no log | kept apart all the same; the lines, the counts and the states are those of the record with a harmless action in its place |
| a refused action, for each reason an action is kept apart; an address, an account and an action that were only ever refused before the incident | kept apart as refused; what was only ever refused before is still new, so what comes from there is a line |
| about 1,800 names that only read like an operation, 80 operations that read, list or take away, and each operation in a log it does not belong to | in neither list; from a new address, a line of no kind |
| every event twice, copies in another order and with the time told in another zone, the same entry name in one log and in two | twice as the record stands; once when the record is made of each event once, and this folder's record given twice gives the expected files to the letter |

## Key-use report

`keyuse-report/` holds what `internal/report` prints when it puts the key-use findings and the timeline in one report: `expected-report.txt` for people and `expected-report.json`. `exposed-keys.json` is the list of the six exposed keys in the form `mad-act keyuse --keys` reads: each key by its name, its source and the ID or the account the log names it by, and no key itself. It is made from the record of `timeline/` (`activity.jsonl`, 45 events) and the six exposed keys of `keyuse/`, with the Google Cloud log stopping at noon as in the tests of the timeline, so `GCP_DEPLOY_KEY` is UNKNOWN here and not FAMILIAR.

| Part of the report | What it holds |
|---|---|
| the first lines | 2 of 6 keys used from an address or account that is new for them; 19 actions stand out, 3 may have spread the attack; one account was added and did 3 actions afterwards; 16 of the 19 listed actions besides the use of the trap key were done with an exposed key, and the three of the new member with none |
| the exposed keys | the six keys with the answers of `keyuse/`, each with how many of its uses are in the timeline: 10 of 12 for AWS_DEPLOY_KEY, 3 of 4 for RELEASE_BOT_TOKEN (a code push and a new member), both uses of AZURE_CREDENTIALS (a new member, refused), the one use of DOCS_TOKEN |
| the timeline | the 20 lines of `timeline/expected-timeline.txt`, each but the trap key's with the name of its key under it, or "none of the exposed keys" |
| apart from the timeline | the build's own push at 09:53, a code push that does not stand out, with RELEASE_BOT_TOKEN under it |
| what a new key or a new member did afterwards | the member added at 10:40, with the two clones and the push that follow, each in the timeline and done with none of the exposed keys |

The keys are given to the tests by their IDs, and the record names a key, a program and an entry for most events. None of that is in either expected file, and neither is the name of a secret: a test fails if it gets there. What the story does not hold (an action done with a key that is not on the list, two keys used in one second, two keys that sign in as one account, a use that stands out for the key and not for its account, a record with a token in it, a key called by its ID) is in small made-up records in `internal/report/keyuse_test.go`.

`mad-act keyuse` prints the two expected files to the letter when it is given the record, the list, the time of the incident and what the logs cover, and a test fails if it does not:

```
mad-act keyuse --since 2026-01-12T09:35:00Z --until 2026-01-12T18:00:00Z \
    --keys testdata/keyuse-report/exposed-keys.json \
    --covers github=2025-12-29T18:00:00Z/2026-01-12T18:00:00Z \
    --covers aws=2025-12-29T18:00:00Z/2026-01-12T18:00:00Z \
    --covers gcp=2025-12-29T18:00:00Z/2026-01-12T12:00:00Z \
    --covers azure=2025-12-29T18:00:00Z/2026-01-12T18:00:00Z \
    testdata/timeline/activity.jsonl
```

Add `--json` for the second file. The command exits with status 1, because keys were used. The tests of the command (`cmd/mad-act/keyuse_test.go`) also read the exported logs of `activity/`, and write small records of their own for logs that do not cover all of the time, for refused actions, and for a token, a password or a key put where a name belongs: in a record, in the list of keys and on the command line. Those are put together in the test, so that no file here holds the shape of one. For the actions that are kept apart from the timeline the tests write four small logs, one as each of GitHub, AWS, Google Cloud and Azure exports it: the build's usual work before the incident, and after it actions of the four kinds, some refused in the words of that log, beside actions whose names only read like one. The logs are given once, twice, beside a record made of them and with a second export that overlaps, and what is kept apart is the same each time. For what a new key or a new member did afterwards the tests write a log as GitHub exports it and one as AWS does: a member is added and then clones and pushes, and a second key is made for the build's user, whose answer from AWS holds a made-up secret that must not come out.
