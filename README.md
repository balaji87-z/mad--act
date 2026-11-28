# mad-act

A free, open-source tool that tells a software team whether a poisoned open-source package or build step reached their projects, which projects were hit, and which secrets must be replaced.

**Status:** early. The tool checks projects on disk, scans a whole GitHub organisation with its build records, picks up new incidents from the public [OSV](https://osv.dev) list by itself, labels every version in use as poisoned, too fresh or fine, and starts the file for a new attack from the public record. The scan has been tested on GitHub against [a planted organisation](planted/README.md) of 19 public projects in which a made-up attack was played out: it missed none of the planted cases and wrongly flagged none. It has not yet been pointed at an organisation that a real attack reached. The full plan is in [IDEA.md](IDEA.md).

## What it does today

Give it a folder of projects, or the name of a GitHub organisation, and it compares each project with a list of known attacks:

- reads npm, Yarn and pnpm lockfiles, as they are now and in every earlier commit
- reads the version rules in `package.json` where there is no lockfile
- reads GitHub Actions workflow files, to list the secrets each build job was given and what its built-in token could do
- notes whether install scripts were switched off, and which build commands fetch packages outside the lockfile
- looks for hijacked build steps, by commit ID and by label
- lists the secrets to replace, the ones that matter most first
- says, for each project that was exposed, what would keep the next attack out
- labels every version in use as poisoned, too fresh or fine, and shows how soon after release each project updates

On GitHub it also reads the build records:

- which builds ran during the attack, and the lockfile exactly as each build had it
- whether the install step of each build finished, which is what makes a project CONFIRMED
- the build logs, for traces of the malware
- the date each stored secret was last changed, to show which have been replaced since

It never sees secret values. `mad-act check` does not use the network. `mad-act scan`, `mad-act feed`, `mad-act versions` and `mad-act new` do, and what each reads or sends is described below ([scan](#scan-a-github-organisation), [feed](#pick-up-new-incidents-by-itself), [versions](#is-every-version-we-use-safe), [new](#start-the-file-for-a-new-attack)).

## Try it

You need [Go](https://go.dev/dl/) 1.24 or newer.

```
go build -o mad-act ./cmd/mad-act

./mad-act check ~/code            # every project in a folder
./mad-act check .                 # one project
./mad-act scan your-org           # every project of a GitHub organisation or user
./mad-act versions ~/code         # is every version in use safe?
./mad-act incidents               # the attacks the tool knows
./mad-act new nx@21.5.0           # start the incident file for an attack
```

To see every verdict, run it on the planted test organisation. All names in it are made up.

```
./mad-act check --incident testdata/incidents testdata/org
```

Part of the output:

```
LISTED    checkout-api
          package-lock.json names fast-cache 6.0.0 (at node_modules/fast-cache)
          Build jobs that would have fetched it:
            ci.yml, job test (installs packages)
              install scripts: not switched off
              secrets in reach: none named in the workflow
              built-in token: read only
            ci.yml, job deploy (installs packages)
              install scripts: not switched off
              secrets in reach: AWS_DEPLOY_KEY, NPM_TOKEN, STRIPE_API_KEY
              built-in token: could change code, publish packages
          To keep the next one out:
            - Make installs wait a few days before taking a new version: min-release-age in
              .npmrc.
            - Switch install scripts off: ignore-scripts=true in .npmrc. This malware would not
              have run.
            - Keep secrets out of jobs that install packages: job deploy holds 3.

POSSIBLE  mobile-backend
          package.json asks for fast-cache "^6.0.0", which accepts the poisoned 6.0.0, and there
            is no lockfile to say which version was installed
          ...

To do: if a build ran the poisoned code, replace 7 secrets, most powerful first.
   1. AWS_DEPLOY_KEY     cloud account                 checkout-api
   2. NPM_TOKEN          publishes packages or images  checkout-api
   3. PUSH_KEY           can change code               mobile-backend (possible)
   4. REGISTRY_PASSWORD  publishes packages or images  tools-image (possible)
   5. DATABASE_URL       database                      admin-portal
   6. STRIPE_API_KEY     payments                      checkout-api
   7. SLACK_WEBHOOK      chat or notification          admin-portal
  The order is a guess from each name; the tool cannot see what a secret gives access to.
```

The full report is in [testdata/expected-report.txt](testdata/expected-report.txt).

## Scan a GitHub organisation

`mad-act check` reads files, so the most it can say is LISTED: the lockfile names the poisoned version. Whether a build installed it is in GitHub's build records, and `mad-act scan` reads those.

```
export GH_TOKEN=...               # see "The token" below
./mad-act scan your-org           # an organisation or a user
./mad-act scan your-org/one-project
```

The report below is from the tests, so every name in it is made up. It is the planted organisation from above as it would be on GitHub, with builds, logs and stored secrets.

```
CONFIRMED checkout-api
          1 build installed fast-cache 6.0.0: build 41 of ci.yml on 2026-01-12 at 09:52 UTC
            https://github.example/acme/checkout-api/actions/runs/1002
          "example-exfil.invalid", a web address this malware contacts, is in the log of 1
            build: build 41 of ci.yml on 2026-01-12 at 09:52 UTC
            https://github.example/acme/checkout-api/actions/runs/1002
          package-lock.json named fast-cache 6.0.0 in the past, first in commit 1771a43 on
            2026-01-12; the current file does not
          Build jobs that ran it, going by the build records:
            ci.yml, job test (installed it in 1 build)
              ...
            ci.yml, job deploy (installed it, left a trace in its log in 1 build)
              install scripts: not switched off
              secrets in reach: AWS_DEPLOY_KEY, NPM_TOKEN, STRIPE_API_KEY
              built-in token: could change code, publish packages

To do: replace 6 secrets, most powerful first. GitHub shows 3 secrets as not changed since the
attack.
   1. AWS_DEPLOY_KEY  cloud account                 checkout-api: replaced on 2026-01-14
   2. NPM_TOKEN       publishes packages or images  checkout-api: NOT REPLACED, last changed
                                                    2025-11-02
   ...
   5. STRIPE_API_KEY  payments                      checkout-api: NOT REPLACED, last changed
                                                    2025-06-01 (organisation secret)
```

The full report is in [testdata/expected-scan-report.txt](testdata/expected-scan-report.txt).

**What the build records change.** The same project can get a different answer from `check` and from `scan`:

| The files say | The build records show | Verdict from `scan` |
|---|---|---|
| The lockfile names the poisoned version | A build on that commit, and its install step finished | CONFIRMED |
| The lockfile names it | A build on that commit, and its install step failed part-way | LISTED, and the job is listed as "may have installed it" |
| The lockfile names it | The records go back past the attack, and no build installed it | LISTED, with no build secrets to replace. Someone installed it on their own computer |
| No lockfile, and the version rule allows it | A build installed packages while it could be downloaded | POSSIBLE, with the build named |
| No lockfile, and the version rule allows it | The records go back past the attack, and no build did | CLEAR, with a note |
| A build step is used by a label that the attack moved | The log of a build during the attack names the bad commit | CONFIRMED |
| A build step is used by a moved label | The log names another commit | CLEAR, with a note |
| Nothing | A trace of the malware in a build log | CONFIRMED for a web address or other text, POSSIBLE for a file name |

"The records go back past the attack" means GitHub still holds a build of the project from before the attack began. GitHub deletes old builds and logs (after 90 days, unless the organisation chose another period), so an empty list from a project with no older build proves nothing. In that case the verdict stays what the files give, and the project says so.

**The token.** The scan reads, and never writes. Make a [fine-grained token](https://github.com/settings/personal-access-tokens) for the organisation with read-only access to Contents, Actions, Secrets and Environments, and for an organisation its Secrets too. Put it in `MAD_ACT_GITHUB_TOKEN`, `GH_TOKEN` or `GITHUB_TOKEN`; it is never given on the command line. If you use the GitHub command-line tool, `GH_TOKEN=$(gh auth token) ./mad-act scan your-org` works, with whatever access that login has. Without a token only public projects are read, without logs or secret dates, and GitHub allows 60 requests an hour.

**What it reads, and where it keeps it.** Every project's commits are fetched with git into a cache folder (`--cache`, by default `mad-act/repos` in your cache folder), on every branch and every pull request. Nothing is checked out: the files are read straight from git, so no code from a project is ever written out as a file or run. A second scan fetches only what changed. The cache holds the commits of your private projects too, so treat it like a checkout. From the API the scan reads the list of projects, the builds, their jobs and logs, and the names and dates of the stored secrets. GitHub never reveals a secret's value.

Things to know:

- **How many builds are read.** For a project whose files name or allow the poisoned version, every build since the attack began. For any other project, only the builds during the attack, to search their logs. Where an incident does not record when the poisoned version was removed, "during the attack" is taken as the 3 days after it appeared.
- **A later build counts.** A build after the attack whose lockfile names the poisoned version is CONFIRMED like any other, because a cache or a company mirror can hand the version out after the public store removed it.
- **Replaced means changed after the last build that ran it.** A secret that was changed during the attack, before a later poisoned build, is not replaced. GitHub records that a secret was given a new value; whether the old one was cancelled where it was issued is not something GitHub knows.
- **Projects with several lockfiles.** A job is counted when it installs from the lockfile that names the poisoned version, going by the folder its install command runs in (`working-directory`, `cd`, `--prefix`). Where the workflow takes the folder from a shell variable, the job is listed as "may have installed it".
- **`--no-logs`** skips the logs, which are most of the requests. CONFIRMED for packages does not need them; traces and build-step labels do.
- **`--forks`** also scans copies of other people's projects, which are left out otherwise.
- **Exit status** is 1 when any project is CONFIRMED, LISTED or POSSIBLE, and 2 when the scan could not run or one project could not be read. The report names any project it could not read.

## Verdicts

| Verdict | Meaning |
|---|---|
| CONFIRMED | A build record shows the poisoned code ran: a build installed the poisoned version, or ran the hijacked build step, or left a trace of the malware in its log. Only `mad-act scan` can say this. |
| LISTED | The project's own files name the poisoned version: a lockfile, now or in an earlier commit, or a workflow pinned to a bad commit. |
| POSSIBLE | The files allowed the poisoned version but do not record which version was installed. |
| UNKNOWN | The files do not record enough to say either way, usually because there is no lockfile. |
| CLEAR | The files rule the poisoned version out. |

The command exits with status 1 when any project is CONFIRMED, LISTED or POSSIBLE, so it can be used in a script.

## Pick up new incidents by itself

`mad-act check` knows the incidents that were written into it. `mad-act feed` does the same check and also asks [OSV](https://osv.dev), the open database that republishes the OpenSSF list of malicious packages, whether any package your projects use has a malicious-package record.

```
./mad-act feed ~/code
```

```
Asked OSV (osv.dev) about 655 package names: 14 malicious-package records name one of them.
  12 are already covered by an incident file: MAL-2025-46966 (2025-09-chalk-debug), ...
  2 are checked as incidents.
This is the first run with this state folder, so nothing is marked as new.

Checked 17 projects against 7 known incidents (files on disk and git history).
```

That is a real run, on 2026-11-27, over the author's own projects. Each record that applies is turned into an incident file and checked like any other. Most records name a version nobody in the organisation uses, so most come out CLEAR.

**What leaves your computer.** The names of the packages your projects use are sent to `api.osv.dev`: no versions, no project names, no file contents. For each package with a record, the npm registry is then asked when its versions were published. If the names of your private packages are themselves sensitive, hold them back with `--exclude "@your-scope/*"`; the report counts what was held back. `--osv-url` and `--registry-url` point the tool at a mirror, and `--offline` uses what earlier runs saved and contacts nobody.

**What a feed record does not say.** A record names the bad versions and little else. It does not say whether the malware starts from an install script or what it steals, so for these incidents the report treats every secret in reach as at risk. A hand-written incident file for the same attack says more, and when one exists the record is left out.

### Run it on a schedule

The feed keeps what it learned in a state folder (`--state`, by default `mad-act/feed` in your cache folder): the incident files it made, and what the last run reported. That gives two ways to run it unattended.

On a computer that holds the checkouts, with `--new`. It reports only what the last run did not: when nothing is new it prints nothing and exits with status 0, and when a project is newly LISTED or POSSIBLE it prints that part of the report and exits with status 1.

```
# every hour; cron sends mail when a command prints something
0 * * * *  mad-act feed --new ~/code
```

Inside one repository, as a GitHub Actions workflow that fails while the repository is LISTED or POSSIBLE: copy [examples/scheduled-check.yml](examples/scheduled-check.yml) into `.github/workflows/`.

A run that cannot reach OSV, or cannot read one of the records, exits with status 2 and reports nothing. It does not report a clean result for a check that did not happen.

## Is every version we use safe?

`mad-act check` asks about one attack at a time. `mad-act versions` asks about everything the projects use today: each package version in a lockfile, and each build step in a workflow, gets one of three labels.

| Label | Meaning |
|---|---|
| POISONED | A known incident names the version. |
| TOO FRESH | The version was released less than 7 days ago, so nobody has had time to notice a problem with it. Poisoned versions are usually found and removed within hours or days, and a project that waits never installs them. |
| FINE | Neither of the above. It does not mean the version is proven safe. |

```
./mad-act versions ~/code
```

The report below is from the tests, so every name in it is made up:

```
checkout-api
  POISONED   fast-cache 6.0.0  named in incident 2026-fast-cache
  TOO FRESH  tiny-queue 2.4.0  released 2 days ago
  FINE       1 other package, 1 build step

quick-shop
  TOO FRESH  date-bits 1.0.0   released 4 days ago; this project took it 6 hours after its
                               release
  TOO FRESH  tiny-queue 2.4.0  released 2 days ago; this project took it 3 hours after its
                               release
  FINE       2 other packages

FINE       8 other projects: 6 packages, 6 build steps. Use --all to list them.

How soon after release each project updates to new versions (git history, the last 365 days)

  quick-shop  3 updates: half to a version 3 hours old or less, 2 to a version less than 7 days
              old
              quickest: tiny-queue 2.3.0, 3 hours after its release
  slow-shop   2 updates: half to a version 7 months old or less, none to a version less than 7
              days old
              quickest: web-kit 2.3.0, 7 months after its release
```

The full report is in [testdata/expected-versions.txt](testdata/expected-versions.txt).

The second part is read from git history: each time a lockfile moved a package it already had to another version, how old was the new version? The projects at the top of that list are the ones to slow down. npm, pnpm and Yarn each have a setting that makes installs wait a few days before taking a new version.

Things to know:

- **Where POISONED comes from.** The incidents built into the tool, plus the ones `mad-act feed` saved the last time it ran. `versions` does not read the feed itself, so run `feed` first; the report says when it has not been run, or not for two days.
- **What leaves your computer.** The names of your packages are sent to the npm registry, one request each, to ask when their versions were released. No versions, project names or file contents are sent. `--registry-url` points it at a mirror. The answers are kept in the state folder that `feed` uses (`--state`), so a second run asks only about versions it has not seen.
- **`--days 3`** changes the waiting period. **`--as-of 2026-05-04`** judges the versions as of another day.
- **Build steps** are labelled POISONED when a workflow pins the bad commit, or uses a label that an attack moved while the attack is still going on. They are never TOO FRESH: how new the code behind a label is cannot be read from the files.
- **Exit status** is 1 when any version is POISONED or TOO FRESH, and 2 when the registry could not be read, so a failed check never looks like a clean one.
- **On a build machine**, check out the full history (`fetch-depth: 0` on GitHub Actions). With only the newest commit the labels are the same, but the tool cannot tell when a version was taken. [examples/scheduled-check.yml](examples/scheduled-check.yml) runs `feed` and then `versions` every morning.

## What it does not check

- **Build records, in `mad-act check`.** From files alone, LISTED and POSSIBLE mean the files allowed the poisoned version, not that a build installed it. `mad-act scan` reads the build records.
- **Builds and logs that GitHub has deleted.** For an attack older than GitHub keeps them, `scan` can say no more than `check`.
- **A build that was run again.** `scan` dates a build by its first run, so a second run during an attack of a build first made before it is missed.
- **What a secret can do.** The order of the to-do list is a guess from each secret's name. A name the tool does not recognise is placed in the middle.
- **Attacks nobody has reported**, and old attacks that OSV holds only as an ordinary advisory, not as a malicious-package record. The well-known ones of that kind are among the built-in incident files.
- **Indirect packages of projects without a lockfile.** Their names are written down nowhere, so the feed cannot be asked about them.
- **Developer laptops**, and build systems other than GitHub Actions.
- **Bun lockfiles.** A project that only has one is reported as UNKNOWN.
- **What build commands outside the lockfile bring in**, such as `npx some-tool`. These are listed with `--all`, not followed.
- **Reusable workflows and build steps kept in other repositories.** The tool reads the workflow files in the project only. `scan` names a build that hands over to one as not checked.
- **Who owns each secret.** The report says which project a secret belongs to, not which person.
- **What `mad-act new` leaves out.** It fills in versions, publish times and links. What the malware does, how it starts and when the versions were removed must be added by hand from a report. For a build step it finds the advisory and nothing more: OSV holds no times for one, and does not say which commit is the bad one.
- **A build step used inside another build step.** In the reviewdog attack, five build steps ran the hijacked one inside themselves. The incident file names them, but a workflow that pins one of the five to a commit ID is not flagged.

## Incident files

Each known attack is one YAML file in [incidents/](incidents/), built into the program. Every file names its public sources, and the start times are the publish times recorded by the npm registry.

| File | Attack | At risk |
|---|---|---|
| `2018-07-eslint-scope` | eslint-scope and eslint-config-eslint, one version each | the npm token on the build machine |
| `2021-10-ua-parser-js` | ua-parser-js, three poisoned versions | the build machine and its secrets |
| `2021-11-coa-rc` | coa and rc, nine versions | the build machine and its secrets |
| `2024-10-lottie-player` | @lottiefiles/lottie-player, three versions | visitors of the site, in their browser |
| `2025-03-reviewdog-action-setup` | the reviewdog/action-setup build step, and five build steps that run it | build secrets, printed into the build log |
| `2025-03-tj-actions-changed-files` | the tj-actions/changed-files build step | build secrets, printed into the build log |
| `2025-07-eslint-config-prettier` | eslint-config-prettier and five other packages | the build machine and its secrets (Windows only) |
| `2025-08-nx` | nx and seven related packages, 19 versions | the build machine and its secrets |
| `2025-09-chalk-debug` | chalk, debug and 17 related packages | visitors of the site, in their browser |
| `2026-03-axios` | axios and the plain-crypto-js package it pulled in | the build machine and its secrets |
| `2026-08-keyv-cacheable` | keyv and the cacheable packages | the build machine and its secrets |

To check your own incident file, run `./mad-act validate my-incident.yaml`, then pass it with `--incident`. The format is described in [IDEA.md](IDEA.md#incident-file).

### Start the file for a new attack

When a new attack is reported, `mad-act new` starts the incident file for you. Name one poisoned version and it looks up the rest:

```
./mad-act new nx@21.5.0 --out nx.yaml
```

That is a real attack, from August 2025, and this is what the command found for it on 2026-11-28:

```
note: MAL-2025-41443 also names nx 20.9.0, 20.10.0, 20.11.0, 20.12.0, 21.6.0, 21.7.0, 21.8.0. Added.
note: MAL-2025-41436 also names the package @nx/devkit 20.9.0, 21.5.0. It was added.
  ... five more packages ...
Wrote nx.yaml (2025-08-nx). Read it against a public report, then: mad-act validate nx.yaml
```

From one version it wrote a file with 7 packages and 18 versions, each with the minute it was published. It asks two public services:

- **[OSV](https://osv.dev)**, for the records that call the version malicious. A record names the other versions of the same attack and points at the records of the other packages, and the command follows those pointers. It also takes the links, and the web addresses the malware contacts where a record has them.
- **The npm registry**, for the time each version was published, which is when the attack on that package began. The registry also shows three things that are easy to get wrong by hand:
  - whether the version was ever published. In the 2018 eslint-scope attack the two poisoned versions were eslint-scope 3.7.2 and eslint-config-eslint 5.0.2, which are easy to mix up. Typed in as `eslint-scope@3.7.2,5.0.2`, the file comes back marked `CHECK: the npm registry has no record that 5.0.2 was ever published`, because eslint-scope never had a 5.0.2.
  - whether a poisoned version can still be installed today. If so the attack is not over, and the command says so in capitals.
  - what a version that is still there does that the one before it did not: a script that runs during the install, or a new package it pulls in. Those are the two ways a poisoned version usually carries its malware.

What you can name:

| You type | Meaning |
|---|---|
| `nx@21.5.0` or `nx@21.5.0,20.9.0` | a package and the versions you know are poisoned |
| `nx` | a package: every version that a record calls malicious |
| `reviewdog/action-setup@v1` | a build step and the label that was moved. A full commit ID in place of the label names the bad commit |
| `MAL-2025-41443` or `GHSA-qmg3-hpqr-gqvc` | an OSV record, by its ID |

**The file is a start, not the finished thing.** No public list records what the malware goes after, how it starts, when the versions were removed, or what traces it leaves. The comment at the top of the file lists what is missing, and you fill it in from a report. Until you do, the file is still valid, and the tool reads every gap the careful way: build secrets are at risk, switching install scripts off did not help, and a version with no end to its window can still be downloaded. For the nx attack the maintainers' advisory gave the rest, and one package that OSV does not have (`@nx/key`): the finished file is [incidents/2025-08-nx.yaml](incidents/2025-08-nx.yaml).

In the first hours of an attack there may be no OSV record yet. Then give the report you are working from, because every incident file must name a public source:

```
./mad-act new some-package@1.2.3 --source https://github.com/some/project/issues/123
```

`mad-act new --help` lists the options. The command sends the names you typed to OSV, and those names and the names of the other packages in the records to the npm registry. Nothing about your own projects is sent. Six of the built-in files were started with it and then finished by hand from the reports they link to.

The incident files that `mad-act feed` makes from OSV records are in the same format, in the `incidents` folder of its state folder. They are rewritten when a record changes. To add what a record does not say, copy the file, edit the copy and pass it with `--incident`.

## Development

```
go test ./...
```

[testdata/org](testdata/README.md) is a planted organisation: 14 made-up projects, each built to produce a known verdict. [testdata/feed](testdata/README.md) holds made-up OSV records and registry answers, which the tests serve from a local server in place of the real ones. [testdata/versions](testdata/README.md) holds made-up release times for the safe-version check. [testdata/new](testdata/README.md#new) holds the made-up public record that `mad-act new` is tested against. [planted/](planted/README.md) builds the same kind of organisation on GitHub itself, with real builds, and holds the results of its run. For the scan, the tests turn the planted organisation into git repositories and serve made-up builds, logs and secrets for them from a local server in place of GitHub ([the table](testdata/README.md#scan)). After an intended change to a report, run `go test ./cmd/mad-act -update` and read the difference in `testdata/expected-report.txt`, `testdata/expected-scan-report.txt`, `testdata/expected-feed-report.txt`, `testdata/expected-versions.txt` and `testdata/expected-new-incident.yaml` before committing.
