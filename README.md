# mad-act

A free, open-source tool that tells a software team whether a poisoned open-source package or build step reached their projects, which projects were hit, and which secrets must be replaced.

**Check a public project now:** the public checker is online at https://mad-act-checker.onrender.com/. Enter a project on GitHub as `owner/project` and read whether a known attack reached it. Nothing to install, no sign-up.

**Status:** early. The tool checks projects on disk, scans a whole GitHub organisation with its build records, picks up new incidents from the public [OSV](https://osv.dev) list by itself, labels every version in use as poisoned, too fresh or fine, and starts the file for a new attack from the public record. Before any attack, a [fire drill](#fire-drill-what-if-a-package-were-poisoned-today) pretends a package of your choosing is poisoned today and shows which projects, builds and secrets would be exposed, and it can [rank every package](#which-package-would-expose-the-most) the organisation uses by what it would expose. [Trap keys](#trap-keys-notice-a-theft-nobody-has-reported) put a made-up key in the builds of each project and tell when somebody used it, which catches a theft that nobody has reported. After a scan it writes a task for each project that was reached, a report on the incident and a dashboard page that shows how far the response has got, and it says how to replace each kind of secret that was in reach. The same check is online as [the public checker](https://mad-act-checker.onrender.com/), a web page where anyone names a public project and reads whether a known attack reached it. The page can also run on your own computer, and the repository holds what it takes to [host it](#hosting-the-checker). The scan has been tested on GitHub against [a planted organisation](planted/README.md) of 19 public projects in which a made-up attack was played out: it missed none of the planted cases and wrongly flagged none. It has also been run on [90 public projects around a real attack](real-test/README.md), the keyv and cacheable attack of August 2026, with every finding checked by hand: it found the builds that installed the poisoned packages in two projects, and the mistakes it made there (three false alarms, one finding overstated, one exposure missed) are fixed in release 0.2.0. It has not yet been run by an organisation on its own projects during an attack. The full plan is in [IDEA.md](IDEA.md).

## What it does today

Give it a folder of projects, or the name of a GitHub organisation, and it compares each project with a list of known attacks:

- reads npm, Yarn, pnpm and Bun lockfiles, as they are now and in every earlier commit
- reads the version rules in `package.json` where there is no lockfile
- reads GitHub Actions workflow files, to list the secrets each build job was given and what its built-in token could do
- notes whether install scripts were switched off, and which build commands fetch packages outside the lockfile
- looks for hijacked build steps, by commit ID and by label
- lists the secrets to replace, the ones that matter most first, and says how to replace each kind
- says, for each project that was exposed, what would keep the next attack out
- labels every version in use as poisoned, too fresh or fine, and shows how soon after release each project updates

On GitHub it also reads the build records:

- which builds ran during the attack, and the lockfile exactly as each build had it
- whether the install step of each build finished, which is what makes a project CONFIRMED
- the build logs, for traces of the malware, and for the list of installed packages when a build prints one
- the date each stored secret was last changed, to show which have been replaced since, and how long that took
- and it can keep its own record of builds, which outlives the 90 days GitHub keeps them

After a scan it can write the follow-up: a task with a checklist for every project that was reached, opened as an issue if you ask, a report on the incident for managers and auditors, and a dashboard: one page that shows the open incidents, the projects reached and how many secrets are replaced.

Before an attack it can run a fire drill: `mad-act drill` pretends a package of your choosing is poisoned today, and shows which projects would install it, in which build jobs, how often those jobs really ran in the last two weeks, and which secrets they hold. `mad-act drill --rank` does that for every package the organisation uses, and puts the packages in order: the ones whose build jobs hold the most powerful secrets first.

For the attack nobody has reported yet there are [trap keys](#trap-keys-notice-a-theft-nobody-has-reported): `mad-act trap` puts a made-up key in the builds of each project, beside the real secrets, and tells when somebody used it.

After an incident, [`mad-act keyuse`](#was-a-stolen-key-used) reads the audit logs you exported from GitHub and your clouds and says whether an exposed key was used by someone else, and what stands out in the logs since.

It never sees secret values. `mad-act check` does not use the network unless asked to with `--rebuild-tree`. `mad-act guide` reads nothing and contacts nobody, and `mad-act keyuse` reads the files it is given and contacts nobody. `mad-act scan` (and `tasks`, `report`, `dashboard` and `serve`, which scan), `mad-act drill`, `mad-act trap`, `mad-act feed`, `mad-act versions` and `mad-act new` do use the network, and what each reads or sends is described below ([scan](#scan-a-github-organisation), [drill](#fire-drill-what-if-a-package-were-poisoned-today), [trap](#trap-keys-notice-a-theft-nobody-has-reported), [feed](#pick-up-new-incidents-by-itself), [versions](#is-every-version-we-use-safe), [new](#start-the-file-for-a-new-attack)). With `--folder`, `mad-act drill` reads folders on disk and uses no network either.

## Try it

Download the file for your system from the [latest release](https://github.com/balaji87-z/mad-act/releases/latest), unpack it, and run the `mad-act` program inside it from a terminal. There are downloads for macOS (`darwin`), Linux and Windows, each for Intel and AMD processors (`amd64`) and for ARM processors such as Apple's M series (`arm64`). On a Mac with an M-series processor, for example:

```
curl -LO https://github.com/balaji87-z/mad-act/releases/latest/download/mad-act_darwin_arm64.tar.gz
tar -xzf mad-act_darwin_arm64.tar.gz
cd mad-act_darwin_arm64
./mad-act version
```

`checksums.txt` in the release lists the SHA-256 of each download, to compare with what `shasum -a 256 mad-act_darwin_arm64.tar.gz` prints. A Mac stops a program that a web browser downloaded and Apple has not checked, and these are not checked by Apple. Downloading with `curl` as above avoids that; after a download with a browser, run `xattr -d com.apple.quarantine mad-act` once.

Or build it yourself, which needs [Go](https://go.dev/dl/) 1.24 or newer:

```
go install github.com/balaji87-z/mad-act/cmd/mad-act@latest    # puts mad-act in ~/go/bin
go build -o mad-act ./cmd/mad-act                              # or this, in a copy of this repository
```

Then:

```
./mad-act check ~/code            # every project in a folder
./mad-act check .                 # one project
./mad-act scan your-org           # every project of a GitHub organisation or user
./mad-act versions ~/code         # is every version in use safe?
./mad-act incidents               # the attacks the tool knows
./mad-act new nx@21.5.0           # start the incident file for an attack
```

To see every verdict, run it on the planted test organisation, which is in this repository. All names in it are made up.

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
  How to replace each one: "mad-act guide AWS_DEPLOY_KEY NPM_TOKEN PUSH_KEY REGISTRY_PASSWORD
  DATABASE_URL STRIPE_API_KEY SLACK_WEBHOOK" prints the steps, and --guides adds them to this
  report.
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

**The token.** The scan reads, and never writes (`mad-act tasks --open` is the one command that writes, and it needs Issues access on top of what follows). Make a [fine-grained token](https://github.com/settings/personal-access-tokens) for the organisation with read-only access to Contents, Actions, Secrets and Environments, and for an organisation its Secrets too. Read-only access to Checks and Commit statuses lets it also say when another build system built a poisoned commit; without it that part is left out. Put it in `MAD_ACT_GITHUB_TOKEN`, `GH_TOKEN` or `GITHUB_TOKEN`; it is never given on the command line. If you use the GitHub command-line tool, `GH_TOKEN=$(gh auth token) ./mad-act scan your-org` works, with whatever access that login has. Without a token only public projects are read, without logs or secret dates, and GitHub allows 60 requests an hour.

**What it reads, and where it keeps it.** Every project's commits are fetched with git into a cache folder (`--cache`, by default `mad-act/repos` in your cache folder), on every branch and every pull request. Nothing is checked out: the files are read straight from git, so no code from a project is ever written out as a file or run. A second scan fetches only what changed. The cache holds the commits of your private projects too, so treat it like a checkout. From the API the scan reads the list of projects, the builds, their jobs and logs, what other systems reported on the commits whose lockfile names a poisoned version, and the names and dates of the stored secrets. GitHub never reveals a secret's value.

Things to know:

- **How many builds are read.** Every build made during the attack. For a project whose lockfile named the poisoned version, also the later builds of the commits that still had that lockfile, on any branch or pull request: the scan works those commits out from git and asks GitHub for the builds of each. Only when there are more than 200 such commits does it read every build since the attack. Where an incident does not record when the poisoned version was removed, "during the attack" is taken as the 3 days after it appeared.
- **A later build counts.** A build after the attack whose lockfile names the poisoned version is CONFIRMED like any other, because a cache or a company mirror can hand the version out after the public store removed it.
- **Replaced means changed after the last build that ran it.** A secret that was changed during the attack, before a later poisoned build, is not replaced. GitHub records that a secret was given a new value; whether the old one was cancelled where it was issued is not something GitHub knows.
- **Projects with several lockfiles.** A job is counted when it installs from the lockfile that names the poisoned version, going by the folder its install command runs in (`working-directory`, `cd`, `--prefix`). Where the workflow takes the folder from a shell variable, the job is listed as "may have installed it".
- **Installed is not always run.** pnpm from version 10 runs the install script of a package only when the project allows that package (`onlyBuiltDependencies`, `allowBuilds`). A build that installed a poisoned version that way is still CONFIRMED, and its job is listed with "install scripts: not run", so its secrets are not counted as stolen when the malware starts from an install script. The pnpm version is taken from `packageManager` in `package.json`; where that does not say, the scripts are taken as run.
- **`npm install` and a lockfile that is out of step.** When `package.json` asks for a version the lockfile does not hold, `npm ci` stops, and `npm install` chooses a version afresh. A build that ran `npm install` (or `bun install`, or `pnpm install --no-frozen-lockfile`) on such a commit during the attack is reported: POSSIBLE when the rule accepts a poisoned version, UNKNOWN when it asks for another package and nothing records what that brought in. `--rebuild-tree` works the second case out from the registry.
- **Other build systems.** The tool cannot read a build on CircleCI, Jenkins and the like. GitHub is told how such a build went, though, so for the commits whose lockfile names a poisoned version the report lists what other systems reported on them.
- **Lockfiles kept as test files.** A lockfile or `package.json` under a folder such as `tests/fixtures`, `testdata` or `test-cases`, which no build installs from, is not the project's own. It is named in a note and not counted. Tools that look for poisoned packages keep such files to test themselves with.
- **`--no-logs`** skips the logs. CONFIRMED for packages does not need them; traces and build-step labels do. GitHub deletes logs by age, so once it has said eight times that it no longer holds a log, the older ones are not asked for.
- **`--forks`** also scans copies of other people's projects, which are left out otherwise.
- **Exit status** is 1 when any project is CONFIRMED, LISTED or POSSIBLE, and 2 when the scan could not run or one project could not be read. The report names any project it could not read.

## Remove the guessing

Three things turn "possible" and "unknown" into an answer. Each is optional.

### Let builds say what they installed

A project without a lockfile leaves no record of the versions a build installed, and neither does `npm install -g some-tool`. One line in the workflow, after the install, makes the build print them:

```yaml
      - run: npm ci
      - run: npm ls --all || true     # pnpm: pnpm ls --depth Infinity    Yarn 1: yarn list
```

For packages installed for the whole machine, `npm ls -g`. The scan reads these lists from the logs of the builds that ran during an attack:

- A list that names the poisoned version makes the project CONFIRMED, with or without a lockfile.
- A full list that does not name it rules that build out. When every build that could have fetched the poisoned version printed such a list, and the records go back past the attack, the project is CLEAR.

Only the tree that the commands above draw is read, not `--json` or `--parseable`. A list of the top level alone (`npm ls` without `--all`) can confirm, and cannot rule out. The list must come after the install, in the same job.

### Work out what a project without a lockfile would have installed

```
./mad-act check --rebuild-tree path/to/projects
./mad-act scan --rebuild-tree your-org
```

The npm registry records when every version was published, and keeps that for versions it later removed. With `--rebuild-tree` the tool follows the rules of a `package.json` that has no lockfile the way npm would have at the end of the attack: the newest version each rule accepted then, and from it the rules of the packages below.

- A package below that asks for the poisoned one with a rule that accepts the poisoned version makes the project POSSIBLE where it was UNKNOWN, and names the way in.
- A tree with no way to the poisoned version makes the project CLEAR, with a note that this is a calculation and not a record.
- A tree that cannot be followed to its end (a package the registry does not know, one fetched from git, a removed version) changes nothing, and the report says what stopped it.

This sends the names of the project's packages to the registry, which is why it is not done unless asked. `--registry-url` asks a mirror. What the registry says is kept for a day in your cache folder. npm can settle two rules for one package on an older version than the newest, so the calculation errs towards POSSIBLE.

### Keep a record that outlives GitHub's

```
./mad-act scan --state ~/.mad-act your-org
```

GitHub deletes builds and logs after 90 days unless the organisation chose another period, and an attack can come to light later than that. With `--state` every scan writes down the builds it has not seen before, as one line of JSON each under `builds/` in that folder: the time, the commit, the jobs with how each step ended and the names of the secrets they were handed, the commit each build step ran, and the list of installed packages when the build printed one. Run on a schedule, it holds every build from then on.

A later scan reads from this record the builds that GitHub no longer lists, and says so in the report. That is enough to confirm that a build installed a poisoned version, that it ran a hijacked build step by a moved label, or that its list of installed packages names the version. The logs themselves are not kept, so traces of malware cannot be searched for in them later.

The first scan with `--state` reads every build GitHub still holds, one request for each build and one for each of its logs. `--record-requests` (default 1500) is the most a single scan spends on this; a scan that runs out says so and the next one carries on.

## After the incident

### How to replace a secret

"Replace `NPM_TOKEN`" is four steps, and the order matters: cancel the old value where it was issued, make a new one, store the new one in GitHub, and look for use of the old one. Cancel first: whoever copied the old value can use it until then.

```
./mad-act guide NPM_TOKEN
```

```
Cancel the old value where it was issued, make a new one, store the new one in GitHub under the
same name, and look for use of the old one. Cancel first: whoever copied the old value can use
it until then, and a build that stops in the meantime costs less. What each secret is for is a
guess from its name.

NPM_TOKEN: npm access token
  1. Cancel: On npmjs.com click your picture, Access Tokens, and delete the token ("npm token
     list", then "npm token revoke ID").
  2. New: Generate New Token, on the same page: a granular token that can publish only the
     packages this project publishes, with an expiry date.
  3. Store: The new value goes into GitHub under the same name: the project's Settings, Secrets
     and variables, Actions, or "gh secret set NPM_TOKEN --repo OWNER/PROJECT", which asks for
     the value. A secret of an environment is in that environment's settings (add "--env
     ENVIRONMENT"). An organisation secret is in the organisation's settings: change it there,
     because the command would also set afresh which projects may use it.
  4. Look: The versions of every package the token could publish ("npm view PACKAGE time"). A
     version you did not publish means the attack is spreading under your name: report it to npm
     and warn the people who use the package.
  Better: With trusted publishing a GitHub workflow publishes without any stored token.
  Source: https://docs.npmjs.com/revoking-access-tokens
```

The tool sees the name of a secret and never its value, so which guide a secret gets is a guess from its name, like the order of the list. There are 23 guides. Eleven are for one provider: AWS, Google Cloud, Azure, Cloudflare, HashiCorp Vault, npm, PyPI, Docker Hub, GitHub, Stripe and Slack. Ten are general, one for each kind of secret the list knows, such as a database password, a signing key or an SSH key. Two are for a name the tool cannot read and for a job that is handed every secret. `mad-act guide` without a name lists them.

The same guides are in three more places:

- `--guides` adds them to the end of the report of `check`, `feed` or `scan`, once for each kind of secret and not once for each secret.
- Every task of `mad-act tasks` holds the guides for that project's secrets, with the exact command that stores each new value (`gh secret set NPM_TOKEN --repo your-org/checkout-api`).
- `--json` gives each secret its guide under `how_to_replace`.

What the guides are not:

- **The tool replaces nothing.** It has no access to the services that issued the secrets, and is not meant to.
- **They are a start, not the provider's manual.** A guide for one provider names that provider's own page as its source. The pages were read on 2026-11-29; menus move.
- **For an organisation secret the guide sends you to the settings page**, not to `gh secret set --org`. That command also sets which projects may use the secret, to the private ones unless told otherwise, so it can take a secret away from projects that have it now.

### Time to safe

Under the list of secrets, the scan says how long the response took: from the attack being made public to the last secret in reach being replaced, or how long it has been so far.

```
Time to safe: not there yet. 3 of the 5 secrets are not replaced, 39 days after the attack was
  made public on 2026-01-12 at 12:40 UTC. 1 secret is not counted, because GitHub gave no date
  for it.
```

The clock starts at `reported` in the incident file, which is when the attack was made public. Without it, it starts when the attack ended. A secret counts as replaced when GitHub shows it as changed after the last build that ran the poisoned code.

### A task for each project

```
./mad-act tasks your-org            # prints the tasks
./mad-act tasks --open your-org     # opens them as issues
```

`mad-act tasks` scans, and writes a task for every project that is CONFIRMED, LISTED or POSSIBLE: what was found, with links to the builds, and a checklist. A secret that GitHub shows as replaced is ticked, and so is a file that no longer names the poisoned code. This is a task from the tests, shortened:

```
**CONFIRMED: a build ran the poisoned code.** Incident `2026-fast-cache`: fast-cache 6.0.0 poisoned

## To do

- [x] Replace `AWS_DEPLOY_KEY` (cloud account): replaced on 2026-01-14
- [ ] Replace `NPM_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2025-11-02
- [ ] Replace `STRIPE_API_KEY` (payments): NOT REPLACED, last changed 2025-06-01 (organisation secret)
- [x] Move off the poisoned code: no file names it now (`package-lock.json` named fast-cache 6.0.0, first in commit 1771a43)
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## How to replace the secrets

**`NPM_TOKEN`: npm access token**

1. Cancel: On npmjs.com click your picture, Access Tokens, and delete the token (`npm token list`, then `npm token revoke ID`).
2. New: Generate New Token, on the same page: a granular token that can publish only the packages this project publishes, with an expiry date.
3. Store: `gh secret set NPM_TOKEN --repo acme/checkout-api` asks for the new value and stores it; so does the secret's page under Settings, Secrets and variables, Actions.
4. Look: The versions of every package the token could publish (`npm view PACKAGE time`). A version you did not publish means the attack is spreading under your name: report it to npm and warn the people who use the package.
```

With `--open`, each task is opened as an issue in its own project. **This is the only thing the tool ever writes to GitHub**, and only with `--open`. The token then needs read and write access to Issues as well. A later run finds the issue again by a hidden first line, and brings its text and ticks up to date. It opens no second issue for the same incident, changes nothing when nothing changed, and never closes one.

### The report on an incident

```
./mad-act report --incident incidents/2026-03-axios.yaml --out axios-report.md your-org
```

`mad-act report` scans, and writes one report in Markdown for each incident that reached a project, for the people who were not part of the response: a summary, the time to safe, a timeline (the attack, each build that ran it, each secret replaced), every project that was reached with what was found and what is done, the open items, the projects that could not be settled, what the report does not cover, and how it was made. [testdata/expected-incident-report.md](testdata/expected-incident-report.md) is the report on the made-up incident of the tests, and [planted/results/incident-report.md](planted/results/incident-report.md) the one on the planted attack that was played out on GitHub.

### The dashboard

```
./mad-act dashboard --out dashboard.html your-org
```

`mad-act dashboard` scans, and writes one page of HTML that shows where the response stands. This is the top of the page for the planted organisation of the tests, with the first project opened:

![The dashboard for the planted organisation: four numbers at the top, then the first open incident with its progress bar and the projects it reached](docs/dashboard.png)

What is on it:

- **Four numbers at the top**: the open incidents, the projects that were reached, the secrets replaced out of the ones in reach, and the items still open.
- **Each open incident**: what was poisoned and when, the time to safe, a bar for the secrets replaced, and every project it reached. A project opens to show what was found, with links to the builds, the jobs that ran the poisoned code, its checklist, and what would keep the next attack out.
- **The secrets in reach of each incident**, most powerful first, each marked replaced, not replaced, not stored now or needs no replacing, and under them the guide for replacing each kind.
- **The incidents with nothing left that the tool can check**, the projects that could not be settled, the incidents that reached nothing, and what the page does not cover.

An incident is open while a secret in reach is not replaced or a file still names the poisoned code. Those are the things the tool can see. Whether an old value was cancelled where it was issued it cannot see, and the page says so.

The page is one file. It loads nothing from the network and runs no script, so it can be opened from disk, mailed, or put on a web server as it is. It is a picture of one scan and does not change by itself. To keep it up to date, run the command on a schedule:

```
# every hour
0 * * * *  cd /srv/mad-act && ./mad-act dashboard --state state --out /var/www/internal/mad-act.html your-org
```

**The page names your projects and the secrets that were in reach**, though never the value of a secret. Put it only where the people who can read it may know that.

The whole page for the planted organisation is [testdata/expected-dashboard.html](testdata/expected-dashboard.html).

## The public checker

The public checker is online at https://mad-act-checker.onrender.com/, since 2026-11-29. It checks public projects only. It runs on a free host: when nobody has used it for 15 minutes the first page takes about a minute to appear, one visitor may start five checks an hour, and a project over 50 MB is not checked there. [Hosting the checker](#hosting-the-checker) says how it is set up.

`mad-act serve` runs the same page on your own computer, with wider limits:

```
./mad-act serve
```

```
The checker is at http://127.0.0.1:8321/ and knows 11 incidents. Stop it with Ctrl-C.
```

`mad-act serve` puts the tool behind a web page. Open the address in a browser, enter a public project on GitHub as `owner/project` (or paste the address of its page), and the page checks it the way `mad-act scan owner/project` would, against every attack the tool knows. A small project takes under a minute. This is the answer for one of the planted test projects:

![The checker's answer for a planted test project: CONFIRMED, a build of this project ran poisoned code, with the builds, the jobs and what the owners have to do](docs/checker.png)

The answer is one of the five verdicts below, with what was found, links to the builds, the jobs that ran the poisoned code and the secret names their workflow files hand them, what the owners should do, and what would keep the next attack out. Attacks that could not be settled are listed with the reason, which is nearly always a missing lockfile.

It is written to be safe to show to strangers, which is what the page on the internet does:

- **Public projects only.** A project that is not public is answered word for word like one that does not exist, even when your token can see it.
- **Nothing that only an owner may read.** GitHub is never asked for the names or dates of a project's stored secrets. The secret names in an answer are the ones written in the project's public workflow files.
- **What a visitor types is only ever a name.** It has to look like `owner/project`; anything else is refused before GitHub or git hears of it.
- **Every check has limits.** Two projects are checked at once and twenty more may wait. A check is stopped after 10 minutes. A project that GitHub gives as larger than 500 MB is not checked. The copy of a project is deleted when its check ends.
- **One visitor cannot use it all up.** With `--per-visitor 5`, one visitor may start five checks an hour; the sixth is answered with how long to wait. Opening a page, or asking for a project whose answer is still kept, starts no check and is not counted.
- **An answer is kept for 15 minutes**, in memory, so asking again does not check again. Opening the page of a project never starts a check; only the form does.
- **The pages run no script and load nothing**, and tell the browser so.

`--addr`, `--max-size`, `--timeout`, `--checks`, `--keep` and `--per-visitor` change the address and the limits; `mad-act serve --help` lists them.

**Give it a token.** Without one, GitHub allows 60 requests an hour, which is one or two checks, and build logs are not read. Any token in `GH_TOKEN` raises the limit to 5,000 requests an hour. The best one to give it is a token that may read no private project at all: the checker has no use for more.

By default the page can only be reached from your own computer. With `--addr 0.0.0.0:8321` other computers can reach it, and every check they ask for is made with your allowance of requests to GitHub. Give `--per-visitor` whenever strangers can reach it.

**What it keeps about a visitor.** To count a visitor's checks, the address a check was asked from is remembered for an hour, in memory. It is never written down. The log names the projects that were checked and how each check ended, and once a minute it gives the counts, such as:

```
mad-act: 09:53:16 3 checks since the start: 2 answered, 1 not, 0 waiting or under way; visitors turned away once at the limit for one visitor and 0 times for want of room
```

The log holds no address.

### Hosting the checker

The repository holds what a host needs: a [Dockerfile](Dockerfile) that builds the checker with git into a container, and [render.yaml](render.yaml), which hosts that container on the free plan of [Render](https://render.com). The checker at https://mad-act-checker.onrender.com/ is hosted this way.

```
docker build -t mad-act-checker .
docker run --rm -p 8321:8321 -e MAD_ACT_GITHUB_TOKEN mad-act-checker
```

The container sets the limits for strangers and for a small machine: five checks an hour for one visitor, one check at a time, no project over 50 MB, and no check longer than five minutes. It runs as a user that owns nothing but its own folder, listens on the port the host names in `PORT` (8321 when none is named; `render.yaml` names 10000, the port Render sends visitors to), and takes further options of `mad-act serve` from `MAD_ACT_SERVE_FLAGS`. What is written there wins: for your own use, `-e MAD_ACT_SERVE_FLAGS="--per-visitor 0"` takes the limit for one visitor away.

**Behind a proxy, name the header with the visitor's address.** A host such as Render stands between the visitors and the checker, so every request seems to come from the host. Unless the checker is told where the host writes the visitor's own address, all visitors together share one visitor's five checks. `--visitor-header CF-Connecting-IP` tells it, and `render.yaml` sets that. Name a header only when nobody can reach the checker except through the proxy: a visitor who reaches it directly can write anything in the header. If a request comes without the header, the log says so once, and the checker counts by the address of the connection until it comes.

To put one of your own on Render:

1. Make a token for it. GitHub counts requests for each account and not for each token, so a token of your own account spends the allowance your own scans use. A second, free account that exists only for the checker keeps the two apart. Give the token no access to any private project.
2. In Render, choose New, then Blueprint, and pick this repository. Render reads `render.yaml` and asks for `MAD_ACT_GITHUB_TOKEN`: paste the token there. It is stored by Render and never in the repository.
3. Open the address Render gives the service and check a project. Then read the service's log: it must not say that a request came without an address in the header.

What the free plan means for visitors, by Render's own description: the service is stopped after 15 minutes without a visitor and takes about a minute to start for the next one, it has a tenth of a processor and 512 MB of memory, and Render may suspend a free service that sends an unusual amount of traffic.

It was tried here in a container held to that size, with a real token. Three public projects were answered: a small one in about 1 minute (33 requests to GitHub), a middle-sized one in 2 minutes (52 requests), and one with many builds in 4 and a half minutes (471 requests). A project of 76 MB was stopped at the five minutes. Memory stayed under 140 MB. So the free plan is enough to show the checker, and slow: on the computer this was written on, the small project takes 10 seconds. On Render itself, on the day the checker went online, a small test project was answered in 3 seconds. The limits can be raised there through `MAD_ACT_SERVE_FLAGS`, for example `--max-size 500 --timeout 10m --checks 2`.

A project with many builds can cost hundreds of requests to GitHub, and a token has 5,000 an hour. When they are used up, the page says until when GitHub will not answer, and checks again after that.

## Verdicts

| Verdict | Meaning |
|---|---|
| CONFIRMED | A build record shows the poisoned code reached a build: a build installed the poisoned version, or listed it among its installed packages, or ran the hijacked build step, or left a trace of the malware in its log. Only `mad-act scan` can say this. Whether its install script ran is said for each job. |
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

## Fire drill: what if a package were poisoned today?

Every other command asks about an attack that happened. `mad-act drill` asks about one that has not: pick a package, pretend it is poisoned today, and see what it would reach.

```
GH_TOKEN=$(gh auth token) ./mad-act drill left-pad acme
```

The first word after `drill` is the package, the rest is whose projects to read: an organisation or user, or single projects as `acme/checkout-api`. Nothing in a drill is about a real attack, and the report says so in its first lines.

For every project the drill reads the files as the main branch has them now, and answers four questions:

1. **Does the project install the package, and how does it come in?** A lockfile names it, or a `package.json` without a lockfile asks for it, or a build command fetches it by name (`npx`, `npm install -g`). The way in decides how fast a bad release would arrive: a build that keeps to a lockfile gets a new version only after someone updates the lockfile, and the other two get the newest version at the next build.
2. **Which build jobs would run it?** The jobs of the GitHub Actions workflows that install from that file, each with the secrets it holds, what its built-in token may do, and whether install scripts are off. A job that installs nothing is not listed, whatever it holds.
3. **How often do those jobs really run?** For the projects with such a job, the drill reads the builds of the last 14 days and counts the ones in which the job ran an install of the package, with a link to the last. Each build is read with the files of its own commit. A job that did not run in that time is still listed.
4. **Which secrets would be in reach?** All of them together, the most powerful first, with where GitHub stores each one: in the project, in the organisation (so other projects share it) or in a deployment environment.

Under each project it also says what would make the exposure smaller: commit a lockfile, make installs wait a few days, switch install scripts off, keep secrets out of jobs that install packages.

This report is from the tests, so every name in it is made up. The drill pretends `fast-cache` is poisoned, in an organisation of 14 projects:

```
Fire drill: what if fast-cache were poisoned today?
  This is an exercise. It is not about a real attack on fast-cache, and nothing below says that
  a project was hit.
  Pretended: every version of fast-cache is poisoned, the one a project has now and the next one
  it takes, and the malware steals the secrets of the machine that installs it.

Read 14 projects of acme on GitHub, each as its main branch is now, and 7 builds of the last 14
  days from the 7 with a build job that would install it, in 31 requests to GitHub.
  Left out: 1 copy of other people's projects (--forks includes them), 1 project with no
    commits.

  7 projects have a build job that would install it, with 10 secrets in reach.
    A release that came out today would be installed at the next build of 2 of them, and would
    wait for a lockfile to be updated in the other 5.
  2 projects use it where the tool found no build job that installs it.
  1 project does not record enough to say, 4 projects are clear.

------------------------------------------------------------------------
EXPOSED   checkout-api
          package-lock.json names fast-cache 5.2.0 (at node_modules/fast-cache); an install from
            it gets that version, and a newer one only once the lockfile is updated
          Builds of the last 14 days: 2 read, 2 ran an install of it, the last on 2026-01-12 at
            15:01 UTC
            https://github.example/acme/checkout-api/actions/runs/1003
          Build jobs that would run it:
            ci.yml, job test (installs packages; in every one of those builds)
              install scripts: not switched off
              secrets in reach: none named in the workflow
              built-in token: read only
            ci.yml, job deploy (installs packages; in every one of those builds)
              install scripts: not switched off
              secrets in reach: AWS_DEPLOY_KEY, NPM_TOKEN, STRIPE_API_KEY
              built-in token: could change code, publish packages
          To make this smaller:
            - Make installs wait a few days before taking a new version: min-release-age in
              .npmrc.
            - Switch install scripts off: ignore-scripts=true in .npmrc. Most malware of this
              kind starts from one.
            - Keep secrets out of jobs that install packages: job deploy holds 3.
```

and, after the other six projects:

```
Secrets that would be in reach, most powerful first:
   1. AWS_DEPLOY_KEY     cloud account                 checkout-api
   2. NPM_TOKEN          publishes packages or images  checkout-api
   3. PUSH_KEY           can change code               mobile-backend (GitHub has no secret of
                                                       this name for the project now)
   4. REGISTRY_PASSWORD  publishes packages or images  tools-image (organisation secret)
   5. DATABASE_URL       database                      admin-portal
   6. STRIPE_API_KEY     payments                      checkout-api (organisation secret)
   7. API_KEY            not recognised                near-miss
   8. SLACK_WEBHOOK      chat or notification          admin-portal
  The order is a guess from each name; the tool cannot see what a secret gives access to.
In reach only of malware in the package's own code, because the jobs that hold them install with
  install scripts off: VAULT_TOKEN in locked-down (GitHub has no secret of this name for the
  project now), WAREHOUSE_PASSWORD in data-pipeline.
```

The full report is in [testdata/expected-drill-report.txt](testdata/expected-drill-report.txt).

The four words in the left column:

| Word | Meaning |
|---|---|
| EXPOSED | A build job would install the package. Its secrets are on the list. |
| USES IT | The files name the package or ask for it, and the tool found no build job on GitHub Actions that installs it. No build secrets are listed. It would still run on the computer of whoever installs the project. |
| UNKNOWN | The files do not record enough to say: a `package.json` without a lockfile does not name the packages its packages bring in. |
| CLEAR | The files rule it out. |

Things to know:

- **It only reads.** Every request to GitHub is a read, the same kind `mad-act scan` sends: the list of projects, their commits, the builds and jobs of the last days, and the names of the stored secrets. It opens no issue, changes no file and no setting, never sees the value of a secret, and reads no build log. On your computer it writes the projects' commits into the cache folder that `scan` uses, and nothing else. The tests fail if a drill sends anything but a read.
- **`left-pad` or `left-pad@1.3.0`.** With only a name, every version counts: the one a project has now, and the next one it takes. With versions (`left-pad@1.3.0`, or `left-pad@1.3.0,1.3.1`), only those count, and a project whose lockfile names another version is CLEAR.
- **`--folder ~/code`** drills the projects in a folder on your computer and not on GitHub. It needs no token and sends nothing anywhere. It reads the files only, so it lists the jobs and the names of their secrets, without builds and without where the secrets are stored.
- **`--days 30`** reads the builds of the last 30 days, and `--days 0` reads none. At most the newest 50 builds of a project are read, at one request each, and the report says when a project has more.
- **The token** is the one `scan` uses, with the same read-only access. Without one, only public projects are read, without the stored secrets, and GitHub allows 60 requests an hour.
- **Install scripts that are off** do not take a job off the list. The pretended malware may sit in the package's own code, where that setting does not help, so the secrets of such jobs are listed apart, with the reason.
- **`--json`** prints the same as JSON, and `--all` also names the clear projects.
- **Exit status** is 0 when the drill ran, whatever it found, and 2 when it could not run or a project could not be read. A drill finds no attack, so it has nothing to fail a scheduled job with.

What a drill does not cover: branches and pull requests (the files are the main branch's), builds on systems other than GitHub Actions, developer laptops, workflows kept in another repository, and what a project without a lockfile gets through the packages it asks for.

### Which package would expose the most?

A drill answers for the package it is given. `--rank` asks the question the other way round: of all the packages these projects use, which would do the most damage if it were the one that got poisoned?

```
GH_TOKEN=$(gh auth token) ./mad-act drill --rank acme
```

No package is named. The tool lists every npm package the files of the projects name: the ones in a lockfile, the ones a `package.json` asks for, and the ones a build command fetches by name. It then runs the drill for each of them, one at a time, and puts them in order of what each would expose:

1. **More secrets of the most powerful kind first**: cloud accounts, keys that publish packages or change code, signing and deployment keys. Where two packages reach as many of those, the one that reaches more of the next kind down (customer data and money) comes first, and so on down to chat webhooks. The kind of a secret is a guess from its name, the same guess that orders the to-do list of a scan.
2. **Then more projects** with a build job that would install the package.
3. **Then more build jobs.**

For example: a package that only `checkout-api` installs, in the job that holds the AWS key and the npm token, comes before a package that thirty projects install in jobs that hold a Slack webhook each.

This is the ranking of the same made-up organisation of 14 projects as above. The first two of its four places:

```
Fire drill: which packages would expose the most if one were poisoned today?
  This is an exercise. It is not about a real attack, and nothing below says that a package is
  poisoned or that a project was hit.
  Pretended, for one package at a time: every version of it is poisoned, the one a project has
  now and the next one it takes, and the malware steals the secrets of the machine that installs
  it.

Read 14 projects of acme on GitHub, each as its main branch is now, in 17 requests to GitHub.
  Builds were not read.
  Left out: 1 copy of other people's projects (--forks includes them), 1 project with no
    commits.

  The files name 5 npm packages. A build job would install 4 of them, each in a job that holds a
    secret.
  The order: more secrets of the most powerful kind first, then more of each kind below it, then
    more projects, then more build jobs. The kind of a secret is a guess from its name.

------------------------------------------------------------------------
  1.  fast-cache
      7 projects, 8 build jobs, 10 secrets in reach
      Projects: checkout-api (2 jobs), locked-down, mobile-backend, tools-image, admin-portal,
        data-pipeline, near-miss
      Secrets: AWS_DEPLOY_KEY (cloud account), NPM_TOKEN (publishes packages or images),
        PUSH_KEY (can change code), REGISTRY_PASSWORD (publishes packages or images),
        VAULT_TOKEN (secret store), DATABASE_URL (database) and 4 more
      A release that came out today would be installed at the next build of mobile-backend and
        tools-image, and would wait for a lockfile to be updated in the other 5.
      In full: mad-act drill fast-cache acme

  2.  web-kit
      3 projects, 4 build jobs, 5 secrets in reach
      Projects: checkout-api (2 jobs), mobile-backend, data-pipeline
      Secrets: AWS_DEPLOY_KEY (cloud account), NPM_TOKEN (publishes packages or images),
        PUSH_KEY (can change code), STRIPE_API_KEY (payments), WAREHOUSE_PASSWORD (database)
      A release that came out today would be installed at the next build of mobile-backend, and
        would wait for a lockfile to be updated in the other 2.
      In full: mad-act drill web-kit acme
```

The full report is in [testdata/expected-rank-report.txt](testdata/expected-rank-report.txt).

Things to know:

- **It is the same drill.** A place in the ranking names the projects, build jobs and secrets that `mad-act drill` of that package names; a test runs both and fails when they differ. The last line of each place is the command that drills the package in full, with the builds of the last days.
- **Packages that would expose the same share a place.** A lockfile names hundreds of packages, and the same build jobs install all of them. A drill cannot tell those apart, so they take one place together, which then reads, with made-up numbers, "37 packages, each: 10 projects, 14 build jobs, 6 secrets in reach". The ones a `package.json` or a build command asks for by name come first, because those are the ones somebody chose.
- **It only reads, and reads less than a drill of one package.** The files of the main branch, and where the secrets are stored: two or three requests for a project with a job that installs packages, and none for the others. It reads no builds, so `--days` and `--as-of` do not go with it.
- **`--top 20`** prints the first 20 places; without it 10 are printed, and `--top 0` prints them all. **`--all`** names every package, project and secret of a place, where long lists are otherwise cut after six. **`--json`** always holds every place in full.
- **`--folder ~/code`** ranks the projects in a folder on your computer, without a token and without the network.
- **What is not in the ranking** is listed under it: the packages that the files name where no build job installs them, and the projects whose files do not name every package, where a package may be installed without the ranking knowing.

What the ranking does not say: how likely a package is to be poisoned. It orders by what would be in reach, so a package kept by one tired volunteer is not ranked above a well-kept one. It does not count the built-in token of a job, which a drill of one package shows. It counts a job with install scripts off like any other. And it leaves out a project's own packages, which come from its folders and not from the registry.

## Trap keys: notice a theft nobody has reported

Everything above starts from an attack that someone has already found and reported. A trap key works without that. It is a fake secret that sits in your builds beside the real ones. Nothing in a build has a reason to use it, so if it is ever used, something read that build's secrets, whether or not anyone knows the attack yet.

A trap key here is a made-up address with a made-up password in it, such as

```
https://ci:5f2b…@traps.acme.example/hooks/deploy
```

It opens nothing. The address is a small listener that you run yourself, which turns every request away and writes down the ones that carry such a password. The tool makes the password from random bytes. It never creates an account, a user or a key at a cloud or at any other service, and the key is not shaped like one of theirs, so it cannot give anybody access to anything.

There are four parts:

```
./mad-act trap listen --hits hits.jsonl                                   # 1. run the listener
GH_TOKEN=$(gh auth token) ./mad-act trap new --listener https://traps.acme.example acme   # 2. make the keys
./mad-act trap value acme/checkout-api | gh secret set DEPLOY_WEBHOOK_URL --repo acme/checkout-api   # 3. put each one in its builds
GH_TOKEN=$(gh auth token) ./mad-act trap check --hits hits.jsonl          # 4. ask whether one was used
```

1. **The listener** (`trap listen`) answers every request with `401 Unauthorized`, the same answer whatever was sent. For a request that carries a password shaped like a trap key's it writes down the time, the address it came from, the path and the user agent. It keeps the SHA-256 of the password and not the password, never reads a request body, and holds no list of keys or projects. It listens on your own computer unless told otherwise; the keys need an address that starts with `https://`, so on a server it goes behind a proxy or a host that speaks HTTPS for it.
2. **Making the keys** (`trap new`) reads the workflow files of each project as the main branch has them now, and makes one key for every project with a build. It then prints what is left to do. It stores nothing and changes nothing on GitHub.
3. **Putting a key in the builds** is yours to do, in two steps the plan spells out for each project: one command that stores the key as a secret, and two lines at the top of each workflow file that hand it to every job. `trap value` is the only command that shows a key, and in that command the value goes straight into `gh secret set`, so it never appears on the screen.
4. **Checking** (`trap check`) reads the projects again and the listener's record, and gives each key one of four words.

| Word | Meaning |
|---|---|
| USED | A request that carried the key reached the listener. The report lists the requests, the jobs that hold the key and the other secrets of those jobs, which went with it. |
| NOT ARMED | No build holds the key: GitHub stores no secret of that name, or no workflow file hands it to a job. It cannot be stolen, so it tells nothing. |
| UNKNOWN | The workflow files hand the key to a job, and GitHub was not asked whether the secret is stored (no token), or the project could not be read. |
| ARMED | The secret is stored and a build job is handed it. |

This is what the plan looks like. Every name is made up, and the projects are the ones of the tests:

```
Two steps put a key in the builds of its project:
  1. Store it as the secret DEPLOY_WEBHOOK_URL, with the command given for the project. The
     value goes from one command into the other and is not shown.
  2. Hand it to every build. At the top level of each workflow file named for the project,
     beside "on:" and "jobs:", add these two lines, or the second one to the "env:" block that
     is there:
       env:
         DEPLOY_WEBHOOK_URL: ${{ secrets.DEPLOY_WEBHOOK_URL }}

MADE      acme/checkout-api
          1. mad-act trap value acme/checkout-api | gh secret set DEPLOY_WEBHOOK_URL --repo acme/checkout-api
          2. The workflow files:
             - .github/workflows/ci.yml (jobs test and deploy install packages)

NO BUILD  1 project has no GitHub Actions workflow with a job of its own, so there is no build
          to put a key in: acme/docs-site.
```

And this is a check after somebody used a key:

```
  1 key was USED: a request that carried it reached the listener.
  1 key is not in a build, and cannot tell anything.

------------------------------------------------------------------------
USED      acme/checkout-api, DEPLOY_WEBHOOK_URL
          1 request carried this key, on 2026-01-12 at 09:53 UTC:
            2026-01-12 at 09:53 UTC GET /hooks/deploy from 203.0.113.9 (curl/8.5.0)
          Something read the secrets of a build of this project and tried this one. The key is
            handed to: ci.yml, job test; ci.yml, job deploy; ci.yml, job notify.
          Those jobs also hold, most powerful first: AWS_DEPLOY_KEY (cloud account), NPM_TOKEN
            (publishes packages or images), STRIPE_API_KEY (payments), SLACK_WEBHOOK (chat or
            notification). Whoever took the key took those too.
          What to do:
            - Replace those secrets, in that order. How: mad-act guide AWS_DEPLOY_KEY NPM_TOKEN
              STRIPE_API_KEY SLACK_WEBHOOK
            - Find what read them: the builds of the project before 2026-01-12 at 09:53 UTC, and
              what they installed and ran. "mad-act scan acme/checkout-api" checks them against
              the attacks that are known.
            - Then give the project a new key: mad-act trap new --replace acme/checkout-api
          It is a false alarm only if someone who was shown the key used it: "mad-act trap
            value" prints it, and the folder the keys are kept in holds it.

NOT ARMED acme/admin-portal, DEPLOY_WEBHOOK_URL
          No build job is handed it: no workflow file on the main branch names
            secrets.DEPLOY_WEBHOOK_URL
          GitHub holds no secret named DEPLOY_WEBHOOK_URL for the project, so the builds get an
            empty value
```

Things to know:

- **It only reads GitHub.** `trap new` and `trap check` send the same kind of read-only requests as `scan`, with the same token: the projects, their files, and the names of the stored secrets. They never see the value of a secret. Without a token only public projects are read, and whether a secret is stored is not known. The tests fail if either command sends anything but a read.
- **It will not overwrite a real secret.** Where a workflow file already names a secret of the trap's name, or GitHub already stores one, no key is made for that project, and `--name` chooses another name. Without a token the tool cannot ask GitHub, and the plan says so beside the project.
- **The name** is `DEPLOY_WEBHOOK_URL` unless `--name` gives another. A name that build tools read by themselves is refused (`DATABASE_URL`, `NPM_TOKEN`, anything that starts with `AWS_` or `GITHUB_`, and the like): an honest build would use the key, and every build would look robbed.
- **The keys are kept on your computer**, in a folder only you can read (`--state` names another). Whoever reads a key can use it, and a used key looks like a robbed build. No report shows one.
- **`scan` and `drill` do not know a trap key from a real secret.** They list it among the secrets of its jobs, with the least powerful ones. After a real incident that reached such a job, replace the trap key too.
- **`--replace`** gives a project a new key and retires the old one. A request with a retired key still counts.
- **The record** is read from a file (`--hits`), or from the listener itself: start the listener with a reading password of 24 characters or more in `MAD_ACT_TRAP_READ_TOKEN`, and give `trap check` the same password the same way. The listener keeps the first 20 requests with one key and requests for at most 5,000 different passwords, so that nobody can fill its disk, and the check says when that limit was reached.
- **Exit status of `trap check`** is 1 when a key was used, 0 when none was, and 2 when the record or a project could not be read or the record had no room left, so a check that failed never looks like a clean one. On a schedule that makes it an alarm.

What a trap key does not tell:

- **A thief who never tries it.** The key is an address, and it tells only when somebody, or a thief's tool, sends a request to it. Malware that takes the npm and GitHub tokens of a build and leaves the rest springs no trap. Some tools do try what they find: the first Shai-Hulud worm ran the secret scanner TruffleHog on the machines it reached and validated what it collected ([Wiz](https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack)), and TruffleHog tests an address that carries a password by requesting it ([its source](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/uri/uri.go)). Whether the next thief does is not known.
- **Which build was robbed.** A request names the project and the moment the key was tried, which can be long after it was taken.
- **Why a cloud key was not used as the trap.** A fake cloud key that tells when it is used has to be a real key of a real account, which this tool will not create. An address needs no account behind it.
- Builds whose workflow files differ from the main branch's, pull requests from copies of a project (GitHub hands those no secrets), reusable workflows, developer laptops, and build systems other than GitHub Actions.

## Was a stolen key used?

The scan says which secrets a robbed build held. `mad-act keyuse` answers the next question from the audit logs: did somebody else use them? You export the logs to files yourself; the command reads the files and asks no service for anything.

```
mad-act keyuse --since 2026-01-12T09:35:00Z --until 2026-01-12T18:00:00Z \
    --keys exposed-keys.json \
    --log aws=cloudtrail.json --log github=audit-log.json \
    --covers aws=2025-12-29T00:00:00Z/2026-01-12T18:00:00Z \
    --covers github=2025-12-29T00:00:00Z/2026-01-12T18:00:00Z
```

- `--since` is when the incident began, and `--until` the end of the time to check: when the keys were replaced, or when the logs were exported. A day (`2026-01-12`) or a moment.
- `--log SOURCE=FILE` is an exported log of `github` (the audit log of an organisation), `aws` (CloudTrail), `gcp` (Cloud audit logs) or `azure` (the activity log), in JSON. Export a week or two from before the incident as well: a use is compared with what the key did before.
- `--keys FILE` lists the exposed keys by their names, never by their values:

  ```json
  [
    {"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE"},
    {"name": "AZURE_CREDENTIALS", "source": "azure", "account": "3f2a1b0c-0000-4000-8000-0000000000aa"}
  ]
  ```

  `name` is what you call the key, `source` the log that shows its use, and `key_id` what that log names it by: the ID of an AWS access key, the name of a Google service account key, or `sha256:` and the SHA-256 of a token. `account` is the account the key signs in as, for a log that names no key, as Azure's does not.
- `--covers SOURCE=FROM/TO` says that the logs of a source hold everything from one moment to another, as an export that was asked for by time does. Without it a log covers only the time from its first entry to its last.
- `--own ADDRESS` names an address or a range of your own, such as your office; `--json` prints the report as JSON.

The report (a made-up one is in [testdata/keyuse-report/expected-report.txt](testdata/keyuse-report/expected-report.txt)) gives each key one answer:

| Answer | Meaning |
|---|---|
| UNFAMILIAR | After the incident began, the key did something that went through, from an address or by an account it was never used from before. |
| TRIED | The same, and every such action was refused. Whoever tried holds the key. |
| UNKNOWN | The logs cannot say: they do not cover all of the time, an entry could not be read, or there is nothing earlier to compare with. The report names what is missing. |
| FAMILIAR | The key was used, and only as before, and the logs cover all of the time. |
| NOT USED | The logs cover all of the time and show no use of the key. |

Below the keys is a timeline of the actions that stand out, the earliest first, each with the exposed key it was done with, whether it was refused, and whether it is of a kind that carries an attack further: a new key, a new member, a code push, a package release.

At the end, under a heading of its own, are the actions of those four kinds that do not stand out: done since the incident began by an account and from an address the logs show before, or with nothing earlier in the logs to compare with. A build does such things every day, and so does malware on a build machine, so they are listed for you to look through and are not counted as suspicious. Each says its kind, why it is not in the timeline, whether it was refused ("tried, and refused") and, with `--keys`, the exposed key it was done with. Each also says whether the logs show the same operation by the same account before the incident. One they do not show is marked "FIRST TIME": a build account that pushes every day and made its first key after the incident is the one to look at first. They change no answer and no exit status.

Last comes what a new key or a new member did afterwards. For each account that an action since the incident began added or made a key for, the report lists what the logs show that account doing from then on, whether it stands out or not, each action with whether it is in the timeline and, with `--keys`, the exposed key it was done with. The account is the one the log names: the person GitHub adds to an organisation, the user or the role AWS names, the service account Google Cloud names by its address. The account is followed and not the key, since no log says which key was made: for an account that was there before, the list is everything it did from then on, and an action with "none of the exposed keys" is the one to look at first. A try that was refused is not followed. This too changes no answer and no exit status.

Things to know:

- **No secret goes in, and none comes out.** A list of keys with any other field, with something that is not the name of a key where a name belongs, or with a name shaped like a secret is refused, and so is a record with a text shaped like a secret or a token: a token or a private key, a value behind `password:` or `AccountKey=`, a long number in hexadecimal that nothing says is a digest, a long run of letters and digits that reads like a key. The message says where and does not repeat it. From an exported log only the fields that hold names, times and addresses are read. The report holds no ID of a key, and in a text taken from a log it leaves out what follows a word that says a secret comes next: `password: ...`, `secretBinary ...`, `apiToken@...`.
- **NOT USED is said only of time the logs cover.** A log that stops at noon, a gap between two files or an entry that could not be read gives UNKNOWN for that source. `--covers` is taken on your word.
- **Exit status** is 1 when a key is UNFAMILIAR or TRIED or the timeline shows suspicious activity, 2 when nothing was found and something is UNKNOWN (the report is printed all the same) or the report could not be made, and 0 when the logs show that nothing was done.
- **Give each log as often as you like.** An entry that is in two exports, or in a log and in a record made of it, is counted once.
- **The four kinds go by the name of the operation,** from a list of 66 names for GitHub, AWS, Google Cloud and Azure. A name has to be on the list whole, in its own log: `iam:CreateAccessKey` is a new key, and `iam:DeleteAccessKey`, `kms:CreateKey` and an operation the list does not have are of no kind. So an empty list at the end does not show that no key was made and no code was pushed.
- **What it does not tell:** a thief who works from your own build machines, or who was there before the time you gave; which key in the logs a secret of a build is (you write the list); and anything about a log it was not given. Of an action in the list at the end it does not tell whether it was your build's or a thief's, or whether that account ever did such a thing before: somebody who knows the builds has to look. Of a new key it does not tell which later actions were done with it, and it cannot follow a member that GitHub added to a project or a team, a service account that Google's log names by its number, or anything Azure made: the first lines of the report say how many such actions name no account. A new version of your package on npm or PyPI is in none of these logs. Azure writes the start of an operation and its outcome as two entries; they are read as one action when both are in the same file, so export the whole time in one file. It has been tried on made-up logs only.

## What it does not check

- **Build records, in `mad-act check`.** From files alone, LISTED and POSSIBLE mean the files allowed the poisoned version, not that a build installed it. `mad-act scan` reads the build records.
- **Builds and logs that GitHub has deleted**, unless the tool kept its own record of them at the time (`scan --state`). Without that, for an attack older than GitHub keeps them, `scan` can say no more than `check`.
- **A build that was run again.** `scan` dates a build by its first run, so a second run during an attack of a build first made before it is missed.
- **What a secret can do.** The order of the to-do list is a guess from each secret's name. A name the tool does not recognise is placed in the middle.
- **Attacks nobody has reported**, and old attacks that OSV holds only as an ordinary advisory, not as a malicious-package record. The well-known ones of that kind are among the built-in incident files.
- **Indirect packages of projects without a lockfile**, unless asked to work them out (`--rebuild-tree`) or a build printed what it installed. Their names are written down nowhere, so the feed cannot be asked about them.
- **Developer laptops**, and build systems other than GitHub Actions.
- **The binary Bun lockfile (`bun.lockb`)** of older versions of Bun. A project that only has that one is reported as UNKNOWN. The text lockfile, `bun.lock`, is read.
- **Which npm version a build used.** npm 12 leaves install scripts off by default ([RedEye](https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026)). The tool does not work out which npm a build ran, so for npm it takes the scripts as run unless a setting or the command switches them off.
- **Which install scripts Bun runs.** Bun runs the install scripts only of the packages on its own list and the ones a project trusts (`trustedDependencies`). The tool does not know Bun's list, so for a Bun project it takes the scripts as run.
- **Yarn and a lockfile that is out of step.** Whether `yarn install` keeps to the lockfile depends on the Yarn version and its settings, so the tool only looks at this for npm, pnpm and Bun.
- **What build commands outside the lockfile bring in**, such as `npx some-tool`. These are listed with `--all`, not followed.
- **Reusable workflows and build steps kept in other repositories.** The tool reads the workflow files in the project only. `scan` names a build that hands over to one as not checked.
- **Who owns each secret.** The report says which project a secret belongs to, not which person. A task is opened in the project, for whoever watches it; nobody is assigned or mentioned.
- **What `mad-act new` leaves out.** It fills in versions, publish times and links. What the malware does, how it starts and when the versions were removed must be added by hand from a report. For a build step it finds the advisory and nothing more: OSV holds no times for one, and does not say which commit is the bad one.
- **A build step used inside another build step.** In the reviewdog attack, five build steps ran the hijacked one inside themselves. The incident file names them, but a workflow that pins one of the five to a commit ID is not flagged.

## Incident files

Each known attack is one YAML file in [incidents/](incidents/), built into the program. Every file names its public sources, and the start times are the publish times recorded by the npm registry. npm does not publish when it removed a version, so most files give no end; the keyv file takes one from the time of GitHub's advisories and says so.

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

To publish a release, add a section for the new version to [CHANGELOG.md](CHANGELOG.md) and push a tag for it, such as `v0.2.0`. The [release workflow](.github/workflows/release.yml) then runs the tests, builds the downloads with `scripts/build-release.sh` and publishes them with that section as the text of the release.

[testdata/org](testdata/README.md) is a planted organisation: 14 made-up projects, each built to produce a known verdict. [testdata/feed](testdata/README.md) holds made-up OSV records and registry answers, which the tests serve from a local server in place of the real ones. [testdata/versions](testdata/README.md) holds made-up release times for the safe-version check. [testdata/new](testdata/README.md#new) holds the made-up public record that `mad-act new` is tested against. [planted/](planted/README.md) builds the same kind of organisation on GitHub itself, with real builds, and holds the results of its run. For the scan, the tests turn the planted organisation into git repositories and serve made-up builds, logs and secrets for them from a local server in place of GitHub ([the table](testdata/README.md#scan)). After an intended change to a report, run `go test ./cmd/mad-act -update` and read the difference in `testdata/expected-report.txt`, `testdata/expected-scan-report.txt`, `testdata/expected-feed-report.txt`, `testdata/expected-versions.txt`, `testdata/expected-new-incident.yaml`, `testdata/expected-incident-report.md`, `testdata/expected-dashboard.html`, `testdata/expected-drill-report.txt` and `testdata/expected-rank-report.txt` before committing.

## Licence

mad-act is free to use, change and share under the [Apache License 2.0](LICENSE), at work and in paid products too, as long as the licence and the copyright notice stay with it. Copyright 2026 Kavin Harish.
