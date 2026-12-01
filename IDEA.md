# "Am I affected?": a responder for poisoned packages

**Status:** started on 2026-11-27. Stages 1, 2 and 3 are built, and stage 3 is deployed: the replacement guides, the dashboard and the public checker were built on 2026-11-29, and the checker has been online since that day at https://mad-act-checker.onrender.com/ (see "Stage 3 in steps"); the launch post is left. Stage 4 is started: its first part, the fire drill, was built on 2026-11-29 as `mad-act drill`, and its second half, the ranking of an organisation's packages by what each would expose, the same day as `mad-act drill --rank` (see "Stage 4 in steps"). Its third part is started too: trap keys were built on 2026-11-29 as `mad-act trap`. The key-use checks have a command since 2026-11-29: `mad-act keyuse` reads audit logs that were exported to files and a list of the exposed keys, and prints whether each key was used by someone else and what stands out in the logs (see "How the key-use command works"). Four parts under it were built the same day: one common record for what the audit logs of GitHub and of the clouds say was done (see "How the activity record works"), the comparison that tells from such a record whether an exposed key was used from an unfamiliar address or account after an incident began (see "How the key-use check works"), the timeline that lists what stands out in such a record in the order it happened, without reading which key an action was done with, and says which of those actions are of a kind that spreads an attack: a new key, a new member, a code push, a package release (see "How the activity timeline works"), and one report that holds the key-use findings and that timeline together and says which exposed key each listed action was done with (see "How the key-use report works"). The actions of those four kinds that do not stand out, because they were done as before, are listed apart from the timeline since 2026-11-29, and each says whether its account did the same operation before the incident (see "How the actions that do not stand out are looked through"). Since 2026-12-01 the report also says, for each account that an action since the incident began added or made a key for, what the record shows that account doing from then on (see "How a new key or a new member is followed"). The rest of the signs of spreading, new versions of the team's packages at the registries, is not looked for. Stage 5 is not started. There are thirteen commands. `mad-act check` checks projects on disk, `mad-act scan` checks a GitHub organisation with its build records, and `mad-act new` starts the file for a new attack (stage 1). `mad-act feed` picks up new incidents from a public list, `mad-act versions` labels every version in use, `mad-act tasks` writes a task for each project an incident reached, and `mad-act report` writes the report on an incident (stage 2). `mad-act guide` says how to replace a secret, `mad-act dashboard` writes one page that shows how far the response has got, and `mad-act serve` runs the public checker as a web page (stage 3). `mad-act drill` pretends a package is poisoned today and shows which projects, builds and secrets would be exposed, and with `--rank` puts every package the organisation uses in order of what it would expose, `mad-act trap` puts a made-up key in the builds of each project and tells when it was used, and `mad-act keyuse` tells from exported audit logs whether an exposed key was used by someone else (stage 4). The planted test organisation on GitHub was run on 2026-11-28: no planted case is missed and no clean project wrongly flagged (see "Stage 1 in steps"). The first release, 0.1.0, came out on 2026-11-28, with ready-made downloads for macOS, Linux and Windows. The same day the scan was run on 90 public projects around a real attack, and the problems that showed were fixed (see "The test on a real attack"). The second release, 0.2.0, came out on 2026-11-29, with those fixes and with what stage 3 has built so far. "Am I affected?" is a working title.

## Summary

When a popular open-source package is hacked and a poisoned version is published, every company that builds software has to answer three questions fast:

1. Did we install the bad version?
2. Where (which projects, which builds)?
3. Which passwords and keys could it have stolen, and have we replaced them?

Today, paying customers of a few security vendors get an automatic answer. Everyone else gets a blog post and a manual checklist. This project is a free, open-source tool that answers those three questions for a whole GitHub organisation in minutes, and then tracks the clean-up until it is finished.

## Words used in this document

| Word | Meaning |
|---|---|
| Package | Ready-made code written by someone else. A normal project uses hundreds, downloaded automatically from a public store such as npm. |
| Lockfile | A file in the project that records the exact version of every package it uses. Projects that use npm packages have one of four, depending on their install program: `package-lock.json` (npm), `yarn.lock` (Yarn), `pnpm-lock.yaml` (pnpm) or `bun.lock` (Bun). |
| Build | The automated work that runs when code changes: it downloads the packages, tests the project and ships it. On GitHub this is GitHub Actions. |
| Job | One part of a build. A build can have several jobs, and each job runs on its own machine with its own secrets. |
| Install script | A command a package can ask to run automatically while it is being installed. Most of this malware starts from one. |
| Secret | A password or key a build is given so it can do its job, such as the key to a cloud account. |
| Incident | One attack: a named package, the poisoned versions, and the time window they were available. |

## The problem

An attacker takes over the account of someone who maintains a popular package and publishes a new version with hidden malware. For a few hours, until someone notices, every build and every developer laptop that downloads that version runs the malware. It collects every secret it can reach and sends them to the attacker. Nothing looks broken.

This is now routine:

- StepSecurity tracked **56 confirmed supply chain attacks in the 12 months to August 2026**: 6 in the first six months, 50 since February 2026, which is about one every three days since March. [Source](https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks)
- In March 2026 the attack reached axios, a package with over 100 million weekly downloads. (Same source.)
- One five-day campaign in March 2026 ("Team PCP") stole **78,330 secrets from 2,186 organisations**, according to StepSecurity's analysis of a dataset published by CloudSEK. (Same source.)
- Since the Shai-Hulud worm in September 2025, many of these attacks spread by themselves: stolen publishing keys are used to poison more packages. (Same source.)

After each one, a security team with a hundred projects has to open them one by one, read lockfiles and scroll through build logs. That takes a day or two. For all of that time the attacker holds working keys.

## What exists today

- **Paid, automatic.** StepSecurity sends its customers an alert for each incident with an automated "am I affected" check ([source](https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks)). Other vendors sell a different part of the answer: Cycode, for example, sells detection on the machine at the moment a package is installed ([source](https://cycode.com/blog/malicious-package-detection/)).
- **Free, automatic, but narrow.** `osv-scanner` checks one lockfile against the public [OSV](https://osv.dev) list, which includes known malicious packages (described in the same Cycode article). It answers "does this project name a known bad version right now?". It does not search a whole organisation, look at past builds, or say which secrets were exposed.
- **Free, manual.** Vendor blog posts include a recovery checklist for the community. Teams write one-off checks per incident ([one team's write-up](https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026)).

So this project is not the first of its kind. The aim is to be the first free tool that answers all three questions for a whole organisation. The paid products show the need is real; a free tool reaches the teams that will never buy one.

## The question it answers

"Is every version we use safe?" That is not the same question as "is everything up to date?".

| | Old version with a known bug | Poisoned new version |
|---|---|---|
| What is wrong | An honest mistake that attackers can use later | Malware put there on purpose |
| Which version is risky | The old one | The newest one |
| Safe move | Update | Wait a few days before updating |
| Free tools today | Many: Dependabot, Renovate, `npm audit`, `osv-scanner` | None that cover a whole organisation, past builds and secrets |

Being on the newest version protects against the first problem and exposes a team to the second. In the August 2026 keyv attack, the teams that had not updated were the safe ones ([RedEye](https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026)). Checking for outdated versions is already done well by free tools, so this tool does not repeat it.

For this tool, each version in use gets one of three labels:

- **Poisoned.** The version is named in a known incident. Act now.
- **Too fresh.** The version was published less than 7 days ago. It is not known to be bad, but this is how projects get hit, because nobody has had time to notice a problem yet.
- **Fine.** Neither of the above.

## What the tool does

1. **Takes an incident.** Package name, poisoned versions, time window, and known traces of the malware. Typed in, or read from an incident file (see below), or picked up from a public feed.
2. **Searches the whole organisation.** Lockfiles on every branch, in open pull requests and in past history, plus every build that ran during the window and its logs.
3. **Lists the secrets in reach.** For each job that installed the bad version, the names of the secrets that job was given.
4. **Reports and tracks.** Which projects are affected, which secrets must be replaced, who owns them, and whether each has been replaced since the attack.

### What is checked

Six things inside the organisation, compared against a list of known attacks.

| What is checked | What it tells us |
|---|---|
| Lockfiles (npm, Yarn, pnpm) on every branch, in open pull requests and in past history | The exact version of every package each project used |
| Version rules in `package.json`, where there is no lockfile | Whether the project could have picked up the bad version |
| Builds that ran while the bad version was available | Which builds installed it, and whether install scripts were on |
| Build logs | Traces of the malware, which code each build step ran, and installs that skipped the lockfile |
| Workflow files | Which secrets each job was given, and what the built-in token could do |
| Secret names and the date each was last changed | Whether each exposed secret has been replaced since the attack |

The tool never checks for old versions with known bugs (other free tools do), and never sees secret values.

### Example

The names below are made up for illustration. This is the report the idea started from. `mad-act scan` now produces it from GitHub's build records, in more words; a sample is in `testdata/expected-scan-report.txt`. `mad-act check` reads files on disk and prints the same layout with the verdicts "listed" and "possible"; a sample is in `testdata/expected-report.txt`. The owners in the last lines are not built yet: the tool says which project a secret belongs to, not which person.

```
Incident: fast-cache 6.0.0 (poisoned 09:35-13:00)

CONFIRMED   checkout-api    2 builds installed 6.0.0, install scripts on
            Job "deploy" secrets in reach: AWS_DEPLOY_KEY,
            STRIPE_API_KEY, NPM_TOKEN
            Built-in token could: change code, publish packages
CONFIRMED   admin-portal    1 build installed 6.0.0, install scripts on
            Job "test" secrets in reach: DATABASE_URL, SLACK_WEBHOOK
            Built-in token could: read code only
POSSIBLE    mobile-backend  no lockfile; a build ran at 11:20 and
            its version rule allowed 6.0.0
CLEAR       117 other projects (pinned to 4.x or not using it)

To do: replace 5 secrets. Owners: priya (3), arun (2).
Not checked: developer laptops, build systems other than GitHub.
```

### The five verdicts

| Verdict | Meaning | Needs |
|---|---|---|
| **Confirmed** | A build record shows the poisoned code ran: a build installed the poisoned version, or ran the hijacked build step, or left a known trace of the malware in its log. | Build records from GitHub |
| **Listed** | The project's own files name the poisoned version: a lockfile, now or in an earlier commit, or a workflow pinned to the bad commit of a build step. Whether a build installed it is not known. | Files only |
| **Possible** | The files allowed the poisoned version but do not record which version was installed: no lockfile and a version rule that accepts it, a build command that fetches the package fresh, or a build step used by a label that was moved. | Files only |
| **Unknown** | The files do not record enough to say either way. Usually there is no lockfile, so packages brought in by other packages are not written down anywhere. | |
| **Clear** | The files rule the poisoned version out. | Files only |

"Listed" and "unknown" were added when the tool was built. "Listed" is what the tool can say from files alone, and it is also the answer for attacks older than GitHub keeps build records. "Unknown" exists because calling such a project "clear" would be false comfort, and calling it "possible" for every attack would bury the real findings.

### How it reaches each answer

| Question | How the tool answers it |
|---|---|
| Did a build install the bad version? | It reads the lockfile (npm, Yarn, pnpm or Bun) exactly as it was at the commit each build ran on. If that names a poisoned version and the install step succeeded, the verdict is **confirmed**. |
| Did the malware run? | Installed is not the same as ran. Most of this malware starts from an install script, and a build can have install scripts switched off (by a setting, or because its npm version switches them off by default, as [RedEye reports](https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026) npm 12 does). The tool shows "install scripts on" or "off" beside the verdict. pnpm from version 10 goes further: it runs the install script of a package only when the project allows that package, so a build can install a poisoned version and never start it. The tool reads the project's list and says "not run" for such a job. "Off" and "not run" lower the risk but are not a clear, because malware can also sit in the package's normal code. The tool does not work out which npm version a build used, so npm 12's default is not seen. |
| What if there is no lockfile? | If the project's version rule allowed the poisoned version and a build ran inside the window, the verdict is **possible**. |
| When is a project clear? | Only when none of its lockfiles named a poisoned version at any commit that was built, and the tool found no install that skips the lockfile (see the limits below). |
| Does this malware steal build secrets at all? | Not always. The poisoned chalk and debug versions of September 2025 only acted in the browser of people using a site built with them; the debug advisory says build machines were not affected ([source](https://osv.dev/vulnerability/GHSA-4x49-vf9v-38px)). Each incident file says which kind it is. For the browser kind the tool lists no secrets and says to rebuild the site instead. |
| Any other evidence? | It searches the build logs for known traces of the malware (file names, web addresses). |
| Which secrets were in reach? | Every build has a recipe file (the workflow) naming the secrets each job is handed. The tool lists every secret named for the job that installed the bad version, not only the ones on the install step, because this malware reads the memory of the build machine and takes everything the job holds ([StepSecurity](https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks)). Other jobs in the same build ran on other machines and are not listed. The tool never sees secret values. |
| What about the built-in token? | GitHub gives every job a token of its own. It stops working when the job ends, so there is nothing to replace, but the malware could use it while the job ran. The tool reports what that token was allowed to do, such as change code or publish packages, so those can be checked. |
| Has it been fixed? | GitHub records when each secret was last replaced. The incident stays open until every affected secret has a date after the attack, and the owner has confirmed the old key was cancelled at the provider. |

## What is possible and what is not

**Possible, and reliable**

- Find every project whose lockfile (npm, Yarn, pnpm or Bun) names the bad version, on any branch, in open pull requests and in past history.
- List every build that ran during the attack window and check which version it installed, for as long as GitHub keeps the build (see "Old incidents" below).
- Search build logs for known traces of the malware.
- List the names of the secrets each affected job was given, and who owns the project.
- Pick up new incidents automatically from a public feed.
- Show whether each affected secret has been replaced since the attack, and remind owners until it is.
- Do all of this across hundreds of projects in minutes.

**Possible, but only partly**

- **Projects without a lockfile.** The verdict is "possible" when the project's own version rule accepts the bad version, and "unknown" when the bad package could only arrive through another package, because nothing records those. It is never "confirmed" from files alone. Improvements 17 and 19 narrow this gap.
- **Old incidents.** GitHub deletes build logs after 90 days by default, and since 1 October 2026 it deletes the record of the build itself on the same schedule ([GitHub docs](https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization)). An organisation can set this period to between 1 and 90 days for public projects and between 1 and 400 days for private ones. Past that point the tool cannot list which builds ran or search their logs. The scan does not rely on these periods: it asks GitHub whether a build from before the attack is still there. Lockfile history still shows that the bad version was in the project, and the workflow file shows which secrets a build would have been given, so the verdict is "listed".
- **A lockfile that `package.json` has moved on from.** A lockfile only decides what is installed when the install command keeps to it. `npm ci` does. `npm install` does not: where `package.json` asks for a version the lockfile does not hold, it chooses one afresh, and nothing records which. The tool compares the two at the commit of each build that installed that way during the attack. It says "possible" when the rule accepts the bad version and "unknown" when the rule asks for another package whose own needs are not recorded. Yarn is not covered, because whether it keeps to the lockfile depends on its version and settings.
- **Installs that skip the lockfile.** Commands such as `npx some-tool` and `npm install -g some-tool`, and installs inside a Dockerfile, fetch packages without consulting the project's lockfile. The tool searches workflow files and build logs for these and marks the project "possible" when one could have fetched the bad package. It cannot follow every script.
- **Caches and internal mirrors.** A build cache or a company's own package mirror can keep a copy of the bad version and hand it out after the public store has removed it ([Cycode](https://cycode.com/blog/malicious-package-detection/)). So the end of the window is not a hard cut-off: a later build whose lockfile names the bad version still counts as confirmed if its install step succeeded.
- **Poisoned build steps.** A build step has no lockfile. Workflows usually name a step by a label such as `v4`, and an attacker can move that label to bad code without any file in the project changing; the Trivy Action had 76 of its 77 labels moved ([StepSecurity](https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks)). The record of the exact code that ran is in the build log, so this search only reaches back as far as GitHub keeps the log. Projects that name steps by their full commit ID can be checked from the workflow file alone, at any age.
- **Keys created during the build.** Some builds do not store a cloud key; they request a short-lived one while running. The tool can flag that a build had this ability, but there is no secret name to list.
- **New incidents.** The tool is only as fast and complete as the public report. When an attack spreads to hundreds of packages the list keeps growing, so the check has to be re-run.
- **Incidents picked up from the feed.** A feed record names the bad versions and little else. It does not say how the malware starts or what it steals, so the tool cannot say "install scripts were off, so it did not run" for these, and it treats every secret in reach as at risk until someone writes a fuller incident file.
- **Ranking secrets.** The tool sees a secret's name and nothing more. `AWS_DEPLOY_KEY` is easy to place; `TOKEN_2` is not, and goes in the middle of the list.

**Not possible**

- **Proving a secret was actually stolen or used.** The tool shows what was within the malware's reach. What the attacker did afterwards is in the cloud provider's logs, not in GitHub. (Improvement 4 below narrows this gap.)
- **Seeing secret values, or cancelling old keys by itself.** GitHub never reveals values, and cancelling a key happens at each provider. A person does that; the tool tracks it.
- **Secrets fetched from an outside vault during the build.** GitHub has no record of which ones were fetched.
- **Developer laptops, in the first version.** The malware hits laptops too, but GitHub cannot see them. Covering them needs a program run on each machine.
- **Stopping the attack.** This is a response tool. It runs after the malware has executed.
- **Finding an attack nobody has reported yet.** It has to be told which package and version are bad. (Improvement 5 below narrows this gap.)
- **Reading builds on systems other than GitHub Actions** until connectors are written for them. What the tool can do is say that one ran: GitHub is told how a build on CircleCI, Jenkins and the like ended, so the report lists what other systems reported on the commits whose lockfile names the bad version.

**In one line:** it answers "where were we hit and what must we replace" quickly and reliably. It does not answer "what did the attacker do with it", and it does not prevent the hit.

## Improvements beyond the basic tool

**Make it useful every day, not only on attack days**

1. **Replay past attacks.** On first run, check the organisation's history against every known past incident: which ones hit, and which were narrowly missed because versions were pinned. Recent incidents get the full answer with builds and secrets; incidents older than GitHub keeps builds (90 days by default) are answered from lockfile history alone.
2. **Fire drill.** Ask "what if package X were poisoned today?" and see which builds and secrets would be exposed. Rank the organisation's most dangerous packages: the ones that run inside builds holding the most powerful keys. Both halves were built on 2026-11-29: `mad-act drill` for one package, and `mad-act drill --rank` for the ranking.

**Close the gaps**

3. **Cover poisoned build steps, not only packages.** Attackers also hijack the ready-made steps that builds use (GitHub Actions). The tool covers this second class of attack by reading from the build log which exact code each step ran, within the limit described above.
4. **Check whether a key was used.** Connect to cloud and GitHub activity logs and look for an exposed key being used from an unfamiliar place after the attack.
5. **Trap keys.** Put a fake key in every build. Nobody has a reason to use it, so if it is ever used, that build was robbed. This catches attacks nobody has reported yet. Built on 2026-11-29 as `mad-act trap`, with a made-up address as the key and a listener the team runs itself; no cloud key is created.
6. **Signs it already spread.** Stolen keys are often used to push new build recipes or publish new package versions under the victim's name. Check for those.
7. **Laptop check.** One command a developer runs locally to see whether the bad version or its traces are on their machine.

**Speed up the fix**

8. **Rank secrets by power.** A production cloud key comes before a chat webhook.
9. **Replacement guides.** Step-by-step instructions per secret type, and automatic replacement where the provider allows it. The instructions were built on 2026-11-29 as `mad-act guide`; automatic replacement is not built.
10. **Automatic follow-up.** Open a task for each project owner with a checklist, and produce a final incident report for management and auditors. Built on 2026-11-28 as `mad-act tasks` and `mad-act report`; the task is opened in the project, and nobody is assigned.
11. **Explain why each project was exposed** and how to avoid it next time: add a lockfile, switch install scripts off, wait a few days before taking new versions, give each job fewer secrets.

**Reach more people**

12. **Free public checker.** A web page where anyone enters a public GitHub project and sees whether it was hit by any known attack. No sign-up, public data only.
13. **Open incident files.** A simple shared format describing each attack, kept in a public collection that others can add to.

**Prove it works**

14. **Time-to-safe.** Measure the hours from the news breaking to every secret replaced. Built on 2026-11-28, in the scan's report.

**Check the whole stack, every day**

15. **Safe-version check.** On a schedule, label every version in use across the organisation as poisoned, too fresh or fine, and show how quickly each project takes new versions. Projects that take them within hours are the ones to slow down. A made-up example:

    ```
    Safe-version check: checkout-api

    POISONED    fast-cache 6.0.0     named in incident 2026-fast-cache
    TOO FRESH   tiny-queue 2.4.0     installed 3 hours after release
    FINE        412 other packages, 9 build steps

    This project usually takes new versions within 1 day.
    ```

    Built on 2026-11-27 as `mad-act versions`. The report it prints differs from this sketch in two places, both explained under "Stage 2 in steps".

16. **Cover the rest of the stack.** Packages are not the only thing that gets poisoned. In the last year attackers also hit the Ruby, PHP and Rust package stores and editor extensions ([StepSecurity](https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks)). The same check applies to each; only the place the version is recorded differs.

**Remove the guessing**

17. **Record what was installed.** An optional one-line step that teams add to a build. It saves the full list of installed packages, so every later incident gets "confirmed" or "clear" for that build instead of "possible" or "unknown". Built on 2026-11-28: the line is `npm ls --all`, and the scan reads the list from the build log.
18. **Keep its own build history.** Once the tool runs on a schedule, it stores a small record of each build: time, commit, job and secret names. That record outlives the 90 days GitHub keeps. Built on 2026-11-28 as `mad-act scan --state`.
19. **Rebuild the package tree for projects without a lockfile.** The npm registry records when every version was published, and keeps that record for versions it later removed. This was checked on 2026-11-27 for keyv 6.0.0, axios 1.14.1, ua-parser-js 0.7.29 and chalk 5.6.1: all four are gone from the registry, and all four still have their publish time. With those times the tool can work out which versions npm would have picked at a past moment. Built on 2026-11-28 as `--rebuild-tree`, for the end of the attack and not for the minute of each build; the reason is under "Stage 2 in steps".

## Build plan

| Stage | What is built | Result |
|---|---|---|
| 1 | Command-line tool for one GitHub organisation and npm packages (npm, Yarn, pnpm and Bun lockfiles). Includes replay of past attacks (1), poisoned build steps (3) and the incident file format (13). | The example report above, on real data. A complete project on its own. |
| 2 | Feed reader, so new incidents are picked up and checked without anyone typing. Automatic follow-up (10), secrets ranked by power (8), the reason each project was exposed (11), the time-to-safe measurement (14) and the safe-version check (15). Recording what was installed (17), the tool's own build history (18) and rebuilding the package tree (19). | Runs unattended on a schedule. |
| 3 | Free public checker (12), replacement guides (9) and a small dashboard: open incidents, affected projects, replacement progress. | The public launch. Deployed on 2026-11-29: the checker is online at https://mad-act-checker.onrender.com/ |
| 4 | Fire drill (2), trap keys (5), key-use checks (4), signs it already spread (6). | The features that set it apart from paid products. Started on 2026-11-29 with the fire drill, its ranking and trap keys. For the other two the common record of activity, the key-use comparison, the timeline of suspicious activity and one report on both are built, and since 2026-11-29 `mad-act keyuse` runs them on audit logs that were exported to files. Nothing reads a log from a service, and nothing looks for signs of spreading outside the actions the timeline lists. |
| 5 | More sources: Python packages, GitLab, developer laptops (7), and the rest of the stack (16). | Wider coverage. |

Stage 2 was started before stage 1 was finished, with the parts of it that only need files on disk. The GitHub scan of stage 1 was built after them.

### Stage 1 in steps

| Step | What is built | State |
|---|---|---|
| A | Check projects on disk: incident files, the three lockfile formats, version rules, workflow files, past lockfiles from git, and the report as text or JSON. | Built on 2026-11-27 |
| B | The GitHub scan (`mad-act scan`): list an organisation's projects, find the builds that ran in the window, read the lockfile at each build's commit, search the logs, and read the date each secret was last changed. This adds the "confirmed" verdict and shows which secrets have been replaced since the attack. | Built on 2026-11-27 |
| C | More incident files for past attacks, and a command that starts a new incident file from the public record (`mad-act new`): package, versions and publish times. | Built on 2026-11-28 |
| D | The planted test organisation on GitHub, with the results published. | Built and run on GitHub on 2026-11-28; the results are in `planted/README.md` |

What step A gave:

- Five incident files for real attacks, in `incidents/`, each checked against the public record: ua-parser-js (2021), tj-actions/changed-files (2025), chalk and debug (2025), axios (2026), keyv and cacheable (2026). Step C added six more.
- A planted organisation of 14 made-up projects in `testdata/org`, one per case. The tests fail if any verdict changes.
- The four lockfile formats (npm, pnpm, Yarn 1, Yarn 4) were generated with the real tools for the same project and read back: the tool found the same 164 packages in each as npm's own lockfile lists, apart from 6 that Yarn 4 resolved to a different version.

How the scan works (step B):

1. It lists the projects of the organisation or user through the GitHub API. Copies of other people's projects are left out unless asked for.
2. It fetches each project's commits with git into a cache folder: every branch and every pull request. Nothing is checked out. The files are read straight from git's store, as they were at any commit.
3. It checks the files as `mad-act check` does, with the lockfile history of every branch and pull request. That gives the verdict from the files alone.
4. It asks GitHub for the builds that matter: every build made during the attack, and, for a project whose lockfile named the poisoned version, the later builds of the commits that still had that lockfile. Those commits are worked out from git and their builds asked for one commit at a time. (Until the test on a real attack, this step read every build since the attack began, which a busy project never finished.)
5. For each build it reads the project as it was at the build's commit, and asks GitHub how each job and each step ended. A lockfile that names the poisoned version, in a job whose install step finished, is **confirmed**.
6. For the builds during the attack it reads the logs. A log names the commit that each build step's label pointed at when the job ran, which settles a build step used by label. A known trace of the malware in a log is evidence by itself.
7. It asks whether GitHub still holds a build from before the attack began. If it does, the list of builds has no gap, and "no build installed it" can be believed. If it does not, the verdict stays what the files give.
8. For the secrets in reach of the jobs that ran the poisoned code, it reads the date GitHub last recorded a change, and marks each as replaced or not.

What step B gave, measured on 2026-11-27:

- A real scan of the author's own GitHub account: 7 projects, one of them private, against the five built-in incidents. The first run took 35 seconds, most of it fetching 94 MB of commits, and later runs 9 seconds. It made 36 requests to GitHub. Every project came out clear, apart from this one, which is unknown because of the test projects without lockfiles that it holds.
- That scan read 7 builds that ran during the axios and keyv attacks of 2026, all in one project with a scheduled workflow. GitHub no longer held any of their logs, and the report says so.
- Those builds were from April and August 2026, on a public project, and GitHub still listed them at the time of the scan although their logs were gone. So the record of a build can outlive its log. The tool does not assume either way: it asks.
- A drill on real build records. A made-up incident file named a version that one of the author's projects really uses. That project has 44 lockfiles and a build matrix of 20 jobs. The scan read 5 builds and 105 logs in 19 seconds and reported "5 builds installed it", which was checked by hand against GitHub for one build: the lockfile at that commit names the version, and the step `Run npm ci` succeeded.
- The drill found a mistake in the first version. It also blamed the 20 matrix jobs, which install from other lockfiles in other folders. The tool now works out the folder each install command runs in.
- The planted organisation as it would be on GitHub: the tests turn the 14 projects into git repositories and serve made-up builds, logs and secrets from a local server. Three projects come out confirmed, and one that the files alone call possible is cleared: `testdata/README.md` has the table.

Choices made for the scan, and why:

- **Fetch the commits with git, and read the rest from the API.** The API could serve the files too, but one request per file per commit is far too many, and git brings the whole history in one go. The price is disk space: the cache holds every project's commits.
- **Nothing is checked out.** The files are read from git's store. No file of a scanned project is written out, so nothing in a project can run, and a project with a very large or odd working tree costs nothing.
- **"No build installed it" needs proof that the records are complete.** GitHub deletes old builds. An empty list from a project with no older build could mean "nothing ran" or "everything was deleted", so the tool only rules a project out when a build from before the attack is still there.
- **A build that cannot be checked rules nothing out.** A build on a commit that GitHub no longer hands over, or one that hands over to a workflow in another file, is counted and named, and the project keeps the verdict the files give.
- **The install step must have finished.** A step that failed part-way may still have run the install script of the poisoned package, so it is reported as "may have installed it" and the project stays at listed.
- **A later build counts.** After the attack, only builds whose own files name or allow the poisoned version are looked at, and one that installed it is confirmed. A cache or a mirror can hand the version out after the public store removed it.
- **Which lockfile a job installs from is read from its folder.** A project can hold many lockfiles. The tool follows `working-directory`, `cd` and options such as `--prefix`. Where the folder comes from a shell variable it says "may have".
- **Traces are two kinds.** A web address or other text the malware is known for, found in a log, makes the project confirmed. A file name only makes it possible, because other programs use the same names.
- **Replaced means changed after the last build that ran it.** GitHub's date for a secret is compared with the end of the last such build, or with the end of the attack when there is none.
- **The token is read from the environment**, never from the command line, where other users of the computer and the shell history could see it. It is sent to the API and, for fetching, to the same server, and nowhere else.
- **A project that cannot be read is named, and the run fails.** The rest is still reported, with exit status 2.

Since then the scan has learnt to read the lists of installed packages that builds print, to keep its own record of builds, to work out the package tree of a project without a lockfile and to measure the time to safe; these are described under "Stage 2 in steps".

Not built yet in the scan: the owner of each secret, incidents saved by `mad-act feed` (the scan uses the built-in ones or `--incident`), and following a workflow into another file.

How a new incident file is started (step C):

1. The person names what they know: a package and one poisoned version (`nx@21.5.0`), a package alone, a build step (`reviewdog/action-setup@v1`), or the ID of an OSV record.
2. The command asks OSV for every record about that package. It keeps the ones that describe planted code and that name the version typed in. A record counts as planted code when its ID starts with `MAL-`, or when it is a GitHub advisory filed under "embedded malicious code" (CWE-506), which is how the attacks from before the OpenSSF list existed are recorded.
3. A record lists its twins in other lists as aliases. The command reads those too, and keeps the ones that also describe planted code. That is how one version leads to the whole attack: for nx, the record of the `nx` package points at the records of six more packages.
4. It asks the npm registry about each package. The earliest publish time among the poisoned versions is the start of the package's window. A run of versions in a record ("4.2.2 up to 4.2.4") is replaced by the versions the registry lists inside it.
5. It writes the file with comments: the publish time of each version, whether npm has removed it, and at the top a list of what no record holds and a person must add.
6. It reads the file back with the same code `mad-act validate` uses. A file this command writes is always one the other commands accept.

What step C gave, measured on 2026-11-28:

- Six more incident files, all for real attacks, which brings the built-in list to eleven: eslint-scope (2018), coa and rc (2021), lottie-player (2024), reviewdog/action-setup (2025), eslint-config-prettier (2025) and nx (2025). Each was started with `mad-act new` and finished by hand from the reports it links to.
- The nx file is the clearest case. `mad-act new nx@21.5.0` took 6 seconds and returned 7 packages and 18 versions from 7 OSV records. The publish times it read from the registry (22:31 to 22:32 UTC for the first round) match the timeline in the maintainers' advisory (6:32 PM EDT). The advisory added what OSV does not have: an eighth package, `@nx/key`, the time npm removed the versions, and the name of the repository the malware creates.
- The other files took between half a second and two seconds each to start.
- The registry caught a wrong version. `eslint-scope@3.7.2,5.0.2` mixes up the two packages of the 2018 attack, and the file came back marked "the npm registry has no record that 5.0.2 was ever published".
- The registry's own history can be wrong, and the command says so. `flatmap-stream` (the 2018 event-stream attack) was taken over by npm afterwards and its list of versions wiped: the poisoned 0.1.1 is no longer in it. The file is marked "CHECK", with the warning that the window then starts too late.
- A real scan of the author's own GitHub account against all eleven files: 8 projects, 37 requests to GitHub (one more than with five files), 8 seconds once the commits were fetched. Every project came out clear, apart from this one, which is unknown for the same reason as before. A check of the author's 20 checkouts on disk found none listed or possible.
- A made-up project for each new file, with a lockfile or workflow that names a poisoned version, came out LISTED or POSSIBLE with `mad-act check`, and two that narrowly miss came out clear: one on nx 21.4.1, and one that pins the reviewdog build step to the repaired commit.
- The tests serve a made-up public record from a local server: `testdata/new`. One test starts a file from that record and checks that it finds the same projects of the planted organisation as the file written by hand for the same made-up attack.

Choices made for starting a file, and why:

- **The file is a start, and says so.** No public list records what the malware goes after, how it starts or when the versions were removed. The command leaves those out instead of guessing, lists them in a comment at the top, and the file is valid without them. Left as it is, the tool reads each gap the careful way: build secrets are at risk, switching install scripts off did not help, and a version with no end to its window can still be downloaded.
- **Versions the records add are kept, and named.** A person in a hurry knows one bad version. The record usually knows more, and a list that is too short is the dangerous mistake. Everything that was added is printed, so nothing arrives unseen.
- **Honest bugs are left out, and named.** A popular package has dozens of ordinary advisories that cover the same version. They are not used, but the first few are listed, in case one of them is the attack filed under the wrong heading.
- **A public source is required.** When OSV has no record yet, the command stops and asks for a link to a report with `--source`. An incident file without a source cannot be checked by the next person.
- **No guessing for build steps.** OSV holds no times for a hijacked build step and does not say which commit is the bad one. The command finds the advisory, offers the commits the advisory links to in a comment, and treats every label as moved until the moved ones are listed.
- **Text from outside stays text.** The summary, the links and the comments come from public services that anyone can write to. Line breaks are taken out of everything that goes into a comment, a link with a space in it is dropped, and a test feeds the command a record that tries to add a field to the file.
- **At most 60 records, and 12 links.** A worm leaves hundreds of records that point at each other. Past 60 the command stops and says the list may be incomplete.
- **An existing file is never replaced.**

Not built yet for starting a file: times and the bad commit for a build step (they are in the advisory's text, not in a field), the end of a window, and a way to bring an old file up to date when its record changes.

How the planted organisation works (step D):

1. The projects install from a package store of their own: a folder of plain files in one of the organisation's projects, which npm, Yarn and pnpm accept as a registry. Its packages are made up and do nothing.
2. One version in that store, `fast-cache-planted` 6.0.0, stands for a poisoned package. It has an install script that prints two lines. One build step, `release-step`, stands for a hijacked one: its label `v2` is moved to another commit, which prints a different line.
3. A program plays the attack out in three steps: the projects as they were before, with a first build each; the attack, during which some projects update and all of them build as on an ordinary day; and the clean-up, in which the version is removed, the label moved back, one project repaired and three secrets replaced.
4. It writes the two incident files with the times it noted. `mad-act scan` then reads the organisation like any other, and a last command compares its verdicts with what was planted.

`planted/README.md` lists the seventeen projects and the case each one is.

What step D gave, from the run on GitHub of 2026-11-28:

- The planted projects are public, in the account `balaji87-z`, each with `planted-` before its name. The scan read them together with the 8 real projects of that account: 36 builds and 62 build logs, in 174 requests.
- Of the 10 cases the poisoned code reached, 5 are confirmed, 4 are flagged without being confirmed, 1 has no answer and none is missed. Of the 28 cases it never reached, 26 are clear, 2 have no answer and none is wrongly flagged. Every verdict is the one the tool is designed to give.
- The first scan wrongly flagged one project. The tool believed "no build installed it" only with a build from more than six hours before the attack, and these projects were minutes old. A build from just before the attack is now enough. The numbers above are from the scan after that repair.
- The poisoned code ran in three builds that the tool could not confirm, all in projects with no lockfile entry for the package. Their build logs name the installed version. Reading those lists was built the same day as part of stage 2 (step C), and the three are confirmed since.
- The real projects came out clear, except this repository, which is listed for the package because it holds the planted lockfiles.

Choices made for the planted organisation, and why:

- **Real installs of made-up packages.** A build must really install the "poisoned" version, or "confirmed" is never tested. A real poisoned version cannot be used: npm has removed them, and nobody should install one. A harmless version of a real package would do, but calling a real package poisoned in public, even in a test, invites a misunderstanding. So the packages are made up, with names that are not on the npm registry.
- **A package store made of plain files.** Publishing test packages to the npm registry would put made-up names in front of everyone who uses it. A folder of files in a GitHub project needs no account anywhere else, and a version can be published and removed by pushing a commit.
- **The projects never ask the real npm registry for a made-up name.** Every project has an `.npmrc` that points at the planted store, every lockfile holds its addresses, and the one build command that installs outside a project names the store itself. A test fails if any of this slips, because a name that is free today can be taken by a stranger tomorrow.
- **The truth is decided by how each project is planted, and includes cases the tool cannot settle.** Two projects have no lockfile and still get the poisoned version. The tool is designed to say "possible" for one and "unknown" for the other, and the results count them as found without being confirmed, and as no answer. A test that held only the cases the tool gets right would say little.
- **The window is noted, not chosen.** The attack begins and ends when the program pushes the commits that publish and remove the version. Those moments go into the incident files. GitHub's file server goes on handing out a removed file for up to five minutes, so the package's window ends five and a half minutes after the removal.

### Stage 2 in steps

| Step | What is built | State |
|---|---|---|
| A | The feed reader (`mad-act feed`), and a state folder so it can run on a schedule and report only what is new. Secrets ranked by power (8). What would have kept each exposed project out (11). | Built on 2026-11-27 |
| B | The safe-version check (15), `mad-act versions`: poisoned, too fresh or fine for every version in use, and how soon after release each project updates. | Built on 2026-11-27 |
| C | The parts that need the GitHub scan: follow-up tasks and the final report (10), time-to-safe (14), the tool's own build history (18), recording what a build installed (17) and rebuilding the package tree (19). | Built on 2026-11-28 |

How the feed reader works:

1. It lists every package name the projects use: in lockfiles now and in every earlier commit, in the version rules of `package.json`, and in build commands that fetch a package fresh.
2. It asks [OSV](https://osv.dev) which of those names have a malicious-package record (an ID that starts with `MAL-`). Only names are sent, 1,000 to a request.
3. It fetches each record that is new or has changed since the last run, and turns it into an incident file in the state folder. The start of the time window is the publish time from the npm registry.
4. A record that a hand-written incident file already covers is left out, because the hand-written file says more.
5. The projects are checked against the incident files and the converted records together.
6. It saves the verdict of every project. The next run compares, and with `--new` reports only the projects that are newly listed or possible.

What step A gave, measured on 2026-11-27:

- A real run over the author's own 17 checkouts asked OSV about 655 package names and got 14 records back. 12 were already covered by the built-in incident files (the chalk, debug and keyv attacks). The other two, for `fsevents` and `hls.js`, were converted and checked. The first run took 11 seconds and the second, with nothing to fetch, 3 seconds.
- The same run found a gap. The `fsevents` record gives a run of versions ("1.0.0 up to 1.2.11") and no list, which the incident format could not express. The format now has `ranges` and `all_versions`.
- A test project made for the purpose, with a lockfile naming one of the poisoned `hls.js` versions, came out LISTED from the real feed with nothing typed in.
- The tests use made-up records served from a local server, so they do not need the network: `testdata/feed`.

Choices made for the feed, and why:

- **Ask by name instead of downloading the list.** OSV's full npm export was 222 MB on 2026-11-27, too much to fetch on every run. Asking by name costs a few small requests. The price is that package names leave the computer; `--exclude` holds chosen names back, and the report counts them.
- **Malicious-package records only.** OSV also holds thousands of records of honest bugs, which other free tools already handle. The drawback: an attack from before the OpenSSF list existed may be recorded only as an ordinary advisory. ua-parser-js (2021) is one, which is why it stays a built-in incident file.
- **A failed run is not a pass.** If OSV cannot be reached, or one record cannot be read, the run stops with an error and exit status 2 after three tries. A clean report would claim a check that did not happen.
- **A converted record says "unknown" where the record is silent.** Its `target` is `unknown` and it has no `starts_from`.

How secrets are ranked (8). By name only, into five groups, most powerful first:

| Group | Examples | Why this order |
|---|---|---|
| 1 | Cloud accounts, secret stores, tokens that publish packages or images, tokens that can change code, signing keys, server access | These let an attacker take over infrastructure, or ship code under the team's name, which is how these attacks spread |
| 2 | Databases, payments | Customer data and money |
| 3 | Names the tool does not recognise | Could be anything, so they come before the kinds known to be weak |
| 4 | Monitoring and testing services | |
| 5 | Chat and notification webhooks | |

A secret held only by jobs that install with install scripts off is left off the list when the malware is known to start from an install script.

What the advice covers (11). Each exposed project gets only the lines that apply to it:

| The project was exposed because | Advice |
|---|---|
| A lockfile took the poisoned version, and git history shows it did so within 7 days of release, or does not show when | Make installs wait a few days before taking a new version. The setting is named for the project's install program: `min-release-age` (npm), `minimumReleaseAge` (pnpm), `npmMinimalAgeGate` (Yarn 4). Where history gives the time, the report says how soon the version was taken. |
| There is no lockfile | Commit one and install from it |
| Install scripts were on | Switch them off |
| A build command fetches the package fresh | Give it an exact version, or move the package under the lockfile |
| A build step is named by a label that was moved | Name it by a full commit ID |
| The job that installs packages also holds secrets | Keep secrets out of that job |
| The built-in token is not restricted | Set `permissions:` in the workflow |

How the safe-version check works (step B):

1. It reads every lockfile and workflow file as they are now, and lists each package version and build step in use.
2. A version that a known incident names is **poisoned**. The known incidents are the built-in ones and the ones the feed reader saved on its last run; this command does not read the feed itself.
3. For the rest it asks the npm registry when the version was published. Less than 7 days before the check (`--days` changes this) is **too fresh**. Everything else is **fine**.
4. For a git checkout it reads every past lockfile and notes the first commit that named each version. That gives two things: the line "this project took it 3 hours after its release" beside a too-fresh version, and the pace table at the end of the report.
5. The publish times are kept in the state folder, next to what the feed saved. A publish time never changes, so a second run only asks about versions it has not seen.

What step B gave, measured on 2026-11-27:

- A real run over the author's own 18 checkouts asked the registry about 166 packages. The first run took 9 seconds and the second, with every answer already kept, under half a second.
- One project, whose lockfile was first committed that same day, held 43 package versions less than 7 days old out of 147. The newest had been published 20 hours earlier. No incident names any of them; they are the ones to hold back for a few days.
- Another project, with 654 package versions, had none that were too fresh. Its lockfile made 16 updates in the last 365 days, half of them to a version 4 weeks old or less and 2 to a version less than 7 days old. The quickest took a version 19 hours after its release, which was checked by hand against the registry (published 2026-07-24 21:56 UTC, committed 2026-07-25 17:21 UTC).
- The tests use made-up publish times served from a local server, and build three small git checkouts to test the history: `testdata/versions`.

Choices made for the safe-version check, and why:

- **Too fresh is judged by the version's age today, not by how fast it was taken.** The first plan was "installed within a few days of being published". By that rule a version taken 3 hours after its release two years ago would be flagged for ever, long after anyone could act on it. So the label only asks whether the version is still inside the waiting period now. How fast the project took versions in the past is in the pace table.
- **The pace counts updates only.** An update is a lockfile moving a package it already had to another version. The first attempt counted every version that was new to the lockfile, and for the 654-package project it reported "half within 19 months of release", because adding one new package brings in dozens of old ones with it. Counting updates only gave "4 weeks", which matches how that project is kept up to date.
- **The first commit of a lockfile says nothing about speed.** The versions in it were chosen at some earlier time that git did not record, so they are judged by age only.
- **A build step is poisoned only while the attack lasts.** A package version number always means the same code. A label such as `v2` meant bad code only until it was moved back, so a workflow that uses `v2` is flagged from the start of the incident's time window to its end, and for ever if the incident file gives no end. A workflow pinned to the bad commit is always flagged.
- **Build steps are never too fresh.** How new the code behind a label is cannot be read from the project's files. The report counts the build steps that are named by a label and says this was not checked.
- **A version that has been in the lockfile for the whole waiting period is not looked up.** A lockfile cannot name a version before it is published, so such a version is certainly old enough to be fine. On a project with history, a daily run only has to ask about the versions that changed.
- **A registry that cannot be reached is not a pass.** The poisoned versions are still reported, since they need no registry, but the run ends with exit status 2.
- **Shallow checkouts.** A build machine usually fetches only the newest commit, whose date says nothing about when its versions were taken. The tool notices this, judges by age alone, and says how to fetch the full history.

How the last parts of stage 2 work (step C):

1. **What a build installed (17).** A build that runs `npm ls --all`, `pnpm ls --depth Infinity` or `yarn list` after its install prints the versions it really has. The scan already reads the logs of the builds that ran during an attack, and now finds these lists in them. A list that names the poisoned version makes the project confirmed. A full list that does not name it rules that build out, and when every build that could have fetched the version printed one, the project is clear.
2. **The package tree (19).** With `--rebuild-tree`, the tool takes each `package.json` that has no lockfile and asks the registry about the packages it names: the newest version each rule accepted at the end of the attack, then the rules of that version, and so on down. If a package below asks for the poisoned one with a rule that accepts the poisoned version, the project is possible, and the report names the way in. If the whole tree has no way to it, the project is clear, marked as a calculation.
3. **The tool's own record (18).** With `--state`, every scan writes down each build it has not seen before: time, commit, jobs, how each step ended, the names of the secrets each job was handed, the commit each build step ran, and the list of installed packages when one was printed. A later scan adds the builds on record that GitHub no longer lists to the ones GitHub does list, and checks them the same way.
4. **Time to safe (14).** An incident file can say when the attack was made public (`reported`). The scan measures from there to the latest change among the secrets in reach, once GitHub shows every one as changed since the last build that ran the poisoned code. Until then it says how long it has been.
5. **Tasks (10).** `mad-act tasks` scans and writes one task for each project that is confirmed, listed or possible: the findings with links, the jobs and what they could reach, and a checklist. With `--open` it opens the task as an issue in the project, or rewrites the issue an earlier run opened.
6. **The report (10).** `mad-act report` scans and writes one Markdown report for each incident that reached a project: summary, time to safe, timeline, each project with what was found and what is done, open items, what could not be settled, what was not covered, and how the report was made.

What step C gave, measured on 2026-11-28 on the planted organisation on GitHub:

- The three builds that ran the poisoned code without a lockfile entry (mobile-backend, hidden-dep, tools-image) are now confirmed, from the lists they printed. The planted cases the code reached stand at 8 confirmed and 2 flagged, from 5 and 4 with 1 unknown.
- The two projects without a lockfile that the code never reached (docs-site, legacy-widget) are now clear with `--rebuild-tree`, pointed at the planted package store: the tool worked out that they would have installed 1 and 2 packages, none of them poisoned. All 28 clean cases are clear, from 26.
- A scan with `--state` wrote down the 6 builds of two planted projects in 28 requests. Whether the record is read back correctly once GitHub deletes those builds cannot be seen for 90 days; the tests show it against a stand-in for GitHub that drops its builds.
- `mad-act report` and `mad-act tasks` were run on the 19 planted projects. Their output is in `planted/results`: a report on each of the two incidents and ten tasks. The tasks were then opened with `--open` as ten issues, one in each project that was reached. A second run found all ten again and changed none of them.
- The time to safe for the planted package reads "not there yet: 7 of the 9 secrets are not replaced", which is what was planted: two of the secrets in its reach were replaced and seven left.

Choices made for step C, and why:

- **The list is read from the build log, and the step is a plain `npm ls`.** A step of the tool's own would have to be installed in every build, and would be one more thing in the build to trust. `npm ls` is already there, many projects already run it, and the scan already reads the logs. The price is that the list lives only as long as the log, which is what the tool's own record is for.
- **Only a full list rules a build out.** `npm ls` without `--all` shows the packages the project asks for and not what they bring in, so it can confirm and cannot clear. A list in JSON or one line per package is not read yet.
- **The tree is worked out for the end of the attack, once for each `package.json`, and not for the minute of each build.** What matters is whether any package below accepts the poisoned version, and that depends on the rules, which do not change from minute to minute. Whether a build then fetched it is decided as before, by whether a build installed during the attack.
- **A worked-out tree gives "possible" or "clear", never "confirmed".** npm can settle two rules for one package on an older version than the newest, and a mirror or a cache can hand out something else. So a way in is only possible, and a clear from the tree is marked as a calculation in the report.
- **`--rebuild-tree` is off unless asked for.** It sends the names of a project's packages to the registry, and `mad-act check` is otherwise offline. A tree that cannot be followed to its end (a private package, a package from git, a removed version) changes nothing.
- **The record holds what a later check needs, not the logs.** How each step ended, the commit each build step ran and the list of installed packages are a few hundred bytes for a build. A log can be megabytes. The price: a trace of malware cannot be searched for in a build that GitHub has deleted.
- **The record is filled oldest build first, with a limit on requests.** GitHub deletes the oldest builds first, and a scan that stops half-way has still saved the ones most at risk. The next scan carries on.
- **A task is an issue in the project, found again by a hidden first line.** Whoever watches the project sees it, and nobody has to be looked up. The marker makes a second run rewrite the same issue, and a run that finds nothing new writes nothing. The tool never closes an issue: the last item on every list is one it cannot check.
- **Writing to GitHub needs `--open`.** Everything else the tool does is a read, and a token that can only read is enough for it.
- **The clock for time to safe starts when the attack was made public.** Before that nobody could have acted. Where the incident file does not say, it starts when the attack ended, and the report says which.

Not built yet in step C: lists in JSON; the tree for the minute of each build; assigning a task to a person; closing a task; and a record of what earlier scans reported, so that the report could say when the tool first flagged a project.

### Stage 3 in steps

| Step | What is built | State |
|---|---|---|
| A | Replacement guides (9): for each kind of secret, how to cancel the old value, make a new one, store it and look for use of the old one. `mad-act guide`, and the same guides in the tasks and, with `--guides`, in the reports. | Built on 2026-11-29 |
| B | The dashboard, `mad-act dashboard`: one page that shows the open incidents, the affected projects and how far the replacing has got. | Built on 2026-11-29 |
| C | The public checker (12) as a page anyone can run, `mad-act serve`: enter a public GitHub project, see whether a known attack reached it. | Built on 2026-11-29 |
| D | Hosting the checker, and the launch. | Deployed on 2026-11-29: the checker is online at https://mad-act-checker.onrender.com/, on Render's free plan. What a host needs, a limit for each visitor, the container and the file that hosts it, was built the same day and is in release 0.2.0. Not done: the launch post |

How the guides work:

1. The name of a secret gives its kind, as it already did for the order of the list: `AWS_DEPLOY_KEY` is a cloud account, `NPM_TOKEN` publishes packages.
2. Within the kind, a word in the name can pick a narrower guide: AWS, Google Cloud, Azure or Cloudflare among the cloud accounts; npm, PyPI, Docker Hub or GitHub among the ones that publish. A name with no such word gets the general guide of its kind, and a name the tool cannot read gets the most general one, which starts with "find out what it is for".
3. A guide is three texts, cancel, new and look, and where there is one a better way that stores no long-lived secret at all (GitHub's OpenID Connect, npm's trusted publishing). The fourth step, storing the new value in GitHub, is the same for every secret, so it is written once.
4. In a task the storing step is exact: the tool knows the project, and from the scan whether the secret is the project's, an environment's or the organisation's.

Choices made for the guides:

- **Cancel comes first.** The usual advice for a routine change is to make the new value, switch over, then cancel the old one, so that nothing stops. These guides are for a value that someone else may hold. Until it is cancelled it works for them too, and a build that stops in the meantime costs less.
- **The guide always agrees with the kind.** The same name cannot be listed as a payment key and get the steps for a chat webhook, because the guide is looked up inside the kind the list shows.
- **The terminal report does not print the guides unless asked.** Eight kinds of secret add about a hundred lines, and a report that long hides the verdicts. It names the command that prints them, with the names filled in. The task is where the owner of a project does the work, so the task always holds them.
- **The report on an incident does not hold them.** It is for people who were not part of the response. It points at the tasks.
- **No command for an organisation secret.** `gh secret set --org` also sets which projects may use the secret, to the private ones unless told otherwise. Run on a secret that is shared with chosen projects, it would take the secret away from them. The guide sends the reader to the organisation's settings page.
- **Every guide names its source**, the provider's own page, where there is one. The pages were read on 2026-11-29.
- **A secret that needs no replacing gets no guide**: one held only by jobs that install with install scripts off, when the malware starts from an install script.

Not built in step A: automatic replacement; guides chosen by anything other than the name (the workflow step that uses a secret often names the service); and a check that the sources still exist.

How the dashboard works:

1. `mad-act dashboard` scans as `mad-act scan` does. It keeps nothing between runs of its own: the page is made from that one scan.
2. An incident is **open** while one of the items of a project's checklist is: a secret in reach that GitHub does not show as changed since the attack, or a file that still names the poisoned code. An incident that reached a project and has nothing open is listed apart, and one that reached nothing is only counted.
3. The four numbers at the top count the open incidents, the projects reached, the secrets replaced and the open items. A secret of one project is counted once, however many incidents put it in reach, and as replaced only when it was changed after the last of them.
4. Each project opens to show what the task for it would say: what was found, the jobs, the checklist and the advice. Under the projects are the secrets in reach, and the guides of step A for them.

Choices made for the dashboard:

- **A file, not a server.** The tool stays a command that runs and ends. A page that somebody has to keep running, with a login in front of it, is a different product and a new thing to attack. A file can go wherever the team already keeps things only its own people can read.
- **No script, and nothing from the network.** The page says so to the browser too, with a content security policy that allows styles and nothing else. Parts open and close with the browser's own `<details>`. So the page cannot leak who opened it, and it reads the same from disk, in mail and on a server.
- **Everything from the projects is escaped.** The names of files, packages, jobs and secrets are chosen by whoever can write to a project, and an attacker may be one of them. The page is made with Go's `html/template`, which escapes each value for the place it lands in and drops a link that is not a web address. A test plants markup in each of them.
- **Open means open for the tool.** The page cannot know that an old value was cancelled, so "nothing open" is worded as "nothing left that the tool can check", the same limit the task and the report state.
- **It scans again each time.** The scan does not save its results, only the record of builds, so a page cannot be made from an earlier run.

Not built in step B: history (the page shows today, not how the numbers moved); a page for several organisations; filters and search; and making the page from a saved scan without scanning again.

How the checker works:

1. `mad-act serve` listens on this computer and serves three kinds of page: the form, the page of a project while it is being checked, and the answer.
2. The form takes `owner/project`, or the address of one of the project's pages on GitHub, and nothing else. The name starts a check, unless that project is being checked or was answered in the last 15 minutes.
3. A check first asks GitHub about the project. If it is not public, or larger than the limit, it stops there. Otherwise it scans that one project as `mad-act scan` does, against every incident, into a folder of its own that is deleted when the check ends.
4. The page of the project loads again every 3 seconds until the answer is there. The answer is written for a reader who does not own the project.

Choices made for the checker:

- **It never says that a private project exists.** The server may run with a token that can see private projects. A project that is not public gets the same words as one that does not exist, and is not fetched.
- **It never asks for stored secrets.** With the owner's token, `mad-act scan` reads the names and dates of the secrets GitHub stores, to say which were replaced. Here the scan is told to keep to what anyone can read, so the answer cannot leak that through a token that happens to be allowed. It still lists the secret names in the workflow files, which are public.
- **The form starts a check; a link does not.** An answer has an address that can be passed on, but opening it only shows an answer that is there. Otherwise every program that follows links would make the server fetch projects.
- **Limits on everything a stranger can spend.** Requests to GitHub (answers are kept 15 minutes), time (10 minutes a check), disk (500 MB by GitHub's figure, and the copy is deleted), and work at once (2 checks, 20 waiting, then "try again later").
- **The input is a name, checked against a pattern, before anything else sees it.** It is never part of a command line, a path on disk or an address other than GitHub's.
- **No script, no cookie, nothing loaded.** The waiting page reloads through a header the server sends. A content security policy allows the page's own style and its own form and nothing else.
- **The answer says what the public record shows, plainly.** That a build of a named project ran poisoned code is already public for anyone who reads the build records. The page adds no private fact to it, and it says for each verdict what it does not mean.
- **It binds to this computer unless told otherwise.** Hosting it for others is step D.

Not built in step C: limits for each visitor (one visitor can use up the places); a record of what was asked; answers that outlive a restart; and a cheaper fetch for large projects. The first two came with step D.

How the hosting works:

1. The checker is hosted on the free plan of Render, at https://mad-act-checker.onrender.com/. `render.yaml` in the repository describes the service, and the `Dockerfile` builds it: the program and git, run by a user that owns nothing else.
2. One visitor may start five checks an hour. A visitor is an address, or for the long addresses the network it belongs to. Behind Render every request comes from Render, so the checker is told the header in which Render gives the visitor's own address.
3. The container sets smaller limits than the command does on your own computer: one check at a time, no project over 50 MB, no check longer than five minutes. The free plan has a tenth of a processor and 512 MB of memory.
4. The log gives the counts once a minute: checks started, answered and not, and how often a visitor was turned away.

Choices made for the hosting:

- **Render's free plan, to begin with.** It costs nothing and needs no card, which fits a tool nobody uses yet. The price is that the service is stopped after 15 minutes without a visitor and takes about a minute to start again, and that it is slow. The container runs on any other host unchanged, so moving is a matter of where it is started.
- **Only the checks a visitor starts are counted.** Reading a page costs next to nothing; a check costs requests to GitHub, disk and minutes. Asking for a project whose answer is still kept starts no check, so it is free as well.
- **The address is remembered and never written.** It is kept in memory for an hour, to count, and the log holds no address. The first page says so.
- **The visitor's address comes from one header, named by whoever runs the checker, and from nothing else.** A visitor can send any header they like, so the checker reads none of them by default, and the help says to name one only where every request passes the proxy that writes it. Where a header holds a list, the last address is used: the list grows at its end, and only the last entry was written by the proxy in front of the checker.
- **A missing header fails towards the strict side.** If the proxy does not send the header, all visitors count as one and share five checks an hour, and the log says so once. The other way round, everybody would be unlimited.
- **A token of an account made for the checker.** GitHub counts requests for each account, so a token of the owner's own account would let visitors spend the allowance of the owner's own scans. The token goes into Render's settings and never into the repository.
- **A new version goes online only after the tests pass**, and the tests now build the container and start it under the free plan's limits, with the port and the options `render.yaml` gives it.
- **The images the container is built from are named by their content**, as the build steps on GitHub are, so that they cannot be swapped for other code.

Tried on 2026-11-29 in a container held to the free plan's size, with a real token: a small project was answered in about 1 minute, a middle-sized one in 2 minutes, one with many builds in 4 and a half minutes and 471 requests to GitHub, and a project of 76 MB was stopped at the five minutes. That is why the container stops at 50 MB. Tried on the service itself on 2026-11-29, the day it went online: the first page came in under a second, a small test project was answered in 3 seconds, the sixth check from one address was refused with the time to wait, and a request that wrote the visitor's header itself was refused in front of the checker, with a status the checker never sends. Not yet shown: that two visitors with different addresses are counted apart, which takes a second address to ask from.

Not built in step D so far: a limit on the requests one check may spend at GitHub; answers that outlive a restart (the free plan restarts often, and every restart forgets them); a cheaper fetch for large projects; a limit on checks in a day for all visitors together; and anything that tells a person from a program.

### Stage 4 in steps

| Step | What is built | State |
|---|---|---|
| A | The fire drill (2), first half: `mad-act drill PACKAGE OWNER` pretends the package is poisoned today and shows which projects, builds and secrets would be exposed. | Built on 2026-11-29 |
| B | The fire drill, second half: `mad-act drill --rank OWNER` runs the drill for every package the organisation's projects name and puts the packages in order of what each would expose. | Built on 2026-11-29 |
| C | Trap keys (5): `mad-act trap` makes a made-up key for each project, says how to put it in the builds, runs the listener it points at and tells when a key was used. | Built on 2026-11-29 |
| D1 | Groundwork for key-use checks (4) and signs it already spread (6): one common record for what audit logs say was done, with readers for logs exported from GitHub, AWS, Google Cloud and Azure. No command yet, and no connection to any service. | Built on 2026-11-29 |
| D2 | The key-use check (4) as code: given a record and the exposed keys, it compares what each key did after the incident began with what it did before, and flags a key that was used from an address or by an account it was never used from. Refused requests are told from ones that went through. No command yet, and no connection to any service. | Built on 2026-11-29 |
| D3 | The timeline of suspicious activity, as code: given a record, it lists the actions that stand out after the incident began, the earliest first, with why each is there, and prints them for people. It goes only by what an event says about the action (when, what, which account, which address, to what) and never by which key it was done with. A record that holds something shaped like a secret gives no timeline, and the name of a secret or a key is left out of every text. Each action it lists is sorted by the name of its operation: a new key, a new member, a code push and a package release are marked as the kinds that spread an attack (6), and the rest are of no kind. No command yet, and no connection to any service. | Built on 2026-11-29 |
| D4 | The key-use report, as code: one report on a record, with what the key-use check says about each exposed key and the timeline of what stands out, made from the same record, times and logs. Each listed action says which exposed key it was done with, each key says how many of its uses are in the timeline and whether they may have spread the attack, and the whole report is held to what the timeline is held to: no ID of a key, no name of a secret, and no report from a record that holds something shaped like a secret. No command in this step, and no connection to any service. | Built on 2026-11-29 |
| D5 | The command for steps D1 to D4: `mad-act keyuse` reads activity records and audit logs that were exported to files, a list of the exposed keys, the time of the incident and what the logs cover, and prints the key-use report as text or as JSON. It decides nothing itself, writes no file and asks no service for anything. A list of keys or a record that holds something shaped like a secret is refused, and no message repeats what was refused. | Built on 2026-11-29 |
| D6 | The four kinds among the actions that are not listed: an action since the incident began that does not stand out (it was done by an account and from an address the log shows before, or could not be compared) and is a new key, a new member, a code push or a package release is kept apart from the timeline, as a finding of its own, with why it is no line. Which actions are lines, what is said of each source, the state of the report and the key-use check are as they were. The printed reports list such actions under a heading of their own, and the key-use report says which exposed key each was done with. | Built on 2026-11-29 |
| D7 | Whether the account did the same before: each action that is kept apart (step D6) says whether the log shows the same operation by the same account before the incident began ("done before", "not done before", or "nothing earlier to compare with"). An operation its account never did is printed as "FIRST TIME", and the first lines of the report count such actions. Nothing else is told from it. | Built on 2026-11-29 |
| D8 | One operation of Azure is one event: the entry Azure writes for the start of an operation gives no event where the log holds the entry for its outcome, so a try that was refused is read once, as refused, and no longer also as an action that went through. It changes what the record of an Azure log holds, and through it the answers for a key of Azure and the timeline. | Built on 2026-11-29 |
| D9 | The two known gaps in what the timeline leaves out. A field that is named in one word with more after the word that says a secret comes next (`secretBinary`, `clientSecretBase64`, `apiTokenV2`, `accessTokenExpiresAt`) now says so, and an `@` that is not the `@` of an address ends a name like any other sign, so the value behind `apiToken@` is left out too. A name that begins with a capital is the name of a product or a role and stays whole, and so does an address. It changes what is printed of a text, in the timeline and in the key-use report, and nothing else. | Built on 2026-11-30 |
| D10 | The record itself. The second guard of the record (step D1) now also takes out a value that its name says is a secret when the two are joined by a colon or written as an option of a command (`password: ...`, `"password":"..."`, `--password ...`) and under more names (`AccountKey=...`, `pwd`, `passphrase`, `pass`), a long number in hexadecimal that nothing says is a digest, and a key with little variety in it. A record that holds one of them is refused, and a reader cleans it out of a log. The sample logs give the record they gave. | Built on 2026-11-30 |
| D11 | What a new key or a new member did afterwards. For each account that an action since the incident began added or made a key for (a line of the timeline or an action kept apart from it, that went through), the report says what the record shows that account doing from then on, whether it stands out or not: each action with whether it is in the timeline and, in the key-use report, the exposed key it was done with. The account is read from what the making action was done to: the person GitHub names, the user or the role AWS names, the service account Google Cloud names by its address. The account is followed, not the key, and nothing else is told from it: the lines, what is kept apart, the sources, the answers for the keys and the exit status are as they were. | Built on 2026-12-01 |
| D, the rest | Which secrets of a build are which keys in the logs; the rest of the signs that the attack spread under the team's name (6): the timeline marks them among the actions it lists and keeps apart the ones it does not list, and nothing looks for them in the package registries; reading the logs from the services directly. | Not started |

How the drill works:

- **The pretended attack is one package.** With only a name, every version of it counts as poisoned: the one a project has now and the next one it takes. With versions after the name (`fast-cache@6.0.0`), only those count.
- **It is the check of a real attack, run on a made-up one.** The drill makes an incident for the package in memory and puts each project through the same code that checks a real incident: which file names the package, which install command of which job installs from that file, what the job holds. So a drill and a real incident cannot disagree about which jobs install what. Only the words differ: the drill writes its own, and a test fails if a word of a real attack ("poisoned version", "was installed") gets into them.
- **The files are the main branch's, as they are now.** A real incident is about a past day, so the scan reads every earlier commit. A drill is about today, so it reads no history: a version a lockfile named last year exposes nothing now.
- **It says how the package comes in, because that decides how fast a bad release arrives.** A lockfile and an install that keeps to it: only once someone updates the lockfile. No lockfile, a `package.json` that has moved on from its lockfile under `npm install`, or a command that fetches the package by name: at the next build. The first lines of the report count the projects of each kind.
- **Builds show how often the exposure really happens.** For the projects with a job that would install the package, the drill reads the newest builds of the last 14 days, at most 50 for one project, with the jobs of each and how their steps ended, and counts the builds in which each job ran an install of it. Each build is read with the files of its own commit, as in the scan. A job that did not run in that time stays on the list: the workflow file says it would.
- **Secrets come with where they are stored.** The names come from the workflow files. GitHub is asked which of them exist and where: in the project, in the organisation or in a deployment environment. For a job that is handed every secret, the names GitHub gives are listed.

A made-up example of what it answers:

```
EXPOSED   checkout-api
          package-lock.json names fast-cache 5.2.0; an install from it gets that version, and a
            newer one only once the lockfile is updated
          Builds of the last 14 days: 2 read, 2 ran an install of it, the last on 2026-01-12
          Build jobs that would run it:
            ci.yml, job deploy (installs packages; in every one of those builds)
              secrets in reach: AWS_DEPLOY_KEY, NPM_TOKEN, STRIPE_API_KEY
```

Choices made:

- **It only reads.** Every request to GitHub is a read, of the kinds the scan already sends, and build logs are left out altogether. The stand-in for GitHub in the tests fails a test when a drill sends anything else, and another test compares the repositories before and after. On disk it writes the projects' commits into the scan's cache folder and nothing else.
- **The scan is left as it was.** The drill has its own entry into the scan's code and its own report; the scan's report for the planted organisation is the same file, byte for byte, as before.
- **Its own four words, not the five verdicts.** CONFIRMED and LISTED say that something happened. A drill says EXPOSED (a build job would install it), USES IT (the files name it, and no build job that the tool can read installs it), UNKNOWN and CLEAR.
- **The worst case for install scripts.** Nobody knows how pretended malware starts. So a job that installs with install scripts off stays on the list, its line says what that setting stops and what it does not, and the secrets that only such jobs hold are listed apart.
- **Builds are read only where they matter.** A project that does not install the package costs no request beyond fetching it. A project that does costs one request for the list of builds, one for each build read, and two or three for the stored secrets.
- **It exits with 0.** A drill finds no attack, so there is nothing for a scheduled job to fail on. It exits with 2 when it could not run or a project could not be read.
- **`--folder` for projects on disk.** The same drill without GitHub: no token, no network, and so no builds and nothing about where secrets are stored.

Tried on 2026-11-29 on three of the planted projects on GitHub, without a token: 3 projects and 7 builds were read in 13 requests. All three came out EXPOSED, with the jobs and secrets that were planted, and the project without a lockfile was the one that would take a new release at its next build. Reading where secrets are stored needs a token and has only been run against the stand-in in the tests.

Not built in step A: working out from the registry what a project without a lockfile would install (the drill says UNKNOWN there, as `check` does without `--rebuild-tree`); drilling a build step instead of a package; several packages in one drill; and reading builds from the tool's own record (`--state`).

How the ranking works (step B):

- **It is the drill, run once for each package.** The tool lists every npm package the files of a project name: the ones in a lockfile, the ones a `package.json` asks the registry for, and the ones a build command fetches by name. For each it runs the drill of step A, pretending every version of that one package is poisoned. So the ranking and a drill cannot disagree: a test runs the drill of every package in the ranking of the planted organisation and fails when a place and a drill name different projects, jobs or secrets.
- **Three things are counted for a package.** The projects with a build job that would install it, those build jobs, and the secrets the jobs hold. A secret is counted by name, as the drill counts it: a name that two projects use is one secret with two holders, because the tool cannot tell whether it is one shared secret or two.
- **The order is by the secrets first.** More secrets of the most powerful kind (cloud accounts, publishing, code, signing, deployment), then more of each kind below it, down to chat webhooks. Then more projects, then more build jobs, and last the package of which a new release would be installed at the next build. The kinds are the five groups of improvement 8, guessed from each name.
- **Packages that would expose the same share a place.** The packages one lockfile names are installed by the same jobs, and a drill cannot tell them apart. Without this the first twenty lines of a real ranking would be twenty packages picked by the alphabet out of a thousand that tie. A place names the packages somebody asked for by name first.
- **It reads less than a drill.** The files of the main branch, and the names of the stored secrets for the projects with a job that installs packages: two or three requests for such a project, whatever the number of its packages. It reads no builds. The place of a package says which jobs would install it, and the drill of that package says how often they do; each place ends with the command for that drill.

A made-up example of what it answers:

```
  1.  fast-cache
      7 projects, 8 build jobs, 10 secrets in reach
      Projects: checkout-api (2 jobs), locked-down, mobile-backend, ...
      Secrets: AWS_DEPLOY_KEY (cloud account), NPM_TOKEN (publishes packages or images), ...
      A release that came out today would be installed at the next build of mobile-backend and
        tools-image, and would wait for a lockfile to be updated in the other 5.
      In full: mad-act drill fast-cache acme
```

Choices made in step B:

- **An order anyone can check, and no score.** A number such as "risk 87" would hide how it was reached. The order compares counts that the report prints, one after the other, so a reader can see why one package is above another. Its weak side is known: a package that reaches two powerful secrets in one project comes before one that reaches one powerful secret in thirty.
- **`drill --rank`, and no twelfth command.** The ranking is the drill, so it is asked for where the drill is. With `--rank` no package is named, and `--days` and `--as-of` are refused, because they are about builds.
- **Worst case for install scripts, as in step A.** A job that installs with install scripts off counts like any other. pnpm runs the install scripts of some packages and not of others in the same job; two packages that differ only in that share a place.
- **The project's own packages are left out.** A workspace asks for them by name, and they come from the project's folders, not from the registry. So are names that reach a build command through a variable, which the tool cannot follow.
- **What the ranking cannot know is printed under it.** The packages that the files name where no build job installs them, and the projects whose files do not name every package (no lockfile, or a build command that fetches outside it), where a package may be counted too low.
- **Fast enough for a large project.** A project with 3,000 packages and 31 `package.json` files took 16 seconds when each drill worked out afresh where `package.json` and the lockfile disagree. That answer is the same for every package, so it is now worked out once for a project, and the same project takes under a tenth of a second.

Tried on 2026-11-29 on three of the planted projects on GitHub, without a token: 3 requests, 4 packages in 4 places, and the package that all three projects install came first, with the cloud key of the one project that holds one. With a token the ranking also reads where the secrets are stored, which has only been run against the stand-in in the tests.

Not built in step B: counting the built-in token of a job, which in some jobs can change code or ask for cloud keys; how often the jobs of a package really run (the drill of one package reads that); how likely a package is to be poisoned, such as how many people look after it; ranking build steps instead of packages; and packages that are not from npm.

How trap keys work (step C):

- **The key is an address, not a credential.** A fake cloud key that tells when it is used has to be a real key of a real account, with someone watching that account's log. This tool creates no account and no key anywhere. Its trap key is a made-up address with a made-up password in it, `https://ci:PASSWORD@traps.example.com/hooks/deploy`, where the password is 16 random bytes and the address is a listener the team runs itself. An address says where to use it, so it needs nothing behind it but the listener.
- **The listener gives nothing and keeps little.** It answers every request with "401 Unauthorized", the same answer whatever was sent, so nothing tells a key from a guess or the listener from a locked door. For a request that carries a password shaped like a key's it writes down the time, the address, the path and the user agent, and the SHA-256 of the password in place of the password. It reads no request body, and it holds no list of keys or projects: which key a request carried is worked out later, on the computer that keeps the keys.
- **The tool makes the key and a person puts it in.** `trap new` reads the workflow files of each project and makes a key for every project with a job of its own. It then prints two steps: the command that stores the key as a secret (`mad-act trap value PROJECT | gh secret set NAME --repo PROJECT`), and two lines for the top of each workflow file, which hand the secret to every job. It writes nothing to GitHub.
- **One key for each project.** A request then says which project's builds were robbed. One key for the whole organisation could not say that.
- **The check reads two things.** The projects again, for whether each key is in the builds: the secret is stored, and a job is handed it. And the listener's record, for whether a key was used. For a used key it lists the jobs that hold the key and the other secrets of those jobs, most powerful first, with the guides that say how to replace them: the same jobs, secrets and order as the rest of the tool.

A made-up example of what the check answers:

```
USED      acme/checkout-api, DEPLOY_WEBHOOK_URL
          1 request carried this key, on 2026-01-12 at 09:53 UTC:
            2026-01-12 at 09:53 UTC GET /hooks/deploy from 203.0.113.9 (curl/8.5.0)
          Something read the secrets of a build of this project and tried this one. The key is
            handed to: ci.yml, job test; ci.yml, job deploy; ci.yml, job notify.
          Those jobs also hold, most powerful first: AWS_DEPLOY_KEY (cloud account), NPM_TOKEN
            (publishes packages or images), STRIPE_API_KEY (payments), ...
```

Choices made in step C:

- **No real credential, and nothing shaped like one.** The key does not start like a key of AWS, GitHub, npm or any other service, so no secret scanner of a provider reports it and no provider is asked about it. A test holds the beginnings of the well-known kinds against it.
- **It reads GitHub and never writes to it.** Storing a secret through GitHub's API would need a token that may write secrets, which is more than this tool has ever asked for. The person who runs it stores the key with the command they are given, and the tests fail on any request that is not a read.
- **It will not overwrite a real secret.** No key is made where a workflow file names a secret of that name or GitHub stores one. Without a token GitHub cannot be asked, and the plan says so beside the project.
- **A key is shown by one command only.** `trap value` prints it, for the command that stores it. The plan, the check and their JSON are made from records that hold no key, and tests search every output for the keys of the test.
- **Names that tools read by themselves are refused.** A trap under `DATABASE_URL` or `NPM_TOKEN` would be used by an honest build. The usual name is `DEPLOY_WEBHOOK_URL`, which the ranking of secrets takes for the least powerful kind, so that `scan` and `drill`, which do not know a trap from a real secret, never list it before one.
- **A record that was not read is not "no key was used".** `trap check` exits with 2 and says so in capitals when it could not read the listener's record, and also when the record says it had no room. It reads the record before it asks GitHub, so a key that was used is reported even when GitHub does not answer.
- **Limits against strangers.** The listener keeps the first 20 requests with one password and requests for at most 5,000 passwords, keeps only the plain letters of what was sent, and hands out its record only to whoever sends a reading password of 24 characters or more.
- **Retired keys still count.** `--replace` makes a new key and keeps the old one on record, so a request with a key that was stolen before it was replaced is still reported.

What it cannot do, which the check prints under every answer: it tells only when somebody, or a thief's tool, sends a request to the address. Malware that takes the npm and GitHub tokens of a build and leaves the rest springs no trap. Some tools do try what they find: the first Shai-Hulud worm ran the secret scanner TruffleHog and validated what it collected ([Wiz](https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack)), and TruffleHog tests an address that carries a password by requesting it ([its source](https://github.com/trufflesecurity/trufflehog/blob/main/pkg/detectors/uri/uri.go)); a test holds TruffleHog's pattern against the key. Whether the next thief does is not known, and a trap key has not been stolen in a real attack yet.

Tried on 2026-11-29 on two of the planted projects on GitHub, without a token, with the listener on the same computer: two keys were made in 2 requests and nothing was stored on GitHub; a request with one key was answered with 401, written down, and reported as USED with exit status 1; the other key was reported as NOT ARMED. Not tried: a key stored on GitHub and handed to real builds, and a listener on a server. With a token the check also asks GitHub whether the secret is stored, which has only been run against the stand-in in the tests.

Not built in step C: storing the secret or changing the workflow files for the team (a pull request); looking for a key in build logs and in public code, where malware that prints or publishes what it steals would leave it; a container and a host for the listener, as the checker has; an alert when a key is used, beyond the exit status of a scheduled check; checking on a schedule from a machine that does not hold the keys; keys for projects read from a folder on disk; and a key for each job, which would say which job was robbed.

How the activity record works (step D1):

The checks of step D read audit logs: GitHub's, and those of the clouds whose keys a build holds. Each log says the same six things in its own words, so the first step is one form for all of them. Step D1 adds no command and asks no service for anything; since step D5 `mad-act keyuse` reads logs with it. It is the code in `internal/activity`, the made-up logs in `testdata/activity`, and tests.

An event of the record holds:

| Field | What it holds | Example |
|---|---|---|
| `at` | When it was done, in UTC. | `2026-01-12T10:31:07Z` |
| `source` | The log it comes from: `github`, `aws`, `gcp`, `azure`, or `trap` for the record of a trap-key listener. | `aws` |
| `action` | What was done, in the words of the source, so that it can be looked up there. | `sts:GetCallerIdentity`, `git.push` |
| `account` | Who did it, as the source names them. Empty when the log does not say. | `arn:aws:iam::123456789012:user/ci-deploy` |
| `ip` | The address it was done from. Empty when the log gives none, or gives the name of a service in its place. | `203.0.113.66` |
| `resource` | What it was done to. | `acme/checkout-api`, `secret prod/payments-db` |
| `id` | The source's own name for the entry: for finding the whole entry there, and for telling a repeated entry from a second one. Left out when there is none. | |
| `key_id` | The name of the key it was done with, never the key (see below). Left out when the log names none. | `AKIAIOSFODNN7EXAMPLE` |
| `user_agent` | The program that did it, as it named itself. Left out when there is none. | `TruffleHog` |
| `refused` | `true` when the source says the action was turned down or failed. A refused action still shows that the key was tried. | |

A record is a text file with one event a line, as JSON, like the record of the trap-key listener. Two lines of a made-up record:

```
{"at":"2026-01-12T10:30:55Z","source":"trap","action":"trap-key.used","account":"","ip":"203.0.113.66","resource":"acme/checkout-api, secret DEPLOY_WEBHOOK_URL","key_id":"sha256:d2f9fa9d99bb...","user_agent":"TruffleHog"}
{"at":"2026-01-12T10:31:07Z","source":"aws","action":"sts:GetCallerIdentity","account":"arn:aws:iam::123456789012:user/ci-deploy","ip":"203.0.113.66","resource":"account 123456789012","id":"00000000-0000-4000-8000-000000000002","key_id":"AKIAIOSFODNN7EXAMPLE","user_agent":"TruffleHog"}
```

Where each field comes from:

| | GitHub audit log | AWS CloudTrail | Google Cloud audit logs | Azure activity log |
|---|---|---|---|---|
| `at` | `@timestamp`, else `created_at` | `eventTime` | `timestamp` | `eventTimestamp`, else `time` |
| `action` | `action` | the service of `eventSource`, a colon, and `eventName` | `methodName`, with the service before it when the method has no dot | `operationName` |
| `account` | `actor`, else `user` | the ARN, user name or ID in `userIdentity`; for a service of AWS, its name | `principalEmail` | `caller`, else the person or application in the claims |
| `ip` | `actor_ip` | `sourceIPAddress` | `callerIp` | `clientIpAddress`, `callerIpAddress`, else the claim `ipaddr` |
| `resource` | `repo`; else the team, the organisation, or the person the action was on | the first of `resources`; else a name in the request (role, secret, bucket, user and so on); else the account | `resourceName`, else the project | `resourceId`, else the scope |
| `key_id` | `hashed_token`, which is the SHA-256 of the token | `accessKeyId` | `serviceAccountKeyName` | none |
| `refused` | not in the log | an `errorCode` or `errorMessage` | a `status.code` other than 0 | a status of `Failed` |

Choices made:

- **The entries of a log are not copied.** Real logs hold real secrets. The answer to `AssumeRole` in CloudTrail carries a session token; an entry about a webhook on GitHub carries the webhook's address and its secret; an entry of Azure can carry the body of a request and of its answer. So a reader takes the fields in the table above and nothing else: the answer in a CloudTrail entry, the request and response in a Google entry and the properties in an Azure entry are never read. The sample logs hold a made-up secret in each of those places, and a test fails if one reaches the record, the list of entries that were not read, or a message.
- **What is taken is cleaned all the same.** A field for names can still hold a secret: a web address with a password or a signature in it, a token in a user agent. Each text is passed through a second guard that removes the user name, password and everything after the path of a web address; chat webhooks; `Authorization` headers; a value that its name says is a secret (see the next point); private keys; tokens that say what they are by how they begin (GitHub, npm, PyPI, GitLab, Docker Hub, Slack, Google, Stripe, signed tokens); a long number in hexadecimal that nothing says is a digest; and a long run of letters and digits that reads like a key. `[removed]` is left where something was taken out.
- **A value goes when its name says it is a secret and a sign gives it to the name (step D10).** The names are those with password, passwd, pwd, passphrase, passcode, secret, token, signature, credential or key in them, in capitals or small letters, and `pass` as a word of its own: `db_password`, `clientSecret`, `AccountKey`, `keyMaterial`. The signs are an equals sign (`AccountKey=...`), a colon that stands behind a quotation mark or before a space or a quotation mark (`"password":"..."`, `password: ...`), and a space when the name is written as an option of a command (`--password ...`). A colon with nothing around it is also how an ARN and the name of an operation are put together (`...:secret:prod/payments-db`, `secretsmanager:GetSecretValue`), so there the name has to end in the word and must not stand behind a colon itself: `password:...` goes, and those two stay. A space alone gives nothing to a name, because that is how the record itself names a secret (`secret prod/payments-db`, `user ci-deploy, AccessKey AKIA...`): the name of a secret is kept in the record and left out by the timeline. A value in quotation marks goes to its closing mark, and one behind a colon and a space to the next comma or semicolon, since a passphrase has spaces in it.
- **A long number in hexadecimal goes unless it says what it is (step D10).** Many keys are written as 32, 40 or 64 characters in hexadecimal, and so is the password of a trap key. Such a number of 32 characters or more is removed from the action, the account, the resource and the program. It stays behind `sha1:`, `sha256:` and the like when it has the length that digest has, because the SHA-256 of a thing names it and is not it; and it stays as the name of an entry (`id`), which is often such a number and has to tell two entries apart. A commit and the hash in the name of a file are such numbers too, and go with the rest.
- **A key is told from a name by how it changes, and by its small letters (step D10).** A run of 40 or more letters and digits that has capitals, small letters and digits is a key when it goes from one of the three to another at four characters in ten or more, as a random key does at about six in ten and a name made of words at two or three. One that changes less often, down to one in four, is still a key when its small letters stand one or two at a time, and not in words: that is how the secret key in AWS's own documentation reads. A key can stand behind the parts of a path and have a slash in it, so every run of whole parts is looked at. A key written in small letters and digits alone, or in capitals and digits alone, is one part of a path of 32 characters or more that goes from a letter to a digit or back at one character in five or more often. Of 2,000 made-up keys of each such kind, 95 in 100 or more are taken out.
- **A key is named, never kept.** `key_id` takes three forms and no other: the ID of an AWS access key (`AKIA...`), which AWS prints in its logs and console and which opens nothing without the secret half; the name Google gives a service account key; and `sha256:` with the SHA-256 of a token, which is how GitHub's log names a token and how the trap-key listener names a trap key. Anything else in that place is dropped, because it may be the key itself.
- **Writing and reading are strict.** The code that writes a record checks every event again and writes nothing when one holds something shaped like a secret, so a mistake in a later reader cannot put one on disk. The code that reads a record refuses a line with a field an event does not have, such as the whole entry of a log pasted in. Neither repeats the text it refuses in its message.
- **An entry that gave no event is counted.** A reader returns how many entries a log held and, for each that gave no event, its place and why (no time, no action, not an audit entry), with its time when it gives one and whether it is an audit entry at all. A check built on the record must say so, as `trap check` does for a record it could not read: an entry that was not read may be the one that mattered.
- **The action stays in the source's words.** `git.push` and `s3:PutObject` are what a person types into the search of GitHub or AWS to see the whole entry. The record does not sort actions into kinds of its own; which actions are a sign of theft is a question for the checks.
- **Trap keys are in the same record.** The requests in a listener's record that carried a trap key become events of the source `trap`, so the use of a trap key can stand beside what the real keys of the same build were used for a minute later.
- **Logs are read loosely, records strictly.** A log is taken as a list, as an object that holds the list (`Records` in CloudTrail), or as one entry a line; a time may be a text or a number; a field of an unexpected kind is left empty. Both forms of the Azure log are read, the one from its command line and the one it writes to storage.
- **One operation of Azure is one event (step D8).** For an operation that changes something, Azure writes an entry when it is begun (`Started`, `Accepted`, `In Progress`; `Start`, `Accept` when the log is sent to storage) and another that says how it ended. The entry of the start says nothing of the outcome: read as an event of its own, it said that an operation Azure refused went through, which made a key UNFAMILIAR that was only TRIED, and made an address that was only ever turned away a usual one. Where a file holds the outcome of an operation, the entries of its start give no event and are counted apart (`Starts`), so every entry is still an event, a start or not read. Two entries are one operation when they have the same `operationId`, or else the same `correlationId`, and the same operation, resource and caller: a deployment does many things under one ID. The IDs are compared and not kept. A start whose outcome the file does not hold stays an event, because something was begun, and reads as an action that went through; an outcome that could not be read hides no start.

Limits, known and accepted:

- The second guard knows shapes, not secrets. A secret of no known shape that is shorter than the ones it knows (under 40 characters with capitals, small letters and digits in it, under 32 in hexadecimal or in digits and letters of one kind), in a field that a log uses for names, would get through it, and so would a password that only a space parts from its name (`password hunter2`), which reads like the name of a secret, or one behind a name that has none of the words. The first guard, taking only fields for names, is the one that carries the weight.
- It can take a name for a key. A long name with no dots or dashes that mixes capitals, small letters and digits the way a random key does is replaced by `[removed]`, and so is a part of a path of 32 characters or more in small letters and digits that goes from one to the other as often as a key. A commit, a hash in the name of a file and any other number of 32 characters or more in hexadecimal are removed, and so is what follows `key:` or `token=` in a name that is no secret. The names that logs really hold (ARNs, Azure resource IDs, paths, user agents) are in a test and come through.
- An entry whose name something was removed from has no name to be told apart by: two of them are one only when nothing in them differs.
- Texts are kept as plain ASCII of at most 300 characters. Another character becomes `?`, and a longer text ends in `...`.
- GitHub gives the address of an action only where the organisation has switched that on, and its log does not say whether an action was refused.

Tried on the made-up logs only: 22 entries in five files and a listener's record give 21 events, in `testdata/activity/expected-activity.jsonl`. No real log has been read with it.

Not built in step D1: a command; reading a log from GitHub or a cloud directly; choosing which events are suspicious (an unfamiliar address, a time after the attack, an action that spreads it); matching an event to a secret of a build; a report for people; and logs of anything but GitHub, AWS, Google Cloud and Azure, such as the npm registry.

How the key-use check works (step D2):

After an attack the scan says which secrets were in reach. The next question is whether somebody else used them. Step D2 is the code that answers it from a record of activity (step D1). It is in `internal/keyuse`, with a made-up record in `testdata/keyuse` and tests. It asks no service for anything, and since step D5 `mad-act keyuse` runs it.

It is given four things: the record; when the incident began and when the time to check ends (when the keys were replaced, or when the logs were exported); the exposed keys, each as the logs name it; and which logs were read, with the time each covers and the entries of each that could not be read. A key is named by its ID (the ID of an AWS access key, the name of a Google service account key, or `sha256:` and the SHA-256 of a token), by the account it signs in as, or by both. For each key it then:

1. Finds the key's events: those of its source that carry its ID, and, when an account was given, those of that account that name no key.
2. Splits them at the time the incident began. What the key did before is what it usually does: the addresses it was used from and the accounts it was used by.
3. Judges each use at or after that time. A use from an address that is not among the earlier ones, or by an account that is not, is unfamiliar. A use from an earlier address and account is as before.
4. Gathers the unfamiliar uses by address and account, and for each such place says when it was first and last used, how many actions there were and how many of them were refused, what was done, and to what.
5. Checks what the logs of the key's source prove: whether they cover all of the time from the start of the incident to its end, and whether an entry that was not read may fall in that time. A key is said to be FAMILIAR or NOT USED only when they do.

The five answers for a key:

| Answer | What it means |
|---|---|
| UNFAMILIAR | After the incident began, something the key did went through, from an address or by an account it was never used from before. |
| TRIED | The same, and every such action was refused. Whoever tried holds the key; what it opens kept them out, or they asked for more than the key may do. |
| UNKNOWN | The record cannot say. The logs of the key's source do not cover all of the time from the start of the incident to its end, or hold an entry that was not read and may be a use of the key; or the key was used and the record shows nothing earlier to compare with; or the log gives no address. The finding names the parts of the time that are not covered and counts the entries. |
| FAMILIAR | The key was used, and only as before, and the logs cover all of the time. |
| NOT USED | The logs cover all of the time and show no use of the key. |

A made-up example, as the code returns it for the key of a cloud account (shortened):

```
"key":    {"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE"},
"state":  "UNFAMILIAR",
"before": {"events": 8, "first": "2026-01-05T09:10:10Z", "last": "2026-01-12T09:05:12Z",
           "addresses": ["198.51.100.7", "198.51.100.8"]},
"unfamiliar": [
  {"ip": "203.0.113.66", "new_ip": true, "used_trap_key": true,
   "events": 4, "refused": 1, "first": "2026-01-12T10:31:07Z", "last": "2026-01-12T10:36:15Z",
   "actions": ["sts:GetCallerIdentity", "iam:ListUsers", "secretsmanager:GetSecretValue", "s3:GetObject"]},
  {"ip": "192.0.2.44", "new_ip": true, "events": 1, "refused": 1, ...}
],
"as_before": 2
```

Choices made:

- **A refused request counts, and is counted apart.** A refused request from an unfamiliar address shows that someone there holds the key, so it flags the key. Each place says how many of its actions were refused, and a key whose unfamiliar actions were all refused is TRIED, not UNFAMILIAR: the person who has to act first wants to know which keys opened something.
- **A refused request makes nothing familiar.** Only what went through before the incident is what the key usually does. An address that was only ever turned away before the incident is still new when it gets through after it.
- **Nothing to compare with is UNKNOWN, not an alarm and not all-clear.** When the record shows no earlier use of a key, every later use would be "new". That is what happens when someone exports only the last day of a log, so the answer is UNKNOWN with the advice to read logs that start earlier, and the uses are listed.
- **Events can show that a key was used; only the logs can show that it was not.** NOT USED and FAMILIAR are said of the whole time from the start of the incident to its end, so the logs of the key's source must cover the whole of it, without a gap: a log that stops at noon says nothing about the afternoon. Where they do not, the answer is UNKNOWN, and the finding names each part of the time that no log covers. The first version said NOT USED as soon as the record held any later event of the source, which a log of the first ten minutes would satisfy.
- **What a log covers has to be said.** A log file does not say what time it was exported for. By itself it proves that it reaches from its first event to its last, and that is what the code takes when nothing else is said; a quiet afternoon after the last event is then not covered. Whoever exported the log by time can say the times asked for. Two files read apart each prove their own stretch, and the time between them is a gap.
- **An entry that was not read may be the use.** An entry of a log of the key's source that gave no event makes the answer UNKNOWN where it could hide a use: when it gives no time that could be read, or a time from the start of the incident to its end. An entry whose time is before the incident or after the end hides nothing of that time, and neither does a line that is no audit entry at all, such as a line of another log in the same file.
- **What was found stands.** A key that is UNFAMILIAR or TRIED stays so whatever the logs lack: the use is in the record. Its finding still names what is not covered, because more may be hidden there, and a key that is TRIED on partial logs may have got through where nobody looked.
- **A use without an address is not counted as usual.** GitHub gives the address of an action only where the organisation has switched that on. A use by the usual account with no address cannot be told from the key's usual use, and the key is UNKNOWN unless something else flags it.
- **A trap key decides what an address is.** An address that used a trap key is a thief's: nobody else has a reason to use one. From then on nothing from that address is familiar, also when the real key was used from it for weeks, as happens when malware runs on the build machine itself. A use of a real key from that address after it used the trap key is flagged even when it came before the time given for the incident, and marked as early: the theft began before that time.
- **The team's own addresses can be given.** Addresses the team names as its own are as before, also when the logs show none before the incident. They are for the office and for build machines whose addresses change.
- **An event that names a key belongs to that key only.** Two keys of one account are told apart by their IDs. The account alone finds a key only in the events that name no key, which is how the Azure log works, and GitHub's for what was done in the browser.
- **The SHA-256 of a token is one name in two spellings.** GitHub writes it in base64 and the trap-key listener in hexadecimal; they are compared as the same.
- **A key is looked for by its name, and a key given in place of its name is refused.** The ID, the account and the name the team gives a key are checked the way the record checks its texts, and the message does not repeat what was refused.

What it cannot tell, by how it works:

- **A thief who was there before the time given.** Whatever a key did before that time is "usual", unless the address used a trap key. The time should be the start of the attack, not the day it was noticed.
- **A thief who works from the build.** Malware that uses a key inside the build it runs in comes from the build machine's address, as the build does. Only a trap key tells the two apart.
- **Build machines whose addresses change.** Builds on machines that GitHub hosts come from many addresses. Without the team's own addresses given, their honest uses after the incident read as unfamiliar. GitHub publishes the ranges of its machines, and every other user's builds come from the same ranges, a thief's among them.
- **Keys made with a stolen key.** A thief who makes a new access key, takes a role or makes a new token then works with a key of another name. The check sees the making, as an action of the exposed key, and does not follow the new key.
- **Keys that live for one build.** A build that gets its cloud keys for one run (OIDC) uses a different key every time; there is no earlier use to compare with.
- **A wrong name.** A key whose ID is not in the record at all comes out NOT USED when the logs cover the time. Its finding shows that it was not used before either, which is the sign to check the ID.
- **A hole inside a log.** The check takes the word of whoever says what time a log covers. An export that silently lacks an hour, or a kind of event that the service was not set to record (AWS records reads of files only where that was switched on), cannot be seen from the file.

Tried on the made-up record only: 32 events, six exposed keys, one of each answer and UNFAMILIAR twice, in `testdata/keyuse/expected-findings.json`. No real log has been judged with it.

Not built in step D2: a command (the report for people is step D4, below); working out which secret of a build is which key in a log (the scan knows a secret by its name, such as `AWS_DEPLOY_KEY`; the logs know it by its ID); following keys made with a stolen key; telling a build machine from a thief by anything but the address and the account, such as the program that made the request or the hour; and the signs that the attack spread.

How the activity timeline works (step D3):

The key-use check answers for one key at a time. The person who has to respond also wants the story: what was done, in what order, from where. Step D3 is the code that writes it down: the actions in a record of activity (step D1) that stand out from what was done before the incident, the earliest first. It is in `internal/timeline`, the code that prints it for people is `internal/report/timeline.go`, and there is a made-up record in `testdata/timeline` with tests. It asks no service for anything, and since step D5 `mad-act keyuse` runs it. (The report of `mad-act report` has a timeline of the incident itself; this one is of what the logs say was done.)

It goes by seven things an event says about an action, and by nothing else:

| What | Field of the record |
|---|---|
| when it was done | `at` |
| which log says so | `source` |
| what was done | `action`: the name of the operation, and nothing after it |
| by which account | `account`, without what a word in it says is a secret or a key |
| from which address | `ip` |
| to what | `resource`, without the name of a secret or a key (see below) |
| whether it was refused | `refused` |

It takes nothing from `key_id` (which key an action was done with), `user_agent` or `id`, and it is not told which keys were exposed. So a timeline can be pasted into a ticket or sent to people who should not learn the names of the team's secrets, and nothing in it helps anyone to find a key.

Two guards keep secrets out of it, one after the other:

| Guard | What it does with what it finds |
|---|---|
| The check of the record (step D1), on every text of every event, `key_id`, `user_agent` and `id` among them: is anything shaped like a secret or an access token? | The event is refused and no timeline is made. The message names the event and the field, and does not repeat what was found. |
| The timeline's own, on the three texts it keeps: the name of a key, the name of a secret, and whatever a word such as `password` says is one | It is left out, and the line says so: `[removed]` in the text, or "name left out" for a resource. |

The first is the record's rule, unchanged: a record never holds a token, a password in a web address or a private key, and neither does anything made from one. The second is there because the record does keep the names keys go by (the ID of an access key, the SHA-256 of a token, `secret prod/payments-db`), and the timeline keeps none of them.

It is given three things: the record; when the incident began and when the time to check ends; and which logs were read, with the time each covers. The team's own addresses can be given as well. These are what the key-use check is given, without the keys.

An action is in the timeline for one of five reasons, and a line can have more than one:

| Reason | What it means |
|---|---|
| trap key used | The action is the use of a trap key. |
| address used a trap key | It was done from an address that used a trap key. |
| new address | Before the incident began, the log shows nothing done by this account from this address. For an account the log does not show before, and for an action that names no account: nothing done by anyone from this address. |
| new account | The log shows nothing done by this account before the incident began. |
| no address | The log gives no address for the action, and the account did nothing like it before. It could not be compared. It is listed, and is not called suspicious. |

Each action that is listed is also sorted. Most of what a thief does with a stolen key ends when the key is replaced: reading a secret, fetching files, asking who they are. Four kinds of action do not, because what they make or change is still there afterwards, or reaches the people who use what the team makes. A line of one of these kinds says which:

| Kind | What was done | Why it spreads the attack |
|---|---|---|
| new key | A key, a token, a password or a login was made, or one from outside was let in. | Whoever holds it gets in without the stolen key. |
| new member | A person, an account or an app was added, invited or made, or was given a role. | Someone new can act in the team's name. |
| code push | Code was pushed to where the team keeps it, or put where the team's code runs. | The next build, or the running service, does what the thief wrote. |
| package release | A package or an image was published under the team's name. | Everyone who installs it gets it: this is how one poisoned package becomes the next. |

The kind is told from two things: which log the action is from, and the name of its operation. The operations are a list in `internal/timeline/spread.go`, by the names each service documents for its log:

| Log | new key | new member | code push | package release |
|---|---|---|---|---|
| GitHub | `public_key.create` (an SSH key or a deploy key), `personal_access_token.access_granted`, `org_credential_authorization.grant`, `ssh_certificate_authority.create`, `oauth_application.generate_client_secret` | `org.add_member`, `org.invite_member`, `org.restore_member`, `org.add_outside_collaborator`, `repo.add_member`, `repository_invitation.create`, `team.add_member`, and an app let in: `integration_installation.create`, `org.oauth_app_access_approved` | `git.push`, `pull_request.merge` | `packages.package_published`, `packages.package_version_published` |
| AWS | `iam:CreateAccessKey`, `iam:CreateServiceSpecificCredential`, `iam:UploadSSHPublicKey`, `iam:UploadSigningCertificate`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `ec2:CreateKeyPair`, `ec2:ImportKeyPair` | `iam:CreateUser`, `iam:CreateRole` | `codecommit:GitPush`, `lambda:CreateFunction20150331`, `lambda:UpdateFunctionCode20150331v2` | `codeartifact:PublishPackageVersion`, `ecr:PutImage` |
| Google Cloud | `google.iam.admin.v1.CreateServiceAccountKey`, `google.iam.admin.v1.UploadServiceAccountKey`, `google.api.apikeys.v2.ApiKeys.CreateKey` | `google.iam.admin.v1.CreateServiceAccount`, `cloudresourcemanager:SetIamPolicy`, `google.iam.admin.v1.SetIAMPolicy` | Cloud Run: `google.cloud.run.v1.Services.CreateService` and `ReplaceService`, `google.cloud.run.v2.Services.CreateService` and `UpdateService` | `artifactregistry:Docker-PutManifest` |
| Azure | `Microsoft.Storage/storageAccounts/regenerateKey/action`, `listAccountSas/action` and `listServiceSas/action`; `Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write`; `Microsoft.Compute/sshPublicKeys/write` and `generateKeyPair/action`; `Microsoft.ContainerRegistry/registries/regenerateCredential/action`, `generateCredentials/action` and `tokens/write` | `Microsoft.Authorization/roleAssignments/write`, `Microsoft.ManagedIdentity/userAssignedIdentities/write` | `Microsoft.Web/sites/publish/action`, `extensions/write`, `deployments/write`, `sourcecontrols/write` (each also under `slots/`) and `functions/write` | `Microsoft.ContainerRegistry/registries/push/write`, `importImage/action` |

Every other operation is of no kind: `git.clone`, `sts:GetCallerIdentity`, `s3:GetObject`, `iam:ListUsers`, `secretsmanager:GetSecretValue`, and also what undoes one of the four, such as `iam:DeleteAccessKey` and `org.remove_member`. A refused action keeps its kind and is not said to have spread anything: the thief tried, and nothing was made. As JSON a line of a kind has `"could_spread": "new key"` (or `new member`, `code push`, `package release`) next to `refused`; a line of no kind has no such field.

The kind sorts the lines that are in the timeline. It does not put a line there and does not take one out: which actions are listed, and why, is decided as before, by the account and the address.

Then it says for each source what its log shows:

| Answer | What it means |
|---|---|
| SUSPICIOUS | The timeline holds an action of this source that stands out. |
| UNKNOWN | It holds none, and that does not show there was none: the logs of the source do not cover all of the time from the start of the incident to its end, or hold an entry that was not read; or there is nothing earlier to compare with; or some actions could not be compared; or the log gives no addresses at all. |
| AS BEFORE | The logs cover all of the time, and everything in them was done by an account and from an address that the log shows before. |

A made-up example, as it is printed (shortened; the whole is `testdata/timeline/expected-timeline.txt`):

```
Suspicious activity since 2026-01-12 at 09:35 UTC: 19 actions stand out, 4 of them refused.
  From 3 addresses, by 5 accounts. The first on 2026-01-12 at 10:30:55 UTC, the last on
  2026-01-12 at 12:20:00 UTC. Checked to 2026-01-12 at 18:00 UTC.
  3 of the actions listed may have spread the attack: 1 new member and 2 code pushes. What such
  an action made or changed is still there when the stolen keys have been replaced. 1 more of
  such a kind was refused: 1 new member.

SUSPICIOUS  aws     10 of 14 actions stand out, 2 refused. Compared with 11 actions before the
                    incident, from 2026-01-05 on.
UNKNOWN     gcp     The logs of this source that were read do not cover the whole time from the
                    start of the incident to its end: what was done in the rest would not show.
                    No log covers: from 2026-01-12 at 12:00 UTC to 2026-01-12 at 18:00 UTC.

2026-01-12, times in UTC

  10:30:55  trap    the trap key of acme/checkout-api was used
                    from 203.0.113.66
  10:31:07  aws     sts:GetCallerIdentity on account 123456789012
                    by arn:aws:iam::123456789012:user/ci-deploy from 203.0.113.66
                    this address used a trap key; new address for this account
  10:31:30  aws     iam:ListUsers on account 123456789012 (REFUSED)
  10:32:12  aws     secretsmanager:GetSecretValue on a secret or key (name left out)
  10:34:52  github  git.push on acme/checkout-api
                    by acme-build-bot from 203.0.113.66
                    this address used a trap key; new address for this account
                    MAY HAVE SPREAD: code push
  10:36:15  aws     s3:GetObject on arn:aws:s3:::acme-builds/releases/checkout-api.tgz,
                      arn:aws:s3:::acme-builds/releases/billing-api.tgz,
                      arn:aws:s3:::acme-builds/releases/web-shop.tgz and 2 more (5 times, until
                      10:36:25)
  10:40:00  github  org.add_member on acme, user new-helper-9
                    by acme-build-bot
                    not compared: no address, and this account did nothing like it before
                    MAY HAVE SPREAD: new member
  10:42:30  azure   Microsoft.Authorization/roleAssignments/write on
                      /subscriptions/00000000-0000-4000-8000-000000000001 (REFUSED)
                    by 3f2a1b0c-0000-4000-8000-0000000000aa from 203.0.113.66
                    this address used a trap key; new address for this account
                    tried, and refused: new member
```

Choices made:

- **Only what an event says about the action is read.** One function takes an event apart, and it names seven fields and no other. One test changes the key, the program and the entry name of every event of the made-up record and gets the same timeline; another reads the source code and fails if a second function is given an event, if a field outside the seven is read, or if the code uses anything of the key-use check but its times and logs. A third fails when the record gains a field that nobody has put with the seven or with the three.
- **A record with a secret in it gives no timeline.** Every event goes through the record's check before anything is taken from it. Events that come from a log reader or from a record file have passed it already; events put together by hand have not, and one of them with a token in its account, or in its `user_agent`, which the timeline would never show, stops the whole timeline. That is on purpose: the token is in the record, and the record is what has to be cleaned. Cleaning it quietly would hide that.
- **The name of a secret or a key is left out of a resource.** The record keeps what an action was done to, and for some actions that is a secret: `secret prod/payments-db`, a key of AWS's key service, the secret a trap key is stored as. The timeline keeps where the thing is and drops its name: `acme/checkout-api, secret DEPLOY_WEBHOOK_URL` becomes `acme/checkout-api`, `arn:aws:kms:eu-west-1:123456789012:key/0a1b...` becomes `arn:aws:kms:eu-west-1:123456789012`, and `secret prod/payments-db` becomes nothing, with a mark that a name was left out. The cut is made at the first part of the resource that is, or ends in, one of the words secret, key, token, password, passwd, pwd, passphrase, passcode, credential and parameter, in the singular or the plural, also as a log writes its fields (`secretId`, `keyName`), and at the word `pass`. The parts are whatever stands between signs and spaces, so `{"password":"..."}` and `AccountKey=...` are cut like `password: ...`. Since step D9 a field that is written in one word with more after the naming word is cut too: `secretBinary`, `clientSecretBase64`, `apiTokenV2`, `accessTokenExpiresAt`, `privateKeyData`. A word that begins with a small letter is taken apart where a capital begins its next word, and counts when one of its words before the last is a naming word. A word that begins with a capital is the name of a product or a role and is not taken apart, so `.../providers/Microsoft.KeyVault/vaults/prod-vault` stays whole; so does `keyRings/...`, which is where Google keeps keys and not the name of one. An `@` ends a part like any other sign, so `apiToken@...` is cut, unless the name of a host follows it: an address such as `deploy-key@acme-prod.iam.gserviceaccount.com` is one part.
- **Whatever has the form of a key's name is left out of all three texts.** The ID of an AWS access key or session, a digest that says what it is (`sha256:...`, the fingerprint of an SSH key), the public half of an SSH key and the end of the name Google gives a service account key: in a resource the cut is made there, and in an action or an account `[removed]` stands in its place. A long number in hexadecimal with nothing that says what it is (32 characters or more) is replaced where it stands in all three, because the SHA-256 of a token, the ID of a Google key and the password of a trap key are such numbers.
- **An action is the name of an operation, and nothing after it.** The action stays in the source's words, so `secretsmanager:GetSecretValue` and `Microsoft.Storage/storageAccounts/listKeys/action` still say that a secret was read and keys were listed: nothing is cut out of a name. A name is one word of letters, digits and `. : / _ -`. Anything after it is no part of a name, so `sts:GetCallerIdentity` followed by a space and more becomes `sts:GetCallerIdentity [removed]`.
- **An account is kept up to the word that announces a secret.** Who acted is a name, also when the name has such a word in it: `deploy_key`, `user/key-rotator` and `deploy-key@acme-prod.iam.gserviceaccount.com` are kept whole. When something follows the word, it is removed: `dana password: ...` becomes `dana password:[removed]`. The session of a role called `secrets-reader` goes the same way, and the role is still compared as one account. Since step D9 a field with more after its naming word and a value behind an `@` go that way too: `dana secretBinary ...` becomes `dana secretBinary [removed]`, and `dana apiToken@...` becomes `dana apiToken [removed]`. The session of a role whose name begins with a capital stays, as in `.../AWSReservedSSO_SecretsReader_0a1b2c3d/dana@example.com`.
- **An account is compared with its own addresses.** The key-use check asks where a key was used from. With no key to go by, the timeline asks where an account acted from: an address that another account of the team used before is still new for this one.
- **A role under another session name is the same account.** AWS names a role that was taken on with the session it was taken on for, and builds give every run its own session name. Compared as written, every build would be a new account. The session name is left out of the comparison and stays in the line.
- **Refused actions are listed and marked, and make nothing familiar.** As in the key-use check, only what went through before the incident is what is usual. The first line of the report says how many of the actions that stand out were refused; there is no answer of its own for "all refused".
- **Without an address, the same action by the same account is as before, and anything else is listed as not compared.** Some entries never have an address: what a service of AWS does by itself, and everything on GitHub where the organisation has not switched addresses on. An action without one is taken as usual only when the same account did the same action without an address before the incident; the source then says how many were taken as usual that way. Any other is put in the timeline with "no address", and the source is UNKNOWN unless something else stands out. A source whose log gives no address anywhere is UNKNOWN even when every action matches: an account and an action are too little to say "as before" of.
- **Nothing earlier to compare with is UNKNOWN, and the log is not listed whole.** When the record shows nothing before the incident for a source, every later action would be "new". The source is UNKNOWN with the advice to read logs that start earlier, and only what came from an address that used a trap key is listed.
- **A trap key decides what an address is,** as in the key-use check: from the moment an address uses one, nothing from it is as before, also before the time given for the incident (such lines are marked, and the first lines of the printed report say how many of the actions that stand out are from before that time), and also from the team's own addresses. What the address did before it used the trap key is what is usual.
- **AS BEFORE is said only of time the logs cover.** The same code as in the key-use check works out which parts of the time from the start of the incident to its end no log of a source covers, and which unread entries may fall in it. Where something is left open the source is UNKNOWN, the report begins "Not known whether anything suspicious was done", and "No suspicious activity" is printed only when every source that was read is AS BEFORE. What was found stands whatever the logs lack, and the source names what is not covered. With no log at all, nothing is said to be quiet.
- **The kind of an action is told from a list of operations, by their whole names.** A word in a name is not enough: `kms:GenerateDataKey` makes a key many times an hour and spreads nothing, and `iam:GetAccessKeyLastUsed` makes none. So each log has its own list, a name counts only as a whole (in capitals or small letters, because Azure writes one operation both ways), and an operation of one log is nothing in another. When something stood after the name and was removed, the name still counts: `iam:CreateAccessKey [removed]` is a new key. A test goes through one action of each kind for each log, about sixty ordinary and nearly-right names that must be of no kind, and every name of the list.
- **The kind decides nothing about what is listed.** A test makes one record twice, once with a new key, a new member and a push in it and once with harmless actions in their places, and gets the same timeline but for the names and the kinds; a new key made from the build's own address is as before and is not listed (since step D6 it is kept apart from the lines). The key-use check is not touched and reads the same record as it did.
- **A role given counts as a new member, and code put where it runs counts as a push.** The clouds have no "member": someone new gets in by a new user, a new service account or a role given to them, so those are the new members there. And a thief with a cloud key does not push to a repository; they change what runs, so a new version of a function or a web app is sorted with the pushes.
- **A refused action keeps its kind.** That a thief tried to make a key says what they were after. The report counts it apart ("1 more of such a kind was refused") and prints "tried, and refused" under it, not "may have spread".
- **An action without an address keeps its kind too.** A member added on GitHub with no address is listed as not compared, and is not called suspicious; it is still a new member, and the report counts it with what may have spread.
- **Nothing is said when no action is of a kind.** "Nothing spread" would be said of a list of operations, not of what happened, so a timeline with no such line says nothing about spreading.
- **The order does not depend on how the events came.** Actions are put in the order of their times, and actions of one moment in one fixed order.
- **The print folds repeats; the data does not.** Two hundred files fetched one after another by one account from one address are one entry in the printed report, with the first three files named, the count and the time of the last. As JSON every action is a line of its own.

What it cannot tell, by how it works:

- **Which key.** A line says that an account acted from a new address, not that a stolen key was used. A colleague on a train, a new colleague and a build machine with a new address are listed like a thief. The key-use check, which is told the exposed keys, narrows it down; the timeline is the wider net.
- **What the action means, beyond the four kinds.** It marks the four kinds that spread an attack and sorts nothing else into harmless and dangerous: reading a secret, listing the keys of a storage account and adding a webhook are of no kind, and a thief's harmless first question is listed like their theft. An account that acts from its usual address and does something it never did, such as making a new key, is still not listed: the kind sorts the lines. Since step D6 such an action is kept apart from them, and is not said to be suspicious.
- **An operation that is not on the list.** Each service has thousands of operations and adds more. One that makes a key or publishes a package under a name the list does not have is of no kind, so a timeline without a marked line does not show that nothing spread. A file put in a bucket that the team's releases are fetched from is `s3:PutObject` like any other file.
- **What the logs do not hold.** Publishing to npm, PyPI or another public registry is in none of the four logs, and neither is a release made on GitHub: its audit log has entries for GitHub Packages only. The package release that matters most after a poisoned package, a new version of the team's own package on npm, has to be looked for at the registry.
- **Whether a role was given or taken away.** `SetIamPolicy` and a role assignment say that who may do what was changed, not how. Both are sorted as a new member.
- **The limits of the key-use check apply:** a thief who was there before the time given, malware that works from the build machine (unless it used a trap key), build machines whose addresses change, and a hole inside a log.
- **A name or a password that no word announces.** The name of a secret is left out by the word before it or by its form, not by knowing the secret. A file in a bucket that happens to be a key file keeps its name, a password that stands alone in a text reads like any other name, and so does one written into the name of an operation or joined to its word (`password-...` in an account). A project called `monkey` loses its name, because the word ends in "key", and a commit loses its number, because it is a long number in hexadecimal. A field with more after its naming word is found only as programs write it, with a small letter first and a capital at each next word: `SecretBinary`, `SECRETBINARY` and `secretbinary` read like `SecretsReader` and `KeyVault`, the names of a role and a product, and what follows them stays. Behind an `@`, a value that reads like the name of a host (`apiToken@abc.example`) is taken for the rest of an address and stays. And step D9 cuts more than was cut before: a project called `tokenRefresher` loses its name like `monkey`, and the session of a role called `ciTokenBroker` is removed.
- **An event that is in the record twice** is in the timeline twice, and twice among what step D6 keeps apart. Without the entry's own name the timeline cannot tell a repeat from a second action, so the record has to be made of each event once before it is given. `mad-act keyuse` does that.

Tried on the made-up record only: 45 events give a timeline of 20 lines, in `testdata/timeline/expected-timeline.json` and, as printed, `expected-timeline.txt` (42 events and 17 lines until step D11, which added what the new member did). Four of the lines are of a kind: the thief's push, the member added without an address, the role the thief asked for and was refused, and the push of the member that was added. A new key and a package release are tried in small made-up records in the tests. No real log has been read with it: the names of the operations were taken on 2026-11-29 from what GitHub, AWS, Google and Microsoft document for their logs, and none was seen in a log of our own.

Not built in step D3: a command; looking for the four kinds among the actions that are not listed (it is step D6, below), and for new versions of the team's packages at the registries, which is the rest of what "signs it already spread" needs; following what a new key or a new member did afterwards (it is step D11, below); telling a build machine from a thief by the program or the hour; and reading the logs from the services directly. For the timeline, the key-use check gained two small entrances to code it already had (are the options valid, what do the logs of a source leave open), and what it answers is unchanged.

How the key-use report works (step D4):

The key-use check (step D2) answers for one key at a time, and the timeline (step D3) tells what was done in what order. Whoever has to respond needs both on one page, and needs to know how they fit: which of the actions that stand out were done with a key on the list, and which were not. Step D4 is the code that makes that page. It is `NewKeyUse`, `KeyUseText` and `KeyUseJSON` in `internal/report/keyuse.go`, with tests on the made-up record of the timeline and its six exposed keys. It asks no service for anything, and since step D5 `mad-act keyuse` prints it.

It is given what the two are given, once: the record; the exposed keys, as the logs name them; when the incident began and when the time to check ends; which logs were read, with the time each covers; and, if the team wants, its own addresses. The key-use check and the timeline are each run on that, unchanged, so the two parts cannot disagree about the time, the logs or what a trap key means.

The report has three parts, in this order:

| Part | What it says |
|---|---|
| The first lines | For the keys: the answer that needs attention soonest ("2 of 6 were used from an address or by an account that is new for them"), and how many keys have each answer. For the logs: the first lines of the timeline as they are, with what may have spread. Then how many of the listed actions were done with an exposed key and how many with none. |
| Exposed keys | One entry for each key, the one that needs attention soonest first: its answer, how often it was used and how often before, each address and account that is new for it, what was done from there, how many of its uses are in the timeline, and whether those may have spread the attack. |
| Suspicious activity | The timeline of step D3: what the logs of each source prove, then the actions in the order they happened. Under each action stands the exposed key it was done with, or "none of the exposed keys". |

Where the two meet:

| What | How it is told |
|---|---|
| Which exposed key a listed action was done with | The timeline says which event of the record each of its lines is, and the key-use check is asked which keys that event is a use of: the key the log names for it, or, when the log names none, the keys that sign in as its account. Mostly that is one key or none. Azure's log names no key, so two keys that sign in as one account are both named ("A or B"). |
| An action done with none of the exposed keys | It is marked, and the first lines count such actions: "it may be a colleague, or a key that is not on the list". This is how a key that nobody knew was exposed shows up. |
| A use of a key from before the time given for the incident | Both parts judge such a use when it came from an address that had used a trap key, from the moment the address first did. The key says so in its first sentence ("Used 2 times since the incident began, and 1 time before the time given for it, from an address that had used a trap key"), its place counts it, and its line in the timeline is marked. |
| How many uses of a key are in the timeline | Counted for each key and for each address and account it was used from. A use that is new for the key and not for its account (the account acted from that address before, with another key) is not a line of the timeline; the entry says "not in the timeline" and still names what was done. |
| Whether a key may have spread the attack | From the kinds of its lines in the timeline (step D3): "MAY HAVE SPREAD: 1 new member and 1 code push" under the key, or "Tried, and refused" when every such action was refused. The operations of each address are also named with their kinds, so a new key made from an address that is not in the timeline is still marked. |

What it takes from the key-use findings, and what it leaves behind:

| Of a finding | In the report |
|---|---|
| the name the team gave the key, and its source | as given. The name has to be a name: a key called by its own ID, by a digest or by something shaped like a secret gives no report, and neither do two keys with one name |
| the answer, the reason when it is UNKNOWN, the counts, the times, what the logs do not cover | as they are |
| the addresses | as they are |
| the accounts | as a timeline keeps an account: without what a word in it says is a secret or a key |
| the operations | as a timeline keeps an action: the name, and nothing after it |
| the ID of the key (`key_id`) | left behind |
| what the operations were done to (`resources`), which names secrets | left behind; a listed action says where, without the name |
| the programs that did them (`user_agents`) | left behind |

So the whole report is held to what the timeline is held to. A record with something shaped like a secret in any field of any event gives no report, and the message names the event and the field and does not repeat what was found. As JSON the timeline part is the timeline's own JSON with `exposed_keys` added to a line that has any, and a test fails when the two differ in anything else.

A made-up example, as it is printed (shortened; the whole is `testdata/keyuse-report/expected-report.txt`):

```
Exposed keys since 2026-01-12 at 09:35 UTC: 2 of 6 were used from an address or by an account
  that is new for them. Checked to 2026-01-12 at 18:00 UTC.
  Of the 6 keys: 2 UNFAMILIAR, 1 TRIED, 2 UNKNOWN, 1 NOT USED.
Suspicious activity since 2026-01-12 at 09:35 UTC: 19 actions stand out, 4 of them refused.
  3 of the actions listed may have spread the attack: 1 new member and 2 code pushes. What such
  an action made or changed is still there when the stolen keys have been replaced. 1 more of
  such a kind was refused: 1 new member.
  Besides the use of the trap key: 16 of the actions listed were done with an exposed key, and
  say which. 3 were done with none of the keys that were given: it may be a colleague, or a key
  that is not on the list.

Exposed keys

UNFAMILIAR  RELEASE_BOT_TOKEN (github)
            Used 4 times since the incident began: 2 from an address or by an account that is
            new for it, 1 that could not be compared, 1 as before. Before the incident: 3 uses
            from 2 addresses, from 2026-01-06 on.
            - from 203.0.113.66 by acme-build-bot: 2 actions, on 2026-01-12 from 10:31:40 to
                10:34:52 UTC; new address for this key; this address used a trap key
                did: git.clone, git.push; of a kind that spreads an attack: code push
            - with no address by acme-build-bot: 1 action, on 2026-01-12 at 10:40:00 UTC; not
                compared: the log gives no address
                did: org.add_member; of a kind that spreads an attack: new member
            In the timeline: 3 of these 4 uses.
            MAY HAVE SPREAD: 1 new member and 1 code push.
NOT USED    AWS_BACKUP_KEY (aws)
            The record shows no use of this key, before the incident or since.
            The logs of this source cover all of the time, so it was not used.

Suspicious activity

SUSPICIOUS  github  6 of 8 actions stand out; 1 more could not be compared. Compared with 4
                    actions before the incident, from 2026-01-06 on.

2026-01-12, times in UTC

  10:34:52  github  git.push on acme/checkout-api
                    by acme-build-bot from 203.0.113.66
                    this address used a trap key; new address for this account
                    MAY HAVE SPREAD: code push
                    exposed key: RELEASE_BOT_TOKEN
```

Choices made:

- **Both parts are made by the code that makes them alone.** The report runs the key-use check and the timeline and adds nothing of its own to what either decides. A test compares the timeline inside the report with the timeline of the same record, line for line and as JSON, and the keys with the findings of the check; the expected files of steps D2 and D3 did not change.
- **A line is put with a key by the event it was made of, not by a guess.** The timeline gained one entrance, which says for each line which event of the record it is, and the key-use check one, which says whether an event is a use of a key. The timeline still reads nothing about keys: the report asks the check, with the event. Two actions of one second, by one account from one address, done with two keys, are told apart; a test tries that, and gives the events in another order.
- **The report itself reads no key.** Its code names no field that holds the ID of a key, a program, an entry of a log or what an action was done to, and its findings have no place for them. A test reads the source and fails if that changes.
- **Keys are called by the names they were given, and by nothing else.** The report is about the exposed keys, so it has to name them, and the name is what the team calls a key (`AWS_DEPLOY_KEY`). That is the one thing in it that a timeline alone does not have: who must not learn which keys were exposed gets the timeline of step D3.
- **The stricter rule wins.** The findings of step D2 keep the ID of a key, the programs and the resources; the timeline keeps none. A report that holds both follows the timeline.
- **The two parts may count differently, and say so.** A key is compared with its own earlier uses, an action with what its account did before. The first lines say that, each key says how many of its uses are in the timeline, and an address whose uses are not there says "not in the timeline". Nothing is moved from one part to the other to make the numbers agree.
- **The use of a trap key is done with no exposed key, and is not counted as such.** It is a line of the timeline with nothing under it, and the sentence about the keys begins "Besides the use of the trap key".
- **Without keys the report is the timeline.** With no key given it says so in its first line, and the rest is what step D3 prints, with nothing under the actions.
- **Actions that differ only in the key are two entries.** The print still folds repeats, and a repeat done with another key is not a repeat.

What it cannot tell, by how it works:

- **Everything the two parts cannot tell.** The limits of the key-use check and of the timeline apply, each to its part.
- **Which of two keys, where the log names none.** An action that the log gives an account for and no key is put with every exposed key that signs in as that account.
- **Whether an action "with none of the exposed keys" is a thief.** It may be a colleague on a new network. The report says that a key may be missing from the list; it does not say that one is.
- **What a key did where its uses are not in the timeline, beyond the names of the operations.** For those the report has the operations and their kinds, not the order, the times of each or which of them were refused.
- **Which key in the service a name stands for.** The report does not print the ID of a key, so the team has to know from its own list which key `AWS_DEPLOY_KEY` is.

Tried on the made-up record only: the 45 events of `testdata/timeline` and the six exposed keys of step D2 give the report in `testdata/keyuse-report`. Of the 19 listed actions that are not the use of the trap key, 16 were done with an exposed key: 10 with `AWS_DEPLOY_KEY`, 3 with `RELEASE_BOT_TOKEN`, 2 with `AZURE_CREDENTIALS` and 1 with `DOCS_TOKEN`. The other three are those of the member that the thief added, done with none of them (step D11). What the story does not hold (an action with a key that is not on the list, two keys in one second, two keys with one account, a use that stands out for the key and not for the account, a record or a key name that is refused) is in small made-up records in `internal/report/keyuse_test.go`. No real log has been read with it.

Not built in step D4: a command that reads exported logs and a list of exposed keys and prints this report (it is step D5, below); the report as a page or in Markdown; following what a new key or a new member did afterwards (it is step D11, below); and leaving the names of the keys out for readers who should not learn them.

How the key-use command works (step D5):

Steps D1 to D4 are code that a program has to call. Step D5 is the command that calls it. `mad-act keyuse` reads files, hands what is in them to the key-use report (step D4) and prints what comes back. It is `cmd/mad-act/keyuse.go`, with a reader for the list of exposed keys in `internal/keyuse/keys.go`. It asks no service for anything: the team exports its logs with the tools of GitHub and of the clouds, and the command is given the files.

A made-up example:

```
mad-act keyuse --since 2026-01-12T09:35:00Z --until 2026-01-12T18:00:00Z \
    --keys exposed-keys.json \
    --log aws=cloudtrail.json --log github=audit-log.json \
    --covers aws=2025-12-29T00:00:00Z/2026-01-12T18:00:00Z \
    --covers github=2025-12-29T00:00:00Z/2026-01-12T18:00:00Z
```

What it is given:

| What | How |
|---|---|
| What was done | `--log SOURCE=FILE`: an audit log that was exported to a file from GitHub, AWS, Google Cloud or Azure, read by the readers of step D1. Or an activity record, one event a line, as an argument. Both may be given, and several of each. An event that is there twice, because two exports overlap, is counted once. |
| The exposed keys | `--keys FILE`: JSON, a list with one entry for each key. An entry has a `name` (what the team calls the key), a `source` (the log that shows its use), and a `key_id` (what that log names the key by: the ID of an AWS access key, the name of a Google service account key, or `sha256:` and the SHA-256 of a token) or an `account` (the account it signs in as, for a log that names no key) or both. The key itself is never given. Without `--keys` the report is the timeline alone, and says so. |
| The time | `--since`, when the incident began, and `--until`, the end of the time to check. Both are needed. Each is a day (`2026-01-12`) or a moment (`2026-01-12T09:35:00Z`); a day is its first second for `--since` and its last for `--until`, in UTC. |
| What the logs cover | A log given with `--log` covers the time from its first entry to its last, and a record says nothing about what its logs cover. `--covers SOURCE=FROM/TO` says that the logs of a source hold everything from one moment to another, as an export that was asked for by time does. |
| The team's own addresses | `--own`, an address or a range, as often as needed. |
| The form | Text for people, or `--json`. |

What it answers is the report of step D4, unchanged, and an exit status:

| Exit status | When |
|---|---|
| 1 | An exposed key is UNFAMILIAR or TRIED, or the timeline is SUSPICIOUS. |
| 2 | Nothing was found, and a key or the timeline is UNKNOWN: the logs do not cover all of the time, an entry could not be read, or there is nothing earlier to compare with. The report is printed and says what is missing. Also when the report could not be made. |
| 0 | Every key is FAMILIAR or NOT USED and the timeline is AS BEFORE, which is said only when the logs cover all of the time. |

What it refuses, and what it never repeats:

| What it is given | What happens |
|---|---|
| A record in which a text of an event is shaped like a secret or an access token, or whose `key_id` is not the name of a key | No report. The message names the file, the line and the field ("line 4 is not an event of an activity record: its user_agent holds something shaped like a secret or an access token"), and not what was found. |
| A list of keys with an entry that has any field but the four (a `value`, a `secret`), a `key_id` that is not the name of a key, or a name or an account shaped like a secret | No report. The message names the entry by its place in the list ("exposed key 2 of the list") and repeats nothing of the list, not the name of the key either. |
| A key that is called by its own ID or by a long number, or two keys with one name | No report: the report prints the names. |
| An exported log that holds secrets, as real ones do (a session token in an answer, the secret of a webhook, a new key) | It is read. The readers of step D1 take only the fields that hold names, times and addresses and clean what they take, and the report keeps no ID of a key, no program and no name of a secret. A test reads the made-up logs, which hold a planted text wherever a real log holds a secret, and fails if one reaches what is printed. |
| Something that is not a time, a source or an address where one belongs on the command line, or the name of a file that cannot be opened | The message says which option it was ("--own number 2 is not an IP address or a range of them") and does not repeat what was typed: it may be a key that was put in the wrong place. |

The command writes no file and keeps nothing: what it read is gone when it ends.

Choices made:

- **The command decides nothing.** Which use of a key is unfamiliar, which actions stand out, which of them may have spread the attack and what is left out of a text are the work of steps D2, D3 and D4. A test runs the command on the made-up record of `testdata/timeline` with the list `testdata/keyuse-report/exposed-keys.json` and gets the two expected files of step D4, to the letter. The expected files of steps D2, D3 and D4 did not change.
- **UNKNOWN is exit status 2, not 0.** A script that reads only the exit status must not take "the logs do not show it" for "nothing was done". `mad-act trap check` does the same when its record could not be read. A line on stderr says why.
- **What a log covers is said to the second, and taken on the team's word.** `--covers` takes two moments and no day: an export made at two in the afternoon does not cover that day. It is refused for a source of which nothing was read, so a mistyped source cannot turn "no log" into "NOT USED". The command cannot check that an export holds everything of its time.
- **Each file proves its own stretch.** Two files of one export, given with `--log`, each cover the time from their first entry to their last, and the time between them is a gap, as in step D2. `--covers` says what the export covers as a whole.
- **Entries that were not read are named.** For each log the command says on stderr how many entries gave no event and why ("entry 7 has no time the tool can read"), without what the entry holds. Such an entry counts against the source in the report, unless it says that it happened outside the time to check, or is not part of an audit log at all.
- **A list of keys is as strict as the check.** The reader of the list refuses what the key-use check refuses, with the same reasons, and the check's own messages are as they were.

What it cannot tell, by how it works:

- **Everything steps D2, D3 and D4 cannot tell.** Their limits apply.
- **Whether `--covers` is true.** It is the team's statement about its export.
- **The use of a trap key, from the listener's record.** That record names a trap key by the SHA-256 of its password, and which project it belongs to is known to the keys that `mad-act trap` keeps. The command does not read them, so the use of a trap key comes in only as an event of an activity record.
- **Which key in the logs a secret of a build is.** The list of keys is written by hand.

Tried on the made-up logs only: the record of `testdata/timeline`, the exported logs of `testdata/activity`, and small records written out in `cmd/mad-act/keyuse_test.go` for logs that do not cover all of the time, refused actions, and secrets in a record, in the list and on the command line. No real log has been read with it.

Not built in step D5: reading the logs from the services directly; a command that writes an activity record; reading the listener's record of trap keys; exports in other forms than JSON, such as the CSV that GitHub's web page and the AWS console offer; working out the list of exposed keys from a scan; and the report as a page or in Markdown.

How the actions that do not stand out are looked through (step D6):

The timeline (step D3) lists what stands out: an action by an account or from an address that the log does not show before. Malware that runs on a build machine does not stand out. It acts by the build's account, from the build's address, and what it makes there (a second key, a new member, a changed release) is still there when the stolen keys have been replaced. Until this step, such an action was counted as "as before" and was nowhere in the report. Step D6 looks through the actions that are not listed for the four kinds of step D3 and keeps what it finds apart from the timeline. It is `internal/timeline/unlisted.go` and a few lines of `internal/timeline/timeline.go`, with the printing in `internal/report`.

What is kept apart:

| An action since the incident began that is a new key, a new member, a code push or a package release, and | Kept apart as |
|---|---|
| was done by an account and from an address that the log shows before, or from an address the team says is its own | "as before" |
| has no address, and the same account did the same without one before | "as before, by account only" |
| has nothing earlier to compare with, because the log of its source shows nothing before the incident | "nothing earlier to compare with" |

What is not:

| An action | Where it is |
|---|---|
| of one of the four kinds that stands out, or has no address and is unlike what its account did before | a line of the timeline, marked with its kind, as before |
| of no kind | nowhere, as before: it is counted for its source |
| whose name only reads like an operation of the list (`iam:CreateAccessKeys`, `git.pushed`, `CreateAccessKey` without its service), that undoes one (`iam:DeleteAccessKey`, `org.remove_member`), or that is an operation of another log (`git.push` in the log of AWS) | nowhere: it is of no kind |
| from before the time given for the incident | nowhere: it is what later actions are compared with. Once its address has used a trap key it is a line |
| from an address or by an account that was only ever refused before the incident | a line of the timeline: a refusal makes nothing usual |

The time of an action is compared with the start of the incident and with nothing else. An action in the record from after the end of the time to check is judged like the others and is kept apart when it is of a kind, also where the logs are not said to cover that time. The first lines of the printed report say how many of its actions, lines and kept apart together, are from after that end, and that nothing shows that nothing else was done then.

For each action that is kept apart the timeline holds what a line holds (when, in which log, the operation, the account, the address, where it was done, whether it was refused), its kind, and which of the three it is. As JSON it is the list `could_spread_not_listed`, beside `timeline`. The key-use report (step D4) adds the exposed key the action was done with, as it does for a line.

A made-up example, as it is printed at the end of the report of `testdata/keyuse-report`:

```
  Apart from the timeline: 1 action of a kind that spreads an attack was done as before, and is
  listed at the end: 1 code push.

Of a kind that spreads an attack, and not in the timeline

  These were done since the incident began and do not stand out: the account and the address are
  ones the log shows before, or the address is your own, or there was nothing earlier to compare
  with. They are not counted as suspicious. A build does such things every day, and malware on a
  build machine does them by the same account and from the same address: check that each one is
  known to you. Each says whether the log shows the same operation by the same account before
  the incident. One that it does not show is marked FIRST TIME: the account and the address are
  usual, and this is not what the account usually does.

2026-01-12, times in UTC

  09:53:30  github  git.push on acme/checkout-api
                    by acme-build-bot from 198.51.100.7
                    code push; as before
                    the log shows this operation by this account before the incident too
                    exposed key: RELEASE_BOT_TOKEN
```

Whether the account did the same before (step D7):

"As before" is said of the account and the address, and a build's account does many things from the build's address. A build that pushes code every day and makes a key for the first time an hour after the incident began is "as before" by that, and is not doing what it did before. So each action that is kept apart also says whether the log shows the same operation by the same account before the incident began:

| The log, before the incident began, | The action says | As printed |
|---|---|---|
| shows the same operation by the same account, gone through, from any address or from none | "done before" | "the log shows this operation by this account before the incident too" |
| shows things done at that source, and not this operation by this account | "not done before" | "FIRST TIME: the log does not show this operation by this account before the incident", and the first lines of the report say how many such actions there are |
| shows nothing done at that source | "nothing earlier to compare with" | nothing more: the action already says that it could not be compared |

As JSON it is `operation_before_the_incident` in each entry of `could_spread_not_listed`. It is said of the actions that are kept apart and of nothing else: the lines of the timeline, the counts and the state of each source, the answers for the keys and the exit status of `mad-act keyuse` are as they were. A test makes one record twice, once with the operation done before the incident and once with another harmless one in its place, and the two timelines differ in that word only.

- **The account is compared as the timeline compares it:** without regard to capitals, and a role of AWS without the name of its session. An action that names no account is compared with what anyone did, as its address is.
- **The operation is compared by its whole name,** without regard to capitals and without what the timeline removed after it, as the kind is told. What it was done to is not compared.
- **Only what went through before counts.** A try that was refused before the incident makes the operation no usual one, and neither does what an address did from the moment it used a trap key.
- **The address does not count.** The question is what the account does, and where it does it from is answered by "as before".
- **It holds nothing from the log.** It is one of three fixed texts, told from the name of the operation and the account, which the action holds already. Which key an action was done with is not read: the same operation done before with another key is the same operation.

Choices made:

- **It is a finding of its own, and decides nothing else.** The same code as before decides which actions are lines and counts each action for its source; this step is told of the ones that were not listed and keeps those of a kind. A test makes one record twice, once with a new key, a new member, a release and a push from the build's own machine and once with harmless actions in their places, and gets the same lines, the same counts and states of the sources and the same state of the report; the only difference is what is kept apart. The expected files of steps D3 and D4 gained the new list and the lines that print it, and lost nothing. The key-use check (step D2) was not touched, and its expected file is as it was.
- **Every action of a kind is in one place, once.** A test goes through a record and finds each action of one of the four kinds since the incident began either among the lines or among what is kept apart, and never in both.
- **It is not called suspicious.** A build pushes code and makes releases every day. The report says "not counted as suspicious" over the list and prints the kind without "MAY HAVE SPREAD". The state of a source stays AS BEFORE, "No suspicious activity" is still said when it was said before, and the exit status of `mad-act keyuse` does not change: a team whose builds push code would otherwise get an alarm at every run.
- **Why it is no line is said with it.** "As before" by an account and an address is stronger than "as before, by account only", and "nothing earlier to compare with" is no comparison at all. The three are kept, as the timeline itself tells them apart.
- **A refused action is kept apart too,** and is printed as "tried, and refused", as a line of such a kind is. It is kept apart for each of the three reasons, and whether it was refused changes nothing else: a test turns each action that is kept apart from gone through to refused and back, and the timeline differs in that word only. It is not counted with the refused actions of a source, which are those that stand out, and a key that tried something from the build's own machine and was refused stays FAMILIAR: TRIED is said of a try from an address or an account that is new for the key.
- **A refusal before the incident makes nothing usual.** An address, an account, or an action without an address that was only ever turned away before the incident is still new afterwards, as in step D3. What is done from there is a line and is not kept apart: "as before" means that something went through before.
- **The whole name of an operation, in its own log.** An action is kept apart for the name of one of the 66 operations of step D3, whole, in the log that operation belongs to. Capitals do not count, as Azure writes one operation in two ways, and what the timeline removed after a name does not count either. A name with a letter or a part more or less does: a test makes more than twenty-five such names of each operation, and none is kept apart.
- **An event that is in the record twice is kept apart twice,** as it is a line twice (step D3): the timeline does not read the entry's own name and cannot tell a repeat from a second action. `mad-act keyuse` makes the record of each event once before it is judged, so a log that is given twice, two exports that overlap and a record that is given beside the log it was made of give the same report, to the letter. Two entries with names of their own that say the same are two actions.
- **It is held to what a line is held to.** It is made of the same seven things an event says about an action, kept the same way: no ID of a key, no program, no entry name, and no name of a secret. A record that holds something shaped like a secret still gives nothing.
- **The print folds repeats, as for lines.** Twelve pushes by the build are one entry, with the count and the time of the last.

What it cannot tell, by how it works:

- **Whether an action that is kept apart is the build's or a thief's.** It says that the action was done and that nothing sets it apart. Somebody who knows the builds has to look.
- **Whether a first time is a thief's.** "FIRST TIME" says that the log does not show the operation by that account before the incident, and a log that begins a week earlier does not show what a build does once a month. It is a reason to look first, and no finding. The other way round, "done before" is said of the name of the operation: a push to another project, or a key made for another user, is the same operation; and what a thief did before the time given for the incident, from a usual address, is among what was done before.
- **An operation that is not on the list of step D3,** and what the logs do not hold: a release on npm or PyPI is in none of them.
- **An operation that a log writes under another name.** The name has to be the one on the list, to the letter. CloudTrail writes the operations of Lambda with a date (`lambda:UpdateFunctionCode20150331v2`), and the same operation under a later date, or without one, is of no kind. A service that renames an operation is missed until the list is changed. So a report with nothing kept apart does not show that no key was made and no code was pushed.
- **What was done before the time given for the incident.** If the theft began earlier, what a thief made then from a usual address is in the time that later actions are compared with.
- **The start of an operation whose outcome is in another file.** Azure's activity log holds an entry for the start of an operation and another for its outcome. Since step D8 the start gives no event where the same file holds the outcome, so the action is there once, with how it ended. A start whose outcome is in another file, or in none, is an event of its own and reads as an action that went through.
- **A repeat that does not say it is one.** Two copies of an event are one when they have the same entry name in the same log, or have no entry name and differ in nothing. An entry of a log and the same action written by hand into a record without its entry name are two actions. Code that calls the timeline itself, and not the command, has to make the record of each event once.
- **Whether a refused action was a thief's try.** A build whose key may not do something is refused every day, and it reads the same.
- **What is after the end of the time to check.** Such an action is kept apart when the record holds it, and the logs were not said to cover that time: that nothing else was done then is not shown.

Tried on the made-up records only. The record of `testdata/timeline` gives one such action, the build's own push at 09:53, done with `RELEASE_BOT_TOKEN`; all 66 operations of the list, the three ways an action is kept apart and what is not kept apart are in small made-up records in `internal/timeline/unlisted_test.go`. Four more groups of tests were added after the step, with no change to the code or to an expected file:

| What is tried | With what |
|---|---|
| Actions that were left out for each reason there is | a role taken on under a new session, a login in other capitals, an action that names no account, an IPv6 address, a log that stops early, a log with an entry that was not read, no log at all, the end of the time to check and the time after it. Each record is made again with harmless actions in the places of those kept apart, and gives the same timeline but for them |
| Refused operations | a refused action kept apart for each of the three reasons, refused and gone through in one moment, a refusal of no kind, and an address, an account and an action that were only ever refused before the incident |
| Names that only read like an operation | about 1,800 made-up names (a letter, a part or a mark more or less than each of the 66), 80 operations the four services do write that read, list or take away what an operation of the list makes, and each of the 66 in the three logs it does not belong to |
| Events that are there twice | every event twice, copies in another order and with their time told in another zone, the same entry name in one log and in two, and the record of `testdata/timeline` given twice, which gives the expected files of steps D3 and D4 to the letter |

They are in `internal/timeline/unlisted_test.go`, at the ends of `internal/report/timeline_test.go` and `internal/report/keyuse_test.go` for what is printed and for what is said of the keys, and in `cmd/mad-act/keyuse_test.go`, where the command reads four made-up logs as GitHub, AWS, Google Cloud and Azure export them, each saying in its own way that an action was refused. Thirty mistakes were put into the code by hand, one at a time, and each made one of these tests fail. No real log has been read with it.

Not built: comparing what an operation was done to with what it was done to before; a count of what is kept apart for each source and each key; putting together the start of an operation of Azure with an outcome that is in another file; new versions of the team's packages at the registries; and following what a new key or a new member did afterwards, which is step D11, below.

How a new key or a new member is followed (step D11):

A new key and a new member are what a thief leaves behind: they are still there when the stolen keys have been replaced. Steps D3 and D6 find the action that made one, as a line of the timeline or kept apart from it, and stop there. What such a thing is worth shows in what was done with it. Step D11 reads, from what the making action was done to, which account it added or made a key for, and lists what the record shows that account doing from then on. It is `internal/timeline/follow.go`, a third finding beside the lines and what is kept apart: `new_keys_and_members` as JSON, and "What a new key or a new member did afterwards" as the last part of the printed timeline and of the report of `mad-act keyuse`.

Which account is followed:

| Log | The making action names an account when it was done to | A later action is by that account when |
|---|---|---|
| GitHub | a person: `acme, user new-helper-9`, as the record writes an action of an organisation that was done to someone | its login is the same, whatever its capitals |
| AWS | a user or a role by its name (`user ops-helper`, `role deploy-admin`), or by its ARN | it was done by that user, under any path, or by that role taken on, under any session, in the same AWS account |
| Google Cloud | a service account by its address, after `serviceAccounts/` | it was done by that address |
| Azure | nothing that a later action is done by | never |

A made-up example, as it is printed at the end of `testdata/keyuse-report/expected-report.txt` (without the paragraph that explains it):

```
What a new key or a new member did afterwards

  new-helper-9 (github)
    Added by org.add_member on 2026-01-12 at 10:40:00 UTC, done by acme-build-bot. That action
      is in the timeline.
    The record shows nothing done by this account before that, and 3 actions from then on, all
    of them in the timeline.

2026-01-12, times in UTC

  10:46:10  github  git.clone on acme/checkout-api, acme/billing-api (2 times, until 10:47:05)
                    by new-helper-9 from 203.0.113.66
                    in the timeline
                    none of the exposed keys
  11:15:30  github  git.push on acme/billing-api
                    by new-helper-9 from 192.0.2.44
                    code push; in the timeline
                    none of the exposed keys
```

Choices made:

- **The account is followed, and not the key.** The timeline reads nothing about which key an action was done with (step D3), and no log says which key was made in a form the record keeps: AWS puts the ID of a new key in its answer, and the answer is never read, because the secret half of the key is in it too. For a new member that is no loss: what follows is what the member did. For a key that was made for an account that was there before, what follows is everything that account did from then on, with the new key or with an old one. The entry says how many actions the record shows by the account before, and "so it was there already".
- **In the key-use report, each action that follows says which exposed key it was done with,** as a line does, and the key-use check tells it, not this step. An action by an account that was given a key, done with "none of the exposed keys", was done with a key that is not on the list, and the new key is such a key. That is as near as the report comes to the new key.
- **The making actions are ones the report holds already:** the lines of the timeline and the actions kept apart from it (step D6) that are a new key or a new member and went through. A try that was refused made nothing, and nothing is followed from it. An action from before the time given for the incident is followed only where it is a line, which it is when its address had used a trap key.
- **One account is one entry.** A user that is made, then given a key and then a password is followed once, from the first of the three on, and the entry names the actions that made it (the first three as printed). An action of the account in the same second as the first counts as afterwards.
- **Everything the account did is there, and each action says whether it is in the timeline:** refused or not, from a usual address or a new one, before the end of the time to check or after it. Why a line stands out is said in the timeline and is not said again.
- **An account is compared in the form its log gives it.** A user of AWS is its name and its AWS account, so a user and a role of one name are two, and so are users of one name in two AWS accounts; a role is followed whatever session it was taken on for. Capitals do not count. A later action in the log of another source is by another account, whatever it is called.
- **Where the log names no account, nothing is guessed.** Such an action is counted in the first lines ("names no account that can be followed") and in one sentence at the end, and is printed where it was: as a line, or kept apart.
- **It decides nothing.** Which actions are lines, what is kept apart, what is said of each source, the state of the report, the answers for the keys and the exit status of `mad-act keyuse` are as they were. A test makes one record twice, once with making actions that name their accounts and once with the same actions done to something that names none, and gets the same timeline but for what is followed.
- **It is held to what a line is held to.** The account is printed as a line keeps an account, and a name in the form of a key's name is no name of an account. The comparison reads the account and the resource of an event, two of the seven things the timeline goes by, and prints neither as it was.

What it cannot tell, by how it works:

- **Which of the actions that follow were done with the new key.** It says what the account did. In the key-use report, the actions with none of the exposed keys are where to look.
- **A member that GitHub added to a project or to a team.** For those the record (step D1) keeps the project or the team, and not the person, so `repo.add_member` and `team.add_member` name no account. Neither does an app that was installed, a deploy key, or an invitation sent to an email address.
- **A service account that Google's log names by its number,** as the sample log of `testdata/activity` does for a new key (`projects/-/serviceAccounts/112233445566778899000`). No later action is done by a number.
- **Anything of Azure.** Its log names what was made by a path and who acts by an ID, and the two do not meet.
- **A key made for whoever asked.** `iam:CreateAccessKey` without the name of a user makes a key for the user that calls it, and the record then holds the AWS account and no user.
- **What the account did under another name.** A new user that takes on a role acts as that role from then on, and a key of one service that is used at another shows in another log. Following ends at the account, in the log that made it.
- **That nothing was done.** "Nothing afterwards" is said of the record. Whether the logs cover the time is said for each source, above.
- **Whether the account is a thief's.** A new colleague is added the same way, and a build that makes a key for itself every night does so after the incident too.

Tried on the made-up records only. The record of `testdata/timeline` gained three events for it, 45 in all: the member that the thief added clones two projects from the thief's address and pushes to one of them from another. That added three lines to its timeline, 20 now, and changed the counts of its first lines and of GitHub in the four expected files; nothing else in them changed but for what was added. Who is followed and who is not (49 cases over the four logs), from when, and what is never followed are in small made-up records in `internal/timeline/follow_test.go`; what is printed and what is said of the exposed keys at the ends of `internal/report/timeline_test.go` and `internal/report/keyuse_test.go`; and in `cmd/mad-act/keyuse_test.go` the command reads a made-up log as GitHub exports it and one as AWS does, in which a member is added and a second key is made for the build's user. The new code was also changed by hand in 75 places, one at a time, to see that a test fails: 74 of the changes were caught, 4 of them only after cases were added for them, and the one that was not changes nothing (it cuts a list to its own length). No real log has been read with it, and no document of a service was read again for this step: the forms it reads are the ones the readers of step D1 write.

Not built: keeping the person in the record where GitHub adds one to a project or a team, and the address of a service account where Google's log gives its number, which would let those be followed; saying which of the actions that follow were done with a key the log does not show before the making; and following an account into a role it takes on or into the log of another service.

### Stage 4: the plan from here

Written on 2026-11-29, after step D7. The steps are in the order they are to be done: first what makes an answer wrong, then what could let a secret through, then what the report does not cover yet, then what makes it easier to run. Each step is done when its tests pass, the documents say what it does and does not tell, and nothing shaped like a key or a secret is in what it prints.

| Step | What | Why it is at this place | Done when | State |
|---|---|---|---|---|
| 1 | **One operation of Azure is one event (D8).** Azure writes an operation that changes something in an entry for its start and another for its outcome. The start no longer gives an event of its own where the log holds the outcome. | It made answers wrong: a try that Azure refused was read as an action that went through, so a key was UNFAMILIAR where it was TRIED, a refused new member was "MAY HAVE SPREAD", and an address that was only ever turned away before the incident became a usual one. | A refused operation of an exported Azure log is one refused event, in both forms Azure writes the log in. | Built on 2026-11-29 |
| 2 | **The two known gaps in what the timeline leaves out (D9).** A field named with something after the word for a secret (`secretBinary`, `clientSecretBase64`, `apiTokenV2`, `accessTokenExpiresAt`) now announces what follows it, and a value joined to its name by `@` is left out. | What followed such a name was printed when it was not shaped like a known key. It was the nearest thing to a secret in a report. | The four names and the `@` form leave their values out of every text; `Microsoft.KeyVault/...` and the session of a role stay whole; the fuzz tests run clean. | Built on 2026-11-30 |
| 3 | **The record itself (D10).** A record (step D1) kept `password: ...`, `AccountKey=...` and a bare digest in a text, and its rule for random text missed a key with little variety in it. Each is now taken out by a reader and refused in a record. | A record is a file a team keeps and passes on. The report is guarded; the file it is made from was less so. | A record refuses or cleans each of them, and the sample logs still give the record they gave. | Built on 2026-11-30 |
| 4 | **What a new key or a new member did afterwards (D11).** After an action that made a key or added a member, the report lists what was done by the account it names. The account is followed, and not the key: no log says which key was made in a form the record keeps. | It is the question that the kinds were built for: a new key matters by what it was then used for. | The made-up record shows the actions that follow a new member, apart from the timeline, and decides nothing else. | Built on 2026-12-01 |
| 5 | **The listener's record of trap keys in `mad-act keyuse`.** The command reads the use of a trap key only from an activity record; `--trap FILE` would read the listener's own record. | A trap key decides what an address is, and today that takes a step by hand. | The command gives the report of the made-up record from the logs and the listener's record alone. | Next |
| 6 | **More forms of the same logs.** The CSV that GitHub's page and the AWS console export, and the start of an Azure operation whose outcome is in another file. | Most people export a log from the web page, and it is not JSON there. | The made-up logs give the same record from each form. | Planned |
| 7 | **The list of exposed keys from a scan.** Which secret of a build is which key in a log is written by hand today. | It is the last step by hand between `mad-act scan` and `mad-act keyuse`. | A scan writes a list that names each secret, for a person to fill in the ID or the account. | Planned |
| 8 | **New versions of the team's packages at the registries.** The rest of "signs it already spread": npm and PyPI are in none of the four logs. | It needs the network, which nothing else of the key-use checks does, so it comes after them. | A command lists the versions published since the incident began, and by whom the registry says. | Planned |
| 9 | **A real log, then release 0.3.0.** Everything of the key-use checks was tried on made-up logs only. | The test on a real attack found what made-up data did not. | The command was run on a real exported log, what it showed was fixed, and the release is out. | Planned |

### The test on a real attack

On 2026-11-28 the scan was run for the first time on projects that a real attack reached: the keyv and cacheable attack of 4 August 2026. The planted organisation shows that the tool finds what was planted. This test asked the other question: what does it say about projects nobody arranged for it? The full account, finding by finding, is in [real-test/README.md](real-test/README.md).

How it was done:

1. 90 public projects were found by searching GitHub for pull requests from 4 to 8 August that mention a poisoned package and its version, and for files that hold the file name of a poisoned version. Most of them mention the attack because they were defending against it, so the numbers say how the tool behaves, not how far the attack reached.
2. Each was scanned, and every finding was then checked by hand on GitHub: the pull request, the lockfile at the commit, the workflow file at the commit, and the steps of each build.
3. The problems that showed were fixed, each with a test, and all 90 were scanned again.

What the first run gave, with release 0.1.0:

- The tool found builds that had installed the poisoned packages, in two projects, from GitHub's records alone, 116 days after the attack. The logs were gone by then. The list of builds, their jobs and how each step ended were still there, and that is what "confirmed" needs.
- Of the ten findings checked by hand, five were right, three were false alarms, one was right that the package was installed and wrong about whether its code ran, and one exposure was missed.
- Four projects had so many builds that a scan up to today did not finish in 25 minutes; they were scanned up to 8 August only. Six more were left out as too large to copy, one could not be read, and one scan failed.

What the second run gave, after the fixes:

| | First run | Second run |
|---|---|---|
| Confirmed | 2 | 2 |
| Listed | 6 | 3 |
| Unknown | 12 | 8 |
| Clear | 62 | 75 |
| Failed or not scanned | 8 | 2 |

- The three false alarms are gone. They were tools that look for this attack and keep lockfiles naming the poisoned versions to test themselves with.
- The project that was right but overstated now reads "install scripts: not run": it installs with pnpm 10, which had not allowed the poisoned package to run its script.
- The missed project is no longer clear. Its `package.json` had moved on from its lockfile and its build ran `npm install`; the report names that build, at 11:43 UTC on the day.
- The two confirmed projects, which were among the four that did not finish, now finish in 37 seconds and under 3 minutes, in 78 and 172 requests, scanned up to today.
- The four projects with a Bun lockfile are read, and are clear.
- The project that builds on CircleCI is still listed, since the tool cannot read CircleCI, and the report now names the CircleCI builds of the two commits.
- The scan of the largest project with builds (338 jobs in each build) no longer fails.
- The second run itself showed three more mistakes, which were fixed and checked the same way: a broken test file made a project unknown, an install in one folder was blamed for the `package.json` of another, and builds that could not be checked were counted once for each job.

What is still open after it:

- Two of the 90 were scanned in neither run: their download did not finish in the 40 minutes each scan was given. One is 5.8 GB.
- Fetching the commits is now the slow part. A project of a few hundred megabytes took 10 to 30 minutes on the test machine's connection, and nearly all of that was the download.
- The verdicts of the clear projects were not checked by hand one by one. Three were, and the lockfile changes of all 253 pull requests were searched a second way, without the tool.
- Nothing was learnt about secrets, since reading their names and dates needs the owner's permission, or about traces in logs, since the logs were gone.

Choices made after the test, and why:

- **Confirmed means installed, and whether it ran is said for each job.** pnpm from version 10 runs the install script of a package only when the project allows that package. A build that installed a poisoned version that way had the code on its machine, so the project stays confirmed and the owner is told. But its secrets are not counted as stolen when the malware starts from an install script. The pnpm version is read from `packageManager` in `package.json`; where that does not say, the scripts are taken as run, which is the careful answer.
- **A lockfile only counts when the install keeps to it.** `npm ci` stops when `package.json` and the lockfile disagree. `npm install`, `bun install` and `pnpm install --no-frozen-lockfile` choose versions afresh. The tool compares the two files at the commit of each build that installed that way during the attack. A rule that accepts the poisoned version is "possible"; a rule for another package, whose own needs nothing records, is "unknown". Only a command that installs the folder of that `package.json` counts.
- **After the attack, builds are asked for by commit.** A later build still counts when its lockfile names the poisoned version, because a cache or a mirror can hand it out. But only a few commits have such a lockfile, and git says which. Asking GitHub for the builds of those commits, one commit at a time, replaced reading every build since the attack, which was 5,900 builds for one project. Past 200 such commits the old way is cheaper and is used.
- **Logs that are gone are not asked for one by one.** GitHub deletes logs by age. Logs are asked for newest first, and after eight "gone" answers with none read the rest are counted as gone.
- **An answer that is cut off is asked for again**, and a list that keeps being cut off is asked for in smaller pieces. One dropped connection no longer fails a project.
- **A test file is not the project's own.** A lockfile or `package.json` under a folder such as `tests/fixtures`, `testdata` or `test-cases` is named in a note and not counted, unless a build command installs from that folder.
- **Another build system is named, not read.** GitHub is told how a build on CircleCI or Jenkins ended. For the commits whose lockfile names the poisoned version, the report lists what other systems reported, so the owner knows there is a build the tool could not look into. It does not change the verdict.
- **The end of an attack may be taken from an advisory.** npm does not publish when it removed a version. The keyv file now ends at 12:30 UTC, half an hour after the last of GitHub's advisories for these versions; builds in two of the test's projects had been failing on the removed versions since 11:43. The file says where the time comes from.

Not built after the test: the default of npm 12, which leaves install scripts off (the tool does not work out which npm a build ran); the list of packages whose scripts Bun runs; the out-of-step check for Yarn; and the binary Bun lockfile of older versions.

## Incident file

One small file per attack. The format below is the one the tool reads, shown with the made-up incident from the example. The real files are in `incidents/`.

```yaml
id: 2026-fast-cache
title: fast-cache 6.0.0 poisoned
target: build-secrets  # or: browser (acts on the site's users, not the build),
                       # or: unknown (the source does not say)
incomplete: ""         # a note when the list of packages is known to be partial
reported: 2026-01-12T12:40:00Z   # when the attack was made public; the time to
                                 # safe is measured from here (left out when not known)
packages:
  - ecosystem: npm
    name: fast-cache
    versions: ["6.0.0"]
    # In place of a list, or as well as one:
    #   ranges: [{from: "1.0.0", before: "1.2.11"}]   a run of versions; "before" is
    #                                                 the first clean one, "through"
    #                                                 the last poisoned one
    #   all_versions: true                            the whole package is malicious
    window:            # when these versions could be downloaded
      start: 2026-01-12T09:35:00Z
      end: 2026-01-12T13:00:00Z   # left out when it is not known
    starts_from: install-script   # or: package-code, both
actions:               # hijacked build steps, if any
  - name: acme/release-step
    commits: ["1111111111111111111111111111111111111111"]
    tags: ["v2"]       # labels that were moved to the bad commit
    all_tags: false    # true when no full list of moved labels exists
    window: {start: 2026-02-03T08:00:00Z, end: 2026-02-03T19:30:00Z}
traces:
  files: ["loader.mjs"]
  domains: ["example-exfil.invalid"]
  strings: []
references:            # at least one public source is required
  - https://example.com/advisory
```

The start of each window is the publish time the npm registry records for that version, so it does not have to be typed in. The registry does not record when a version was removed, so the end is only filled in when a public report gives it.

Each package has its own time window because attacks that spread by themselves poison packages at different times. In the August 2026 keyv incident, 11 packages were poisoned within about 40 minutes and 434 more followed ([RedEye](https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026)). `starts_from` records how the malware starts, which decides whether a build with install scripts off was at risk.

`mad-act new` starts a file in this format from the public record: see "Stage 1 in steps".

Public feeds such as [OSV](https://osv.dev) already list malicious packages. `mad-act feed` converts those records into this format. From a record it takes the versions (a list, a run, or the whole package), the links, and the web addresses the malware contacts where the record gives them. It adds the start of the time window from the npm registry. It cannot add what a record does not hold: how the malware starts, what it steals, or any hijacked build step.

Two details of the conversion come from how npm handles a removed package. npm puts an empty placeholder version, `0.0.1-security`, in its place, and OSV lists that version with the poisoned ones. The tool does not treat the placeholder as poisoned (the built-in axios file leaves it out for the same reason), and for a package that is malicious as a whole it uses the placeholder's publish time as the end of the window.

## How it will be shown to work

- Done, on disk: `testdata/org` holds 14 planted projects and the tests check the verdict of each.
- Done, against a stand-in for GitHub: the tests give the same 14 projects builds, logs and stored secrets, served from a local server, and check the verdict of each with build records.
- Done, on GitHub: a test organisation with planted cases: projects that installed a poisoned version, projects that narrowly missed it, projects without lockfiles, projects on Yarn and pnpm, projects that installed with install scripts off, projects that install outside the lockfile, and clean projects. Its attack is made up and played out live, because the projects of a test cannot install a version that npm removed years ago; the incident files for real past attacks are in `incidents/` and are tested on disk.
- Done: of the 38 planted cases, none is missed and none wrongly flagged. All 10 that the poisoned code reached are found, 8 of them confirmed, and all 28 that it did not reach are clear.
- Done: the test organisation and the results are public, in `planted/README.md`, with the commands to repeat them.
- Done, on a real attack: 90 public projects around the keyv and cacheable attack of August 2026 were scanned and every finding checked by hand. The tool found the builds that installed the poisoned packages in two projects; it also raised three false alarms, overstated one finding and missed one exposure, all of which are fixed and checked by a second run (see "The test on a real attack").

## Access the tool needs

Read-only access to GitHub: read code, read build runs and logs, read secret names and dates, and read what other build systems reported on a commit ("Checks" and "Commit statuses"; without these that part is left out). It never needs write access for stage 1, and it never receives secret values.

`mad-act scan` is the part that uses this access. It takes the token from the environment, fetches the commits with git and reads the builds, logs and secret dates from the API. Every request is a read.

`mad-act check` uses no network at all. `mad-act feed` contacts two public services and needs no account for either: it sends the names of the packages in use to OSV, and asks the npm registry for the publish times of the packages that have a record. No versions, project names or file contents are sent.

This has to be a fine-grained token or a GitHub App, where each permission can be set to read-only (for secret names: "Secrets" for projects and the organisation, "Environments" for environment secrets). The older classic tokens cannot do it read-only: they need the `repo` and `admin:org` scopes, which also allow writing ([GitHub docs](https://docs.github.com/en/rest/actions/secrets)).

## Who it is for

- Any team that uses npm with GitHub, from a five-person startup to a large enterprise.
- Open-source maintainers, through the free public checker.
- Security analysts and incident responders, who do this work by hand today.

## Risks

- **Vendors already sell this.** The project competes on being free, open and easy to run, not on being first.
- **Dependence on public reports.** If an incident report is late or incomplete, so is the answer.
- **GitHub limits.** Builds and their logs are deleted after 90 days by default, which caps how far back the full answer reaches. API rate limits cap how fast the search can go on very large organisations.
- **False comfort.** A "clear" verdict covers only what the tool could see: lockfiles and GitHub builds. The report must say plainly what was not checked: laptops, other build systems, and installs it could not follow.

## Decisions made

- **Programming language: Go.** It builds into one self-contained program, so the tool does not depend on the npm ecosystem it investigates. It uses two outside libraries, one to read YAML and one to compare version rules.
- **Licence: Apache License 2.0.** Anyone may use, change and share the tool, at work and in paid products too. It was chosen over the shorter MIT licence because it also gives users the right to any patents on the code, which a company's lawyers look for.
- **Releases are built on GitHub when a version tag is pushed**, not on anyone's computer. The job that runs the project's code and its libraries can only read the repository; a second job, which runs none of that code, publishes the files. That follows the advice the tool gives the projects it checks: keep secrets out of jobs that install packages.
- **The known incidents are built into the program.** A check needs no download and no network. `--incident` points it at other incident files.
- **The safe-version check is a separate command too.** `mad-act versions` asks a different question from `check` (every version in use today, not one attack), sends package names to the npm registry, and shares the feed's state folder.
- **The GitHub scan is a separate command.** `mad-act scan` needs a token and the network, and its answer can change as GitHub deletes old builds. `mad-act check` needs neither. The choices made for the scan are under "Stage 1 in steps".
- **Starting an incident file is a separate command.** `mad-act new` writes a file for a person to finish. It does not check anything, and nothing else depends on it. The choices made for it are under "Stage 1 in steps".
- **The feed is a separate command.** `mad-act check` stays offline and gives the same answer every time. `mad-act feed` is the one that uses the network and keeps state between runs. The other choices made for the feed are under "Stage 2 in steps".

## Open decisions

- Final name. "Am I affected" is the phrase StepSecurity uses for its paid feature, so the final name should be different. The command is called `mad-act`, after the repository, until then.

## Sources

- StepSecurity, "The State of Open Source Supply Chain Attacks", 2026-08-22: https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks
- RedEye Security, "Shai-Hulud Returns", 2026-08-04 (a manual "were we affected" check): https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026
- Cycode, "Malicious Package Detection Starts With Workstation Protection", 2026-09-26: https://cycode.com/blog/malicious-package-detection/
- OSV, open database of vulnerabilities and malicious packages: https://osv.dev
- OSV API, asking about many packages in one request: https://google.github.io/osv.dev/post-v1-querybatch/
- OpenSSF malicious-packages collection, the source of OSV's `MAL-` records: https://github.com/ossf/malicious-packages
- The settings that make an install program wait before taking a new version: npm `min-release-age` (https://docs.npmjs.com/cli/v11/using-npm/config), pnpm `minimumReleaseAge` (https://pnpm.io/settings), Yarn `npmMinimalAgeGate` (https://yarnpkg.com/configuration/yarnrc)
- OSV record for debug 4.4.2, which says the malware only acts in the browser: https://osv.dev/vulnerability/GHSA-4x49-vf9v-38px
- npm registry, which records the publish time of every version (for example https://registry.npmjs.org/keyv)
- GitHub Docs, retention period for workflow runs, artifacts and logs: https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization
- GitHub Docs, REST API for GitHub Actions secrets (permissions needed to read secret names): https://docs.github.com/en/rest/actions/secrets
- OSV API, every record for one package: https://google.github.io/osv.dev/post-v1-query/
- CWE-506, "Embedded Malicious Code", the class GitHub files an advisory about planted code under: https://cwe.mitre.org/data/definitions/506.html
- ESLint, "Postmortem for Malicious Packages Published on July 12th, 2018": https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes
- Nx, advisory for the malicious versions of August 2025, with the timeline: https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c
- reviewdog, advisory for the action-setup build step: https://github.com/reviewdog/reviewdog/security/advisories/GHSA-qmg3-hpqr-gqvc
