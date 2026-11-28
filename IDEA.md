# "Am I affected?": a responder for poisoned packages

**Status:** idea stage, written 2026-11-27. No code yet. "Am I affected?" is a working title.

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
| Lockfile | A file in the project that records the exact version of every package it uses. Projects that use npm packages have one of three, depending on their install program: `package-lock.json` (npm), `yarn.lock` (Yarn) or `pnpm-lock.yaml` (pnpm). |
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

## What the tool does

1. **Takes an incident.** Package name, poisoned versions, time window, and known traces of the malware. Typed in, or read from an incident file (see below), or picked up from a public feed.
2. **Searches the whole organisation.** Lockfiles on every branch, in open pull requests and in past history, plus every build that ran during the window and its logs.
3. **Lists the secrets in reach.** For each job that installed the bad version, the names of the secrets that job was given.
4. **Reports and tracks.** Which projects are affected, which secrets must be replaced, who owns them, and whether each has been replaced since the attack.

### Example

The names below are made up for illustration.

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

### How it reaches each answer

| Question | How the tool answers it |
|---|---|
| Did a build install the bad version? | It reads the lockfile (npm, Yarn or pnpm) exactly as it was at the commit each build ran on. If that names a poisoned version and the install step succeeded, the verdict is **confirmed**. |
| Did the malware run? | Installed is not the same as ran. Most of this malware starts from an install script, and a build can have install scripts switched off (by a setting, or because its npm version switches them off by default, as [RedEye reports](https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026) npm 12 does). The tool shows "install scripts on" or "off" beside the verdict. "Off" lowers the risk but is not a clear, because malware can also sit in the package's normal code. |
| What if there is no lockfile? | If the project's version rule allowed the poisoned version and a build ran inside the window, the verdict is **possible**. |
| When is a project clear? | Only when none of its lockfiles named a poisoned version at any commit that was built, and the tool found no install that skips the lockfile (see the limits below). |
| Any other evidence? | It searches the build logs for known traces of the malware (file names, web addresses). |
| Which secrets were in reach? | Every build has a recipe file (the workflow) naming the secrets each job is handed. The tool lists every secret named for the job that installed the bad version, not only the ones on the install step, because this malware reads the memory of the build machine and takes everything the job holds ([StepSecurity](https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks)). Other jobs in the same build ran on other machines and are not listed. The tool never sees secret values. |
| What about the built-in token? | GitHub gives every job a token of its own. It stops working when the job ends, so there is nothing to replace, but the malware could use it while the job ran. The tool reports what that token was allowed to do, such as change code or publish packages, so those can be checked. |
| Has it been fixed? | GitHub records when each secret was last replaced. The incident stays open until every affected secret has a date after the attack, and the owner has confirmed the old key was cancelled at the provider. |

## What is possible and what is not

**Possible, and reliable**

- Find every project whose lockfile (npm, Yarn or pnpm) names the bad version, on any branch, in open pull requests and in past history.
- List every build that ran during the attack window and check which version it installed, for as long as GitHub keeps the build (see "Old incidents" below).
- Search build logs for known traces of the malware.
- List the names of the secrets each affected job was given, and who owns the project.
- Pick up new incidents automatically from a public feed.
- Show whether each affected secret has been replaced since the attack, and remind owners until it is.
- Do all of this across hundreds of projects in minutes.

**Possible, but only partly**

- **Projects without a lockfile.** The verdict can only be "possible", not "confirmed".
- **Old incidents.** GitHub deletes build logs after 90 days by default, and since 1 October 2026 it deletes the record of the build itself on the same schedule ([GitHub docs](https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization)). An organisation can set this period to between 1 and 90 days for public projects and between 1 and 400 days for private ones. Past that point the tool cannot list which builds ran or search their logs. Lockfile history still shows that the bad version was in the project, and the workflow file from that date shows which secrets a build would have been given, so the verdict is "possible".
- **Installs that skip the lockfile.** Commands such as `npx some-tool` and `npm install -g some-tool`, and installs inside a Dockerfile, fetch packages without consulting the project's lockfile. The tool searches workflow files and build logs for these and marks the project "possible" when one could have fetched the bad package. It cannot follow every script.
- **Caches and internal mirrors.** A build cache or a company's own package mirror can keep a copy of the bad version and hand it out after the public store has removed it ([Cycode](https://cycode.com/blog/malicious-package-detection/)). So the end of the window is not a hard cut-off: a later build whose lockfile names the bad version still counts as confirmed if its install step succeeded.
- **Poisoned build steps.** A build step has no lockfile. Workflows usually name a step by a label such as `v4`, and an attacker can move that label to bad code without any file in the project changing; the Trivy Action had 76 of its 77 labels moved ([StepSecurity](https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks)). The record of the exact code that ran is in the build log, so this search only reaches back as far as GitHub keeps the log. Projects that name steps by their full commit ID can be checked from the workflow file alone, at any age.
- **Keys created during the build.** Some builds do not store a cloud key; they request a short-lived one while running. The tool can flag that a build had this ability, but there is no secret name to list.
- **New incidents.** The tool is only as fast and complete as the public report. When an attack spreads to hundreds of packages the list keeps growing, so the check has to be re-run.

**Not possible**

- **Proving a secret was actually stolen or used.** The tool shows what was within the malware's reach. What the attacker did afterwards is in the cloud provider's logs, not in GitHub. (Improvement 4 below narrows this gap.)
- **Seeing secret values, or cancelling old keys by itself.** GitHub never reveals values, and cancelling a key happens at each provider. A person does that; the tool tracks it.
- **Secrets fetched from an outside vault during the build.** GitHub has no record of which ones were fetched.
- **Developer laptops, in the first version.** The malware hits laptops too, but GitHub cannot see them. Covering them needs a program run on each machine.
- **Stopping the attack.** This is a response tool. It runs after the malware has executed.
- **Finding an attack nobody has reported yet.** It has to be told which package and version are bad. (Improvement 5 below narrows this gap.)
- **Build systems other than GitHub** until connectors are written for them.

**In one line:** it answers "where were we hit and what must we replace" quickly and reliably. It does not answer "what did the attacker do with it", and it does not prevent the hit.

## Improvements beyond the basic tool

**Make it useful every day, not only on attack days**

1. **Replay past attacks.** On first run, check the organisation's history against every known past incident: which ones hit, and which were narrowly missed because versions were pinned. Recent incidents get the full answer with builds and secrets; incidents older than GitHub keeps builds (90 days by default) are answered from lockfile history alone.
2. **Fire drill.** Ask "what if package X were poisoned today?" and see which builds and secrets would be exposed. Rank the organisation's most dangerous packages: the ones that run inside builds holding the most powerful keys.

**Close the gaps**

3. **Cover poisoned build steps, not only packages.** Attackers also hijack the ready-made steps that builds use (GitHub Actions). The tool covers this second class of attack by reading from the build log which exact code each step ran, within the limit described above.
4. **Check whether a key was used.** Connect to cloud and GitHub activity logs and look for an exposed key being used from an unfamiliar place after the attack.
5. **Trap keys.** Put a fake key in every build. Nobody has a reason to use it, so if it is ever used, that build was robbed. This catches attacks nobody has reported yet.
6. **Signs it already spread.** Stolen keys are often used to push new build recipes or publish new package versions under the victim's name. Check for those.
7. **Laptop check.** One command a developer runs locally to see whether the bad version or its traces are on their machine.

**Speed up the fix**

8. **Rank secrets by power.** A production cloud key comes before a chat webhook.
9. **Replacement guides.** Step-by-step instructions per secret type, and automatic replacement where the provider allows it.
10. **Automatic follow-up.** Open a task for each project owner with a checklist, and produce a final incident report for management and auditors.
11. **Explain why each project was exposed** and how to avoid it next time: add a lockfile, switch install scripts off, wait a few days before taking new versions, give each job fewer secrets.

**Reach more people**

12. **Free public checker.** A web page where anyone enters a public GitHub project and sees whether it was hit by any known attack. No sign-up, public data only.
13. **Open incident files.** A simple shared format describing each attack, kept in a public collection that others can add to.

**Prove it works**

14. **Time-to-safe.** Measure the hours from the news breaking to every secret replaced.

## Build plan

| Stage | What is built | Result |
|---|---|---|
| 1 | Command-line tool for one GitHub organisation and npm packages (npm, Yarn and pnpm lockfiles). Includes replay of past attacks (1), poisoned build steps (3) and the incident file format (13). | The example report above, on real data. A complete project on its own. |
| 2 | Feed reader, so new incidents are picked up and checked without anyone typing. Automatic follow-up (10), secrets ranked by power (8), the reason each project was exposed (11) and the time-to-safe measurement (14). | Runs unattended on a schedule. |
| 3 | Free public checker (12), replacement guides (9) and a small dashboard: open incidents, affected projects, replacement progress. | The public launch. |
| 4 | Fire drill (2), trap keys (5), key-use checks (4), signs it already spread (6). | The features that set it apart from paid products. |
| 5 | More sources: Python packages, GitLab, developer laptops (7). | Wider coverage. |

## Incident file (first draft)

One small file per attack. This is a sketch to be refined in stage 1, shown with the made-up incident from the example.

```yaml
id: 2026-fast-cache
title: fast-cache 6.0.0 poisoned
packages:
  - ecosystem: npm
    name: fast-cache
    versions: ["6.0.0"]
    window:            # when these versions could be downloaded
      start: 2026-01-12T09:35:00Z
      end: 2026-01-12T13:00:00Z
    starts_from: install-script   # or: package-code, both
actions: []            # hijacked GitHub Actions, if any, each with
                       # its own window and the bad commit IDs
traces:
  files: ["loader.mjs"]
  domains: ["example-exfil.invalid"]
references:
  - https://example.com/advisory
```

Each package has its own time window because attacks that spread by themselves poison packages at different times. In the August 2026 keyv incident, 11 packages were poisoned within about 40 minutes and 434 more followed ([RedEye](https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026)). `starts_from` records how the malware starts, which decides whether a build with install scripts off was at risk.

Public feeds such as [OSV](https://osv.dev) already list malicious packages. Stage 2 converts those records into this format; the extra fields (time window, traces, build steps) are what the search needs.

## How it will be shown to work

- Build a test GitHub organisation with planted cases: projects that installed a poisoned version, projects that narrowly missed it, projects without lockfiles, projects on Yarn and pnpm, projects that installed with install scripts off, projects that install outside the lockfile, and clean projects.
- Write incident files for real past attacks and run the tool against the test organisation.
- Report how many planted cases were found, how many were missed, and how many clean projects were wrongly flagged.
- Publish the test organisation and the results so anyone can repeat them.

## Access the tool needs

Read-only access to GitHub: read code, read build runs and logs, read secret names and dates. It never needs write access for stage 1, and it never receives secret values.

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

## Open decisions

- Final name. "Am I affected" is the phrase StepSecurity uses for its paid feature, so the final name should be different.
- Programming language. A single self-contained program is preferable to an npm package, so the tool does not depend on the ecosystem it investigates.
- Whether stage 3's public checker is hosted or only a page people run themselves.

## Sources

- StepSecurity, "The State of Open Source Supply Chain Attacks", 2026-08-22: https://www.stepsecurity.io/blog/state-of-open-source-supply-chain-attacks
- RedEye Security, "Shai-Hulud Returns", 2026-08-04 (a manual "were we affected" check): https://threat-intelligence.redeyesecurity.com/blog/keyv-cacheable-npm-supply-chain-shai-hulud-2026
- Cycode, "Malicious Package Detection Starts With Workstation Protection", 2026-09-26: https://cycode.com/blog/malicious-package-detection/
- OSV, open database of vulnerabilities and malicious packages: https://osv.dev
- GitHub Docs, retention period for workflow runs, artifacts and logs: https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization
- GitHub Docs, REST API for GitHub Actions secrets (permissions needed to read secret names): https://docs.github.com/en/rest/actions/secrets
