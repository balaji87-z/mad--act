# Test on a real attack: keyv and cacheable, August 2026

On 2026-11-28 mad-act 0.1.0 was run for the first time on projects that a real attack reached. This page says what was done, what the tool found, where it was right and where it was wrong.

In short: the tool found builds that had installed the poisoned packages, in two projects, from GitHub's records alone, 116 days after the attack. Every finding was then checked by hand. Five were right, three were false alarms, one was right but overstated, and one exposure was missed. The test also showed ten problems in the tool, listed at the end. All ten were then fixed and the same projects scanned again; what changed is under "After the fixes".

No project is named here. The ones the attack reached are called A to F. All of the data is public, but their maintainers have not been told about this test.

## The attack

On 4 August 2026 the account that publishes the keyv and cacheable packages was taken over, and poisoned versions of 11 npm packages were published between 09:35 and 10:28 UTC. The versions are in [the incident file](../incidents/2026-08-keyv-cacheable.yaml), which the tool has built in. The malware starts from an install script and steals the secrets of the machine that installs it.

It was chosen because it is the newest attack on widely used npm packages that the search for one turned up. GitHub's malware advisories for npm from 17 September to 28 November 2026 name 7,161 packages, and the most downloaded of them has about 100,000 downloads a month; keyv has hundreds of millions. The advisories from 20 August to 17 September were only checked in part.

## What GitHub still had

The attack was 116 days before the test. GitHub deletes build logs after 90 days, and the logs were gone: every request for one was answered "gone". But GitHub still listed the builds themselves, with their jobs and how each step ended, for 4 August and for much older days. That is what the tool needs to say CONFIRMED: the lockfile exactly as a build had it, and an install step that finished. What it could not do without logs is search for the traces the malware leaves.

## The projects

The tool does not find projects; it is given an organisation. So candidates were looked for on GitHub in two ways:

- Pull requests made from 4 to 8 August 2026 that mention a poisoned package and its version: 253 pull requests in 81 projects.
- Files on GitHub today that hold the file name of a poisoned version (for example `cacheable-request-13.0.20.tgz`): 9 more projects.

That gave 90 public projects. Most of them mention the attack because they were defending against it: pinning versions, or adding the attack to a scanner. **So the numbers below say nothing about how many projects the attack reached.** They say how the tool behaves on real projects.

Each project was scanned on its own:

```
mad-act scan --all --no-logs --incident incidents/2026-08-keyv-cacheable.yaml owner/project
```

`--no-logs` because the logs were gone. Every request was a read. In all, the tool read 6,907 builds in 6,401 requests.

## What the tool said

| Verdict | Projects |
|---|---|
| CONFIRMED | 2 |
| LISTED | 6 |
| UNKNOWN | 12 |
| CLEAR | 62 |
| The scan failed | 1 |
| Not scanned | 7 |

The 7 that were not scanned: six are too large to copy to the computer the test ran on (the largest is 5.8 GB), and one can no longer be read.

Four projects have so many builds that a scan up to today did not finish in 25 minutes. They were scanned as of 8 August (`--as-of 2026-08-08T00:00:00Z`), so builds made after that day were not read. Projects A and B are two of them.

## Each finding, checked by hand

Checked by hand means: reading the pull request, the lockfile at the commit, the workflow file at the commit, and the steps of each build, on GitHub, without the tool.

### Project A: CONFIRMED, and right

The tool said that 4 builds installed poisoned packages on 4 August between 10:51 and 10:53 UTC, and that 9 later builds started the install without finishing it.

By hand: an update bot opened two pull requests at 10:51 UTC, 37 minutes after the versions were published. Their lockfile names four poisoned packages. The project's workflow ran `npm ci` on them and the install step succeeded in all four builds. npm runs install scripts unless told not to, so the malware ran in those builds. From 11:43 UTC the same install step failed in every build, on the main branch too, which is what happens when a lockfile names a version that npm has removed.

### Project B: CONFIRMED, right that it was installed, wrong about what ran

The tool said that 3 builds installed keyv 6.0.0 at 10:06 UTC, 31 minutes after it was published, and that install scripts were "not switched off".

By hand: the three builds and their finished install steps are as the tool says. But the project installs with pnpm 10, which does not run the install script of a package unless the project lists that package as allowed, and keyv is not on the project's list. So keyv 6.0.0 was put on the build machines and its install script, which is how this malware starts, was most likely never run. The tool does not know this about pnpm 10 (problem 1).

### Project C: LISTED, and right

The tool said the lockfile named four poisoned versions in two commits of 4 August, and that the project has no GitHub Actions workflows.

By hand: an update bot opened two pull requests at 11:02 UTC, about half an hour after the versions were published. The project builds on CircleCI, not on GitHub Actions. GitHub shows that CircleCI built both commits successfully a minute later. The tool cannot read CircleCI, and says in every report that other build systems are not covered. It could have said that another build system built these commits (problem 8).

### Projects D and E: LISTED, and right

Both lockfiles name a poisoned version today.

- D: the project's first commit was made at 12:03 UTC on 4 August, two hours after the version in its lockfile was published. Whoever made it had installed the poisoned version on their own computer. The tool cannot see that computer; LISTED is the most it can say.
- E: the lockfile was committed 21 hours after the version was published, and takes it from a mirror of npm, not from npm itself. This is the case of a mirror that goes on handing out a version after npm has removed it.

Neither project has GitHub Actions workflows.

### Three scanner tools: LISTED, false alarms

Three of the projects are tools that look for this attack. Their tests hold lockfiles that name the poisoned versions on purpose, in folders such as `tests/fixtures` and `test-cases`. Nothing is installed from them. The tool reports them like any other lockfile (problem 3).

### Project F: CLEAR, and a miss

An update bot opened a pull request at 11:42 UTC that changed `package.json` to ask for a newer `@keyv/redis`, which needs keyv 6. It did not change the lockfile. The project's workflow installs with `npm install`, not `npm ci`. When `package.json` and the lockfile disagree, `npm install` works out new versions and does not keep to the lockfile. A build ran on that commit at 11:43 UTC and its install step failed.

The tool read the lockfile, found no poisoned version in it, and said CLEAR. Most likely nothing was installed: 11:43 is the minute Project A's installs began to fail, so npm had probably removed keyv 6.0.0 by then. An hour earlier the same build would have installed it, and the tool would still have said CLEAR (problem 2).

### The 12 unknown

- 4 projects use Bun's lockfile, which the tool cannot read (problem 7).
- 7 have a `package.json` without a lockfile. In five of them it is in a side folder of a larger project: a template, a test file or a helper script.
- 1 has a workflow file that is not valid YAML. GitHub cannot run that workflow either.

### The 62 clear

Two were checked by hand and are right. One of them shows why a search for file names is not enough: its lockfile holds `server-memory-2.2.1.tgz`, which the search matched because a poisoned file is called `memory-2.2.1.tgz`. The tool was not misled.

As a second check, the changes that all 253 pull requests made to lockfiles were searched for the poisoned versions, without the tool. Lockfiles gained one in five projects: A, B, C and two of the scanner tools. The tool reported all five. A sixth project gained a line that names a poisoned version only to forbid it (`cacheable-request@13.0.20: 13.0.19` under `overrides`), and the tool rightly called that project clear.

This second check only covers lockfile changes in the pull requests that the search found. It does not show that the other clear projects are clear.

## Problems the test showed in the tool

All ten are fixed now; "After the fixes" says what the second run gave. They are listed as they were found.

1. **pnpm 10 and install scripts.** pnpm 10 does not run a package's install script unless the project allows that package. The tool reports install scripts as on, and advises switching them off, where pnpm already had. (Project B.)
2. **A lockfile that `package.json` has moved on from.** With `npm install`, a lockfile that no longer matches `package.json` does not decide what is installed. The tool trusts it. (Project F.)
3. **Lockfiles kept as test files** count as the project's own. (Three false alarms.)
4. **Speed on busy projects.** When a project's files name a poisoned version, the tool lists every build since the attack began, because a later build of such a commit still counts. With an incident that records no end, that is every build to today: 5,900 builds for Project B and more than 9,600 for Project A, at about two seconds for each hundred, and neither scan finished in 25 minutes. It would be enough to ask GitHub for the builds of the few commits whose files name the poisoned version. The steps of each build are also read one build at a time.
5. **Logs that are gone.** The tool asked for up to 400 logs for each project and was told "gone" each time. After the first few it could stop.
6. **One dropped connection fails a project.** The scan of one large project failed twice, on different builds, when GitHub cut the connection while listing a build's jobs. The request should be tried again.
7. **Bun lockfiles** cannot be read. Five of the 90 projects use one.
8. **Other build systems.** GitHub shows on each commit which other systems built it and how that ended. The tool could report that for a commit whose lockfile names a poisoned version. (Project C.)
9. **"The first was build 248 at 10:52, the last build 251 at 10:51."** The order of the builds in that sentence does not match the times it prints.
10. **The incident file records no end of the attack.** Two projects in this test show installs failing from 11:43 UTC on 4 August. An end in the file would shorten every scan.

## After the fixes

The ten problems were fixed the same day, each with a test, and all 90 projects were scanned again with the fixed tool. This time the logs were asked for (no `--no-logs`), nothing was cut short with `--as-of`, and no project was left out beforehand for its size.

| Verdict | First run | Second run |
|---|---|---|
| CONFIRMED | 2 | 2 |
| LISTED | 6 | 3 |
| UNKNOWN | 12 | 8 |
| CLEAR | 62 | 75 |
| The scan failed | 1 | 0 |
| Not scanned | 7 | 2 |

What changed, project by project:

- **Project A**: the same four builds, CONFIRMED. The scan took under 3 minutes and 172 requests, to today. Before, it did not finish in 25 minutes.
- **Project B**: the same three builds, CONFIRMED, in 37 seconds and 78 requests. Each job now reads "install scripts: not run: pnpm 10 runs the install scripts only of the packages a project allows, and this one is not allowed".
- **Project C**: still LISTED, which is right. The report now adds that "build-and-test" of CircleCI succeeded on both commits, at 11:02 and 11:03 UTC.
- **Projects D and E**: LISTED, as before.
- **The three scanner tools**: CLEAR, with a note that names the test files and says they are not counted.
- **Project F**: UNKNOWN, no longer CLEAR. The report says that one build ran `npm install` during the attack, at 11:43 UTC, on a commit where `package.json` asked for `@keyv/redis "6.0.0"` that the lockfile did not hold. With `--rebuild-tree` the tool can work out from the registry what that would have installed.
- **The four projects with a Bun lockfile**: read, and CLEAR.
- **The large project whose scan failed twice**: CLEAR, after 314 builds in 492 requests.
- **The six projects that were too large**: four were scanned and are CLEAR. The other two were not: their download did not finish in the 40 minutes each scan was given. One is 5.8 GB; the other had passed 1.3 GB when it was stopped.
- **The project that could not be read**: it could be read this time, and is UNKNOWN because it has no lockfile.

The 8 that are still UNKNOWN: six have a `package.json` without a lockfile, one has a workflow file that is not valid YAML, and one is Project F.

In all, the second run read 1,111 builds in 1,858 requests, for 88 projects, where the first read 6,907 builds in 6,401 requests for 82. 65 of the 90 scans took under a minute. The slow ones were slow to download: a project of a few hundred megabytes took 10 to 30 minutes to fetch on the test machine's connection, with five fetches sharing it.

The second run showed three more mistakes, which were fixed and those projects scanned once more:

- One of the scanner tools keeps a `package.json` that is broken on purpose among its test files. With its lockfiles set aside, that file made the project UNKNOWN. A test file that cannot be read is now set aside too.
- The large project whose scan had failed came out UNKNOWN: a workflow there runs `npm install` in a folder where another project is checked out, and the tool blamed that command for eight `package.json` files elsewhere that share the lockfile at the top. A command now only counts for the folder it installs.
- A note said "17357 builds could not be checked" where it had read 314 builds: it was counting jobs.

What is still not done:

- The default of npm 12, which leaves install scripts off. The tool does not work out which npm version a build ran.
- Which install scripts Bun runs, and Bun's older binary lockfile.
- The out-of-step check for Yarn.
- Nothing was checked by hand in the second run beyond the projects described above. The projects that were CLEAR in both runs were not looked at again.

## What this test does not show

- How many projects the attack reached. The projects were picked because they mention it.
- That the clear projects are clear. Three were checked by hand (the two above and the one with the `overrides` line), and the lockfile changes of the pull requests were checked a second way.
- Anything about secrets. Reading the names and dates of a project's secrets needs the owner's permission, so the reports list only what the workflow files name.
- Anything about traces of the malware in logs. The logs were gone.
- Anything about the 2 projects that were not scanned in either run.

## To repeat it

The build records of public projects can be read by anyone with a GitHub account. Take a project that an update bot sent a poisoned version to on 4 August 2026 and run the command above with `GH_TOKEN` set. The records will not be there for ever: GitHub's documentation says builds are deleted on the same schedule as their logs.
