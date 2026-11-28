# The planted test organisation

This folder builds a small organisation on GitHub in which an attack is acted out, so that `mad-act scan` can be tested against real projects, real builds and real build logs, and the answers compared with what is known to have happened.

**State:** run on GitHub on 2026-11-28. Of the 10 planted cases that the poisoned code reached, the tool finds all 10: 8 confirmed, and 2 flagged without being confirmed. Of the 28 cases it never reached, all 28 are clear. The tables are under [Results](#results), with what the first scan of that day said and what changed since.

The planted projects are public: [github.com/balaji87-z, the projects that start with `planted-`](https://github.com/balaji87-z?tab=repositories&q=planted-). They share an account with real projects, so each has `planted-` before the name used below: `checkout-api` is [planted-checkout-api](https://github.com/balaji87-z/planted-checkout-api).

Nothing in it is harmful. The "poisoned" package and the "hijacked" build step are made up for this test, and each only prints a line or two.

## What is planted

**A package store of its own.** The projects do not install from the npm registry. They install from a folder of plain files in the organisation's `registry` project ([planted-registry](https://github.com/balaji87-z/planted-registry)), laid out the way npm, Yarn and pnpm expect a registry to answer. Its five packages are made up, do nothing, and have names that do not exist on the npm registry (`fast-cache-planted`, `web-kit-planted` and so on). Their code is in [packages/](packages/) and the packed files in [tarballs/](tarballs/).

**A stand-in for a poisoned version.** `fast-cache-planted` 6.0.0 has an install script that prints two lines, one of which names the web address `example-exfil.invalid`. It is published to the store when the planted attack begins and removed when it ends, the way npm removes a poisoned version. `web-kit-planted` accepts it, so projects that never ask for it by name get it too.

**A stand-in for a hijacked build step.** `release-step` ([planted-release-step](https://github.com/balaji87-z/planted-release-step)) is a made-up build step that prints one line. When the attack begins its label `v2` is moved to another commit, which prints a different line, and when the attack ends the label is moved back. That is how the real attacks on build steps worked: no file in the projects that use the step changes.

**Seventeen projects**, each planted to be one case. Their files are in [projects/](projects/): the folder `base` is the project before the attack, and `attack` and `fix` hold the files that change during and after it.

| Project | What is planted |
|---|---|
| checkout-api | npm lockfile takes 6.0.0 during the attack; two jobs install it, one with three secrets in reach; repaired afterwards, and one secret replaced |
| admin-portal | Yarn lockfile takes 6.0.0; the install step of its build fails part-way |
| data-pipeline | pnpm lockfile takes 6.0.0; its build installs with install scripts switched off |
| locked-down | npm lockfile takes 6.0.0; the project is never built |
| pr-preview | the main branch stays safe; a pull request takes 6.0.0 and is built |
| mobile-backend | no lockfile, and its own version rule accepts 6.0.0; built during the attack |
| hidden-dep | no lockfile, and it does not ask for the package itself: `web-kit-planted` brings 6.0.0 in |
| tools-image | a build runs `npm install -g fast-cache-planted` during the attack |
| late-image | the same build command, but its builds run before the attack and after it |
| near-miss | npm lockfile pins 4.5.4; built during the attack |
| monorepo | a workspace accepts 6.0.0, the lockfile at the top pins 5.2.0; built during the attack |
| docs-site, legacy-widget | no lockfile and no builds; neither gets the package |
| python-service | does not use npm packages |
| release-tools | uses `release-step@v2`; releases before, during and after the attack |
| infra-scripts | pins `release-step` to a commit ID during the attack, which pins the hijacked copy |
| careful-app | pinned `release-step` to a commit ID before the attack; built during it |

The secrets of the projects exist on GitHub, because the tool reads their names and the dates they were last changed. Each holds the text `planted-not-a-real-secret`.

## Results

The run of 2026-11-28, with times in UTC:

| | |
|---|---|
| The attack began (6.0.0 published, the label `v2` moved) | 17:45:30 |
| The builds during the attack | 17:51 |
| The attack ended (6.0.0 removed, the label moved back) | 17:53:22 |
| The package store stopped handing out 6.0.0, at the latest | 17:59:00 |
| The builds after the attack | 17:59 and later |

The tables below are from this scan of the 19 planted projects, made the same day with the tool as it is now:

```
mad-act scan balaji87-z/planted-admin-portal ... --incident planted/results/incidents --all \
    --rebuild-tree --registry-url https://raw.githubusercontent.com/balaji87-z/planted-registry/main
```

It read 32 builds and searched 37 build logs, in 147 requests to GitHub.

| | Cases | What the tool said |
|---|---|---|
| The poisoned code reached the project, or its files name it | 10 | 8 confirmed, 2 flagged without being confirmed, 0 unknown, **0 missed** |
| It never reached the project | 28 | 28 clear, 0 unknown, **0 wrongly flagged** |

Incident `planted-fast-cache`:

| Project | What was planted | The poisoned code | Verdict | Result |
|---|---|---|---|---|
| checkout-api | npm lockfile took 6.0.0 during the attack; two jobs installed it, one with three secrets; repaired afterwards and one secret replaced | ran in a build | CONFIRMED | found |
| admin-portal | Yarn lockfile took 6.0.0 during the attack; the install step of its build failed part-way | fetched by a build, not run | LISTED | found, not confirmed: a failed install step does not show whether the install script ran |
| data-pipeline | pnpm lockfile took 6.0.0 during the attack; its build installed it with install scripts switched off | fetched by a build, not run | CONFIRMED | found |
| locked-down | npm lockfile took 6.0.0 during the attack; the project has never been built | named in its files, never built | LISTED | found, not confirmed |
| mobile-backend | no lockfile, and its own version rule accepts 6.0.0; a build installed it during the attack and printed what it had installed | ran in a build | CONFIRMED | found |
| hidden-dep | no lockfile, and it does not ask for the package itself: web-kit-planted brought 6.0.0 in during the attack, and the build printed what it had installed | ran in a build | CONFIRMED | found |
| tools-image | a build ran "npm install -g fast-cache-planted" during the attack and printed the packages of the machine | ran in a build | CONFIRMED | found |
| late-image | the same build command as tools-image, but its builds ran before the attack began and after it ended | never reached it | CLEAR | cleared |
| docs-site | no lockfile and no builds; it does not use the package | never reached it | CLEAR | cleared |
| legacy-widget | no lockfile and no builds; its own version rule keeps to 4.x | never reached it | CLEAR | cleared |
| near-miss | npm lockfile pins 4.5.4; built during the attack | never reached it | CLEAR | cleared |
| monorepo | a workspace asks for a range that accepts 6.0.0, but the lockfile at the top pins 5.2.0; built during the attack | never reached it | CLEAR | cleared |
| python-service | does not use npm packages; built during the attack | never reached it | CLEAR | cleared |
| pr-preview | the main branch stayed on 5.2.0; a pull request took 6.0.0 and its build installed it | ran in a build | CONFIRMED | found |

Clear, and rightly so, because they have nothing to do with it: careful-app, infra-scripts, registry, release-step, release-tools.

Incident `planted-release-step`:

| Project | What was planted | The poisoned code | Verdict | Result |
|---|---|---|---|---|
| release-tools | uses release-step by the label v2; released while the label pointed at the hijacked copy, and again after it was moved back | ran in a build | CONFIRMED | found |
| infra-scripts | pinned release-step to a commit ID during the attack, which was the hijacked copy, and built it | ran in a build | CONFIRMED | found |
| careful-app | pinned release-step to a commit ID before the attack; built during it | never reached it | CLEAR | cleared |

Clear, and rightly so, because they have nothing to do with it: admin-portal, checkout-api, data-pipeline, docs-site, hidden-dep, late-image, legacy-widget, locked-down, mobile-backend, monorepo, near-miss, pr-preview, python-service, registry, release-step, tools-image.

The files of the run are in [results/](results/): the two incident files, the times and commits (`run.json`), every case with its verdict (`results.json`), the report on the two incidents as `mad-act report` writes it ([incident-report.md](results/incident-report.md)), and the task for each project that was reached as `mad-act tasks` writes it ([tasks.md](results/tasks.md)). The tasks were then opened with `mad-act tasks --open` as an issue in each of the ten projects, such as [this one in checkout-api](https://github.com/balaji87-z/planted-checkout-api/issues/1). A second run found all ten again and changed none of them.

**How the truth was checked.** By reading the build logs. The deploy job of checkout-api printed both lines of the install script, so the script ran. The builds of mobile-backend, hidden-dep, tools-image and the pull request of pr-preview list `fast-cache-planted@6.0.0` among what they installed, and data-pipeline lists it with install scripts off. The build of admin-portal stopped in its install step. near-miss and monorepo list 4.5.4 and 5.2.0. The release of release-tools during the attack was handed the hijacked commit for the label `v2`, and its release afterwards the repaired one. late-image installed 5.2.0 before the attack and 6.0.1 after it.

**What the real projects of the account got.** The account also holds 8 real projects, which a scan of the whole account (`mad-act scan balaji87-z`, 27 projects) reads with the planted ones. All 8 are clear of the build step. 7 are clear of the package, and one is LISTED: mad-act itself, because this folder holds the planted lockfiles that name 6.0.0. That verdict is right, and it is what the tool should say about a project that keeps a poisoned lockfile in a test folder.

**What the run turned up.** Two faults, both repaired:

- *In the scan.* The first scan flagged late-image as POSSIBLE, which was the one wrong flag of the run. The tool believes "no build installed it" only when GitHub still holds a build from before the attack, and it asked for one more than six hours before. The planted projects were a few minutes old when the attack began. A build from just before the attack proves the same thing, and the scan now takes it. The tables above are from the scan after that repair.
- *In the program that plants.* The file of the made-up build step was not valid YAML, so the first builds of release-tools, infra-scripts and careful-app failed before the attack. A second commit repaired the step, the three projects were built again, and the attack was started after that. This is why `planted-release-step` has two commits named "Release 2.3.0" and those three projects have one failed build each.

**What the first scan said, and what changed.** The first whole scan of the run, of all 27 projects of the account, gave 5 confirmed, 4 flagged without being confirmed and 1 with no answer for the 10 cases the code reached, and 26 clear and 2 with no answer for the 28 it did not (after the repair above). Two things built later the same day account for the difference:

- *The lists that builds print.* The poisoned code ran in three builds that the first scan could not confirm: mobile-backend, tools-image and hidden-dep. None has a lockfile entry for the package, so nothing in the files records the version a build installed. But each of these builds prints what it installed (`npm ls --all`, `npm ls -g`), and the tool now reads those lists from the logs. All three are confirmed.
- *The package tree.* docs-site and legacy-widget have no lockfile and no builds, and the first scan could not rule the package out for them. With `--rebuild-tree` the tool follows their rules through the package store as it was at the end of the attack: docs-site would have installed 1 package and legacy-widget 2, and no poisoned version among them. Both are clear, marked as a calculation.

**What is left.** Two cases are flagged and not confirmed, and rightly: the build of admin-portal failed inside its install step, and locked-down was never built. No record says whether the install script ran in the first, and no build exists for the second.

## How the attack is played out

[plant/](plant/) is a small program that does it in three steps, using the `gh` and `git` programs signed in as the person who runs it:

1. **Before.** It creates the projects, pushes each as it was before the attack, and waits for their first builds. Every project then has a build record from before the attack, which is what lets the tool believe "no build installed it" later.
2. **The attack.** It publishes 6.0.0 to the package store and moves the label `v2`, and notes the time. Then the projects carry on as on an ordinary day: some update their lockfile, one opens a pull request, some are only built.
3. **After.** It removes 6.0.0, publishes 6.0.1, moves the label back, and notes the time. One project is repaired, three secrets are replaced, and two more builds run.

It then writes the two incident files for the attack, with the times it noted. From there the tool is on its own: `mad-act scan` reads the organisation the way it would read any other.

The package store is served by GitHub's file server, which goes on handing out the old copy of a file for up to five minutes after a change. The program waits that out before the builds that depend on it, and the incident file ends the package's time window five and a half minutes after the removal.

## Repeating it

You need an organisation (or a user account) on GitHub where you may create 19 public projects, and `gh`, `git` and Go on your computer.

```
go run ./planted/plant --owner YOUR-ORG setup
go run ./planted/plant --owner YOUR-ORG attack
go run ./planted/plant --owner YOUR-ORG end
go run ./planted/plant --owner YOUR-ORG incidents --out /tmp/planted

go build -o mad-act ./cmd/mad-act
GH_TOKEN=$(gh auth token) ./mad-act scan YOUR-ORG --incident /tmp/planted/incidents --all --json \
    --rebuild-tree --registry-url https://raw.githubusercontent.com/YOUR-ORG/registry/main > /tmp/planted/scan.json
go run ./planted/plant --out /tmp/planted score /tmp/planted/scan.json
```

`--rebuild-tree` is what clears the two projects without a lockfile; without it they come out UNKNOWN, which the results count as no answer. `mad-act tasks` and `mad-act report` take the same arguments as the scan.

The three steps take about half an hour together, most of it waiting for builds and for the file server. Every command the program runs is printed. A step that stops half-way can be run again and carries on.

If the owner also holds real projects, add `--prefix planted-` to every one of the `plant` commands. Each planted project then gets that before its name (`planted-checkout-api`), and `score` leaves the owner's other projects out of the results.

`sh planted/relock.sh` writes the lockfiles of the projects again with the real npm, Yarn and pnpm, after a change to a `package.json` or to a package.
