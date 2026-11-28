# The planted test organisation

This folder builds a small organisation on GitHub in which an attack is acted out, so that `mad-act scan` can be tested against real projects, real builds and real build logs, and the answers compared with what is known to have happened.

**State:** the projects, the package store and the program that plays out the attack are built and tested on this computer. They have not been run on GitHub yet, so there are no results to show.

Nothing in it is harmful. The "poisoned" package and the "hijacked" build step are made up for this test, and each only prints a line or two.

## What is planted

**A package store of its own.** The projects do not install from the npm registry. They install from a folder of plain files in the organisation's `registry` project, laid out the way npm, Yarn and pnpm expect a registry to answer. Its five packages are made up, do nothing, and have names that do not exist on the npm registry (`fast-cache-planted`, `web-kit-planted` and so on). Their code is in [packages/](packages/) and the packed files in [tarballs/](tarballs/).

**A stand-in for a poisoned version.** `fast-cache-planted` 6.0.0 has an install script that prints two lines, one of which names the web address `example-exfil.invalid`. It is published to the store when the planted attack begins and removed when it ends, the way npm removes a poisoned version. `web-kit-planted` accepts it, so projects that never ask for it by name get it too.

**A stand-in for a hijacked build step.** `release-step` is a made-up build step that prints one line. When the attack begins its label `v2` is moved to another commit, which prints a different line, and when the attack ends the label is moved back. That is how the real attacks on build steps worked: no file in the projects that use the step changes.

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
GH_TOKEN=$(gh auth token) ./mad-act scan YOUR-ORG --incident /tmp/planted/incidents --all --json > /tmp/planted/scan.json
go run ./planted/plant --out /tmp/planted score /tmp/planted/scan.json
```

The three steps take about half an hour together, most of it waiting for builds and for the file server. Every command the program runs is printed. A step that stops half-way can be run again and carries on.

`sh planted/relock.sh` writes the lockfiles of the projects again with the real npm, Yarn and pnpm, after a change to a `package.json` or to a package.
