======== Task for balaji87-z/planted-checkout-api: [mad-act] planted-fast-cache: a build ran the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build installed fast-cache-planted 6.0.0: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-checkout-api/actions/runs/46172690221))
- "example-exfil.invalid", a web address this malware contacts, is in the log of 1 build: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-checkout-api/actions/runs/46172690221))
- package-lock.json named fast-cache-planted 6.0.0 in the past, first in commit 307309a on 2026-11-28; the current file does not

Build jobs that ran it, going by the build records:

- `ci.yml`, job `test` (installed it in 1 build): secrets in reach: none named in the workflow; built-in token: read only; install scripts: not switched off
- `ci.yml`, job `deploy` (installed it, left a trace in its log in 1 build): secrets in reach: AWS_DEPLOY_KEY, NPM_TOKEN, STRIPE_API_KEY; built-in token: could change code, publish packages; install scripts: not switched off

## To do

- [x] Replace `AWS_DEPLOY_KEY` (cloud account): replaced on 2026-11-28
- [ ] Replace `NPM_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2026-11-28
- [ ] Replace `STRIPE_API_KEY` (payments): NOT REPLACED, last changed 2026-11-28
- [x] Move off the poisoned code: no file names it now (`package-lock.json` named fast-cache-planted 6.0.0, first in commit 307309a)
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Make installs wait a few days before taking a new version: min-release-age in .npmrc. package-lock.json took fast-cache-planted 6.0.0 less than an hour after it was published.
- Switch install scripts off: ignore-scripts=true in .npmrc. This malware would not have run.
- Keep secrets out of jobs that install packages: job deploy holds 3.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-data-pipeline: [mad-act] planted-fast-cache: a build ran the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build installed fast-cache-planted 6.0.0: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-data-pipeline/actions/runs/46172695618))
- pnpm-lock.yaml names fast-cache-planted 6.0.0

Build jobs that ran it, going by the build records:

- `ci.yml`, job `build` (installed it in 1 build): secrets in reach: WAREHOUSE_PASSWORD; built-in token: read only; install scripts: switched off, so this job downloaded the poisoned version without running its install script

## To do

- [x] `WAREHOUSE_PASSWORD` needs no replacing: the jobs that hold it install with install scripts off, and this malware starts from an install script
- [ ] Move off the poisoned code: `pnpm-lock.yaml` names fast-cache-planted 6.0.0
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Make installs wait a few days before taking a new version: minimumReleaseAge in pnpm's settings. pnpm-lock.yaml took fast-cache-planted 6.0.0 less than an hour after it was published.
- Keep secrets out of jobs that install packages: job build holds 1.

## Notes

- 1 build command fetches packages outside the lockfile; the tool did not follow what they bring in: "npm install -g pnpm@9 --registry=https://registry.npmjs.org/"

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-hidden-dep: [mad-act] planted-fast-cache: a build ran the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build listed fast-cache-planted 6.0.0 among the installed packages: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-hidden-dep/actions/runs/46172708245))
- package.json has no lockfile, and web-kit-planted 2.3.0, which it would have installed, asks for fast-cache-planted "^5.0.0 || ^6.0.0", which accepts the poisoned 6.0.0 (worked out from the registry as it was on 2026-11-28 at 17:59 UTC)

Build jobs that ran it, going by the build records:

- `ci.yml`, job `build` (installed it in 1 build): secrets in reach: SEARCH_API_KEY; built-in token: read only; install scripts: not switched off

## To do

- [ ] Replace `SEARCH_API_KEY` (not recognised): NOT REPLACED, last changed 2026-11-28
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Commit a lockfile and install with "npm ci" (or the same in Yarn or pnpm), so builds install the recorded versions and not whatever is newest that day.
- Switch install scripts off: ignore-scripts=true in .npmrc. This malware would not have run.
- Keep secrets out of jobs that install packages: job build holds 1.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-mobile-backend: [mad-act] planted-fast-cache: a build ran the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build listed fast-cache-planted 6.0.0 among the installed packages: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-mobile-backend/actions/runs/46172705856))
- package.json asks for fast-cache-planted ">=5.0.0", which accepts the poisoned 6.0.0, and there is no lockfile to say which version was installed

Build jobs that ran it, going by the build records:

- `ci.yml`, job `build` (installed it in 1 build): secrets in reach: PUSH_KEY; built-in token: could request short-lived cloud keys; install scripts: not switched off

## To do

- [x] Replace `PUSH_KEY` (can change code): replaced on 2026-11-28
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Commit a lockfile and install with "npm ci" (or the same in Yarn or pnpm), so builds install the recorded versions and not whatever is newest that day.
- Switch install scripts off: ignore-scripts=true in .npmrc. This malware would not have run.
- Keep secrets out of jobs that install packages: job build holds 1.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-pr-preview: [mad-act] planted-fast-cache: a build ran the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build installed fast-cache-planted 6.0.0: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-pr-preview/actions/runs/46172704246))
- package-lock.json named fast-cache-planted 6.0.0 in the past, first in commit 04616de on 2026-11-28; the current file does not

Build jobs that ran it, going by the build records:

- `ci.yml`, job `build` (installed it in 1 build): secrets in reach: PREVIEW_TOKEN; built-in token: read only; install scripts: not switched off

## To do

- [ ] Replace `PREVIEW_TOKEN` (not recognised): NOT REPLACED, last changed 2026-11-28
- [x] Move off the poisoned code: no file names it now (`package-lock.json` named fast-cache-planted 6.0.0, first in commit 04616de)
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Make installs wait a few days before taking a new version: min-release-age in .npmrc. package-lock.json took fast-cache-planted 6.0.0 less than an hour after it was published.
- Switch install scripts off: ignore-scripts=true in .npmrc. This malware would not have run.
- Keep secrets out of jobs that install packages: job build holds 1.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-tools-image: [mad-act] planted-fast-cache: a build ran the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build listed fast-cache-planted 6.0.0 among the installed packages: build 2 of image.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-tools-image/actions/runs/46172710276))
- .github/workflows/image.yml, job image, runs "sudo npm install -g fast-cache-planted --registry=https://raw.githubusercontent.com/balaji87-z/pl...", which fetches fast-cache-planted fresh instead of using the lockfile

Build jobs that ran it, going by the build records:

- `image.yml`, job `image` (installed it in 1 build): secrets in reach: REGISTRY_PASSWORD; built-in token: not set in the workflow, so the repository's default applies (read-only, or read and write); install scripts: not switched off

## To do

- [ ] Replace `REGISTRY_PASSWORD` (publishes packages or images): NOT REPLACED, last changed 2026-11-28
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Give "sudo npm install -g fast-cache-planted --registry=https://raw.githubusercontent.com/balaji87-z/pl..." an exact version, or add the package to devDependencies so the lockfile records it.
- Keep secrets out of jobs that install packages: job image holds 1.
- Set "permissions:" in image.yml, so the built-in token is read-only unless a job needs more.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-admin-portal: [mad-act] planted-fast-cache: the files name the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**LISTED: the files name the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- yarn.lock names fast-cache-planted 6.0.0
- 1 build started to install fast-cache-planted 6.0.0 and the record does not show the install finishing: build 2 of build.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-admin-portal/actions/runs/46172692702))

Build jobs that ran it, going by the build records:

- `build.yml`, job `test` (may have installed it in 1 build): secrets in reach: DATABASE_URL, SLACK_WEBHOOK; built-in token: not set in the workflow, so the repository's default applies (read-only, or read and write); install scripts: not switched off

## To do

- [ ] Replace `DATABASE_URL` (database): NOT REPLACED, last changed 2026-11-28
- [ ] Replace `SLACK_WEBHOOK` (chat or notification): NOT REPLACED, last changed 2026-11-28
- [ ] Move off the poisoned code: `yarn.lock` names fast-cache-planted 6.0.0
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Make installs wait a few days before taking a new version: npmMinimalAgeGate in .yarnrc.yml (Yarn 4). yarn.lock took fast-cache-planted 6.0.0 less than an hour after it was published.
- Switch install scripts off: enableScripts: false in .yarnrc.yml. This malware would not have run.
- Keep secrets out of jobs that install packages: job test holds 2.
- Set "permissions:" in build.yml, so the built-in token is read-only unless a job needs more.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-locked-down: [mad-act] planted-fast-cache: the files name the poisoned code

<!-- mad-act task for incident planted-fast-cache -->
**LISTED: the files name the poisoned code.** Incident `planted-fast-cache`: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Poisoned: fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- package-lock.json names fast-cache-planted 6.0.0 (at node_modules/fast-cache-planted)

Build jobs that would have fetched it:

- `ci.yml`, job `build` (installs packages): secrets in reach: VAULT_TOKEN; built-in token: not set in the workflow, so the repository's default applies (read-only, or read and write); install scripts: switched off, so this job downloaded the poisoned version without running its install script

## To do

- [x] `VAULT_TOKEN` needs no replacing: the jobs that hold it install with install scripts off, and this malware starts from an install script
- [ ] Move off the poisoned code: `package-lock.json` names fast-cache-planted 6.0.0
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Make installs wait a few days before taking a new version: min-release-age in .npmrc. package-lock.json took fast-cache-planted 6.0.0 less than an hour after it was published.
- Keep secrets out of jobs that install packages: job build holds 1.
- Set "permissions:" in ci.yml, so the built-in token is read-only unless a job needs more.

## Notes

- GitHub holds no build of this project from before the attack began. It deletes old builds, after 90 days unless the organisation chose another period. So the records cannot show whether a build ran the poisoned code, and this comes from the files alone.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-infra-scripts: [mad-act] planted-release-step: a build ran the poisoned code

<!-- mad-act task for incident planted-release-step -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-release-step`: Planted test, not a real attack: the label v2 of balaji87-z/planted-release-step was moved to a hijacked copy

Poisoned: build step balaji87-z/planted-release-step. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:53 UTC.
This malware steals secrets from the machine that runs it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build ran balaji87-z/planted-release-step pinned to the bad commit c9df6e0: build 3 of release.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-infra-scripts/actions/runs/46172705822))
- .github/workflows/release.yml, job publish, runs balaji87-z/planted-release-step pinned to the bad commit c9df6e0

Build jobs that ran it, going by the build records:

- `release.yml`, job `publish` (ran the build step in 1 build): secrets in reach: INFRA_RELEASE_TOKEN; built-in token: not set in the workflow, so the repository's default applies (read-only, or read and write)

## To do

- [ ] Replace `INFRA_RELEASE_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2026-11-28
- [ ] Move off the poisoned code: `.github/workflows/release.yml` pins balaji87-z/planted-release-step to the bad commit c9df6e0
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Set "permissions:" in release.yml, so the built-in token is read-only unless a job needs more.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

======== Task for balaji87-z/planted-release-tools: [mad-act] planted-release-step: a build ran the poisoned code

<!-- mad-act task for incident planted-release-step -->
**CONFIRMED: a build ran the poisoned code.** Incident `planted-release-step`: Planted test, not a real attack: the label v2 of balaji87-z/planted-release-step was moved to a hijacked copy

Poisoned: build step balaji87-z/planted-release-step. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:53 UTC.
This malware steals secrets from the machine that runs it.

## What was found

As of 2026-11-28 at 18:45 UTC:

- 1 build ran balaji87-z/planted-release-step@v2 while that label pointed at the bad commit c9df6e0, which the build log names: build 3 of release.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-release-tools/actions/runs/46172723413))

Build jobs that ran it, going by the build records:

- `release.yml`, job `publish` (ran the build step in 1 build): secrets in reach: RELEASE_TOKEN, SIGNING_KEY; built-in token: could change code

## To do

- [x] Replace `RELEASE_TOKEN` (publishes packages or images): replaced on 2026-11-28
- [ ] Replace `SIGNING_KEY` (signs releases): NOT REPLACED, last changed 2026-11-28
- [ ] Where a secret was replaced, check that its old value was cancelled where it was issued, and look there for any use of it since the attack began. The tool cannot see either.

## To keep the next one out

- Name balaji87-z/planted-release-step by a full commit ID, not the label v2, which can be moved to other code.

---
Written by [mad-act](https://github.com/balaji87-z/mad-act) from this project's files and build records. Source of the incident: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md. A later run rewrites this text, and sets the ticks of the first list from what GitHub records.

10 tasks written and none opened. Run again with --open to open them as issues.
