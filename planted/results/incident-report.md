# Incident report: Planted test, not a real attack: fast-cache-planted 6.0.0 stands for a poisoned version

Incident `planted-fast-cache`. Written by mad-act 0.1.0-dev on 2026-11-28 at 18:45 UTC.

## Summary

A made-up package of the planted test organisation balaji87-z. Version 6.0.0 was published to the organisation's own package store, with an install script, to stand for a poisoned version, and removed again a few minutes later.

- **Poisoned:** fast-cache-planted 6.0.0. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:59 UTC.
- **What it does:** This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.
- **Checked:** 19 projects (balaji87-z/planted-admin-portal, balaji87-z/planted-careful-app, balaji87-z/planted-checkout-api, balaji87-z/planted-data-pipeline and 15 more): 6 confirmed, 2 listed, 11 clear.
- **Result:** 8 projects were reached. **10 items are open**, listed below.
- **Time to safe:** not there yet. 7 of the 9 secrets are not replaced, 52 minutes after the attack was made public on 2026-11-28 at 17:53 UTC.

## Timeline

Times are in UTC.

| When | What |
|---|---|
| 2026-11-28 17:45 | The attack began: the poisoned code could be downloaded |
| 2026-11-28 17:51 | planted-checkout-api: a build ran the poisoned code |
| 2026-11-28 17:51 | planted-admin-portal: a build may have run the poisoned code |
| 2026-11-28 17:51 | planted-data-pipeline: a build ran the poisoned code |
| 2026-11-28 17:51 | planted-pr-preview: a build ran the poisoned code |
| 2026-11-28 17:51 | planted-mobile-backend: a build ran the poisoned code |
| 2026-11-28 17:51 | planted-hidden-dep: a build ran the poisoned code |
| 2026-11-28 17:51 | planted-tools-image: a build ran the poisoned code |
| 2026-11-28 17:53 | The attack was made public |
| 2026-11-28 17:59 | The attack ended: the poisoned code could no longer be downloaded |
| 2026-11-28 17:59 | planted-checkout-api: `AWS_DEPLOY_KEY` replaced |
| 2026-11-28 17:59 | planted-mobile-backend: `PUSH_KEY` replaced |
| 2026-11-28 18:45 | This report |

## Projects that were reached

### [planted-checkout-api](https://github.com/balaji87-z/planted-checkout-api): CONFIRMED

- 1 build installed fast-cache-planted 6.0.0: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-checkout-api/actions/runs/46172690221))
- "example-exfil.invalid", a web address this malware contacts, is in the log of 1 build: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-checkout-api/actions/runs/46172690221))
- package-lock.json named fast-cache-planted 6.0.0 in the past, first in commit 307309a on 2026-11-28; the current file does not

| Done | To do |
|---|---|
| yes | Replace `AWS_DEPLOY_KEY` (cloud account): replaced on 2026-11-28 |
| **no** | Replace `NPM_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2026-11-28 |
| **no** | Replace `STRIPE_API_KEY` (payments): NOT REPLACED, last changed 2026-11-28 |
| yes | Move off the poisoned code: no file names it now (`package-lock.json` named fast-cache-planted 6.0.0, first in commit 307309a) |

### [planted-data-pipeline](https://github.com/balaji87-z/planted-data-pipeline): CONFIRMED

- 1 build installed fast-cache-planted 6.0.0: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-data-pipeline/actions/runs/46172695618))
- pnpm-lock.yaml names fast-cache-planted 6.0.0

| Done | To do |
|---|---|
| yes | `WAREHOUSE_PASSWORD` needs no replacing: the jobs that hold it install with install scripts off, and this malware starts from an install script |
| **no** | Move off the poisoned code: `pnpm-lock.yaml` names fast-cache-planted 6.0.0 |

Note: 1 build command fetches packages outside the lockfile; the tool did not follow what they bring in: "npm install -g pnpm@9 --registry=https://registry.npmjs.org/".

### [planted-hidden-dep](https://github.com/balaji87-z/planted-hidden-dep): CONFIRMED

- 1 build listed fast-cache-planted 6.0.0 among the installed packages: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-hidden-dep/actions/runs/46172708245))
- package.json has no lockfile, and web-kit-planted 2.3.0, which it would have installed, asks for fast-cache-planted "^5.0.0 || ^6.0.0", which accepts the poisoned 6.0.0 (worked out from the registry as it was on 2026-11-28 at 17:59 UTC)

| Done | To do |
|---|---|
| **no** | Replace `SEARCH_API_KEY` (not recognised): NOT REPLACED, last changed 2026-11-28 |

### [planted-mobile-backend](https://github.com/balaji87-z/planted-mobile-backend): CONFIRMED

- 1 build listed fast-cache-planted 6.0.0 among the installed packages: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-mobile-backend/actions/runs/46172705856))
- package.json asks for fast-cache-planted ">=5.0.0", which accepts the poisoned 6.0.0, and there is no lockfile to say which version was installed

| Done | To do |
|---|---|
| yes | Replace `PUSH_KEY` (can change code): replaced on 2026-11-28 |

### [planted-pr-preview](https://github.com/balaji87-z/planted-pr-preview): CONFIRMED

- 1 build installed fast-cache-planted 6.0.0: build 2 of ci.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-pr-preview/actions/runs/46172704246))
- package-lock.json named fast-cache-planted 6.0.0 in the past, first in commit 04616de on 2026-11-28; the current file does not

| Done | To do |
|---|---|
| **no** | Replace `PREVIEW_TOKEN` (not recognised): NOT REPLACED, last changed 2026-11-28 |
| yes | Move off the poisoned code: no file names it now (`package-lock.json` named fast-cache-planted 6.0.0, first in commit 04616de) |

### [planted-tools-image](https://github.com/balaji87-z/planted-tools-image): CONFIRMED

- 1 build listed fast-cache-planted 6.0.0 among the installed packages: build 2 of image.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-tools-image/actions/runs/46172710276))
- .github/workflows/image.yml, job image, runs "sudo npm install -g fast-cache-planted --registry=https://raw.githubusercontent.com/balaji87-z/pl...", which fetches fast-cache-planted fresh instead of using the lockfile

| Done | To do |
|---|---|
| **no** | Replace `REGISTRY_PASSWORD` (publishes packages or images): NOT REPLACED, last changed 2026-11-28 |

### [planted-admin-portal](https://github.com/balaji87-z/planted-admin-portal): LISTED

- yarn.lock names fast-cache-planted 6.0.0
- 1 build started to install fast-cache-planted 6.0.0 and the record does not show the install finishing: build 2 of build.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-admin-portal/actions/runs/46172692702))

| Done | To do |
|---|---|
| **no** | Replace `DATABASE_URL` (database): NOT REPLACED, last changed 2026-11-28 |
| **no** | Replace `SLACK_WEBHOOK` (chat or notification): NOT REPLACED, last changed 2026-11-28 |
| **no** | Move off the poisoned code: `yarn.lock` names fast-cache-planted 6.0.0 |

### [planted-locked-down](https://github.com/balaji87-z/planted-locked-down): LISTED

- package-lock.json names fast-cache-planted 6.0.0 (at node_modules/fast-cache-planted)

| Done | To do |
|---|---|
| yes | `VAULT_TOKEN` needs no replacing: the jobs that hold it install with install scripts off, and this malware starts from an install script |
| **no** | Move off the poisoned code: `package-lock.json` names fast-cache-planted 6.0.0 |

Note: GitHub holds no build of this project from before the attack began. It deletes old builds, after 90 days unless the organisation chose another period. So the records cannot show whether a build ran the poisoned code, and this comes from the files alone.

## Open items

- planted-checkout-api: Replace `NPM_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2026-11-28
- planted-checkout-api: Replace `STRIPE_API_KEY` (payments): NOT REPLACED, last changed 2026-11-28
- planted-data-pipeline: Move off the poisoned code: `pnpm-lock.yaml` names fast-cache-planted 6.0.0
- planted-hidden-dep: Replace `SEARCH_API_KEY` (not recognised): NOT REPLACED, last changed 2026-11-28
- planted-pr-preview: Replace `PREVIEW_TOKEN` (not recognised): NOT REPLACED, last changed 2026-11-28
- planted-tools-image: Replace `REGISTRY_PASSWORD` (publishes packages or images): NOT REPLACED, last changed 2026-11-28
- planted-admin-portal: Replace `DATABASE_URL` (database): NOT REPLACED, last changed 2026-11-28
- planted-admin-portal: Replace `SLACK_WEBHOOK` (chat or notification): NOT REPLACED, last changed 2026-11-28
- planted-admin-portal: Move off the poisoned code: `yarn.lock` names fast-cache-planted 6.0.0
- planted-locked-down: Move off the poisoned code: `package-lock.json` names fast-cache-planted 6.0.0
- For every replaced secret: whether its old value was cancelled where it was issued, and whether it was used since the attack began. The tool cannot see either.

## Projects that are clear

11 projects: planted-careful-app, planted-docs-site, planted-infra-scripts, planted-late-image, planted-legacy-widget, planted-monorepo, planted-near-miss, planted-python-service, planted-registry, planted-release-step, planted-release-tools.

planted-late-image: going by the files alone this would be POSSIBLE: .github/workflows/image.yml, job image, runs "sudo npm install -g fast-cache-planted --registry=https://raw.githubusercontent.com/balaji87-z/pl...", which fetches fast-cache-planted fresh instead of using the lockfile. GitHub's build records go back past the start of the attack and show no build that could have fetched the poisoned code, so builds are ruled out.

## What this report does not cover

- Builds and logs that GitHub has deleted. It keeps them for 90 days unless the organisation chose another period. Where the records do not reach back to the attack, the project says so and its verdict comes from the files alone.
- Build logs outside the attack. Logs are searched for the builds that ran while the poisoned version could be downloaded; where an incident does not record when it was removed, that is taken as the 3 days after it appeared.
- Workflows and build steps kept in another file or repository (reusable workflows, composite steps), and installs inside a Dockerfile. A build that hands over to one is listed under its project as not checked.
- A build that was run again. It is dated by its first run, so a second run during the attack of a build first made before it is missed.
- Whether the old value of a replaced secret was cancelled where it was issued. GitHub records that a secret was given a new value, and nothing more.
- Developer laptops, and build systems other than GitHub Actions.

## How this report was made

- mad-act 0.1.0-dev read the files of 19 projects on GitHub, on every branch and pull request and in every earlier commit, and their build records: 32 builds read, 37 build logs searched, in 147 requests to GitHub. Every one of them was a read.
- What the poisoned code is, and when it could be downloaded, comes from the incident file `planted-fast-cache`, whose sources are: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md
- Whether a secret was replaced is read from the date GitHub records for its last change. The tool never sees the value of a secret.


# Incident report: Planted test, not a real attack: the label v2 of balaji87-z/planted-release-step was moved to a hijacked copy

Incident `planted-release-step`. Written by mad-act 0.1.0-dev on 2026-11-28 at 18:45 UTC.

## Summary

A made-up build step of the planted test organisation balaji87-z. Its label v2 was moved to a commit that stands for a hijacked copy, a new label v2.4.0 was added there, and both were undone a few minutes later.

- **Poisoned:** build step balaji87-z/planted-release-step. Available from 2026-11-28 17:45 UTC to 2026-11-28 17:53 UTC.
- **What it does:** This malware steals secrets from the machine that runs it.
- **Checked:** 19 projects (balaji87-z/planted-admin-portal, balaji87-z/planted-careful-app, balaji87-z/planted-checkout-api, balaji87-z/planted-data-pipeline and 15 more): 2 confirmed, 17 clear.
- **Result:** 2 projects were reached. **3 items are open**, listed below.
- **Time to safe:** not there yet. 2 of the 3 secrets are not replaced, 52 minutes after the attack was made public on 2026-11-28 at 17:53 UTC.

## Timeline

Times are in UTC.

| When | What |
|---|---|
| 2026-11-28 17:45 | The attack began: the poisoned code could be downloaded |
| 2026-11-28 17:51 | planted-infra-scripts: a build ran the poisoned code |
| 2026-11-28 17:51 | planted-release-tools: a build ran the poisoned code |
| 2026-11-28 17:53 | The attack ended: the poisoned code could no longer be downloaded |
| 2026-11-28 17:53 | The attack was made public |
| 2026-11-28 17:59 | planted-release-tools: `RELEASE_TOKEN` replaced |
| 2026-11-28 18:45 | This report |

## Projects that were reached

### [planted-infra-scripts](https://github.com/balaji87-z/planted-infra-scripts): CONFIRMED

- 1 build ran balaji87-z/planted-release-step pinned to the bad commit c9df6e0: build 3 of release.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-infra-scripts/actions/runs/46172705822))
- .github/workflows/release.yml, job publish, runs balaji87-z/planted-release-step pinned to the bad commit c9df6e0

| Done | To do |
|---|---|
| **no** | Replace `INFRA_RELEASE_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2026-11-28 |
| **no** | Move off the poisoned code: `.github/workflows/release.yml` pins balaji87-z/planted-release-step to the bad commit c9df6e0 |

### [planted-release-tools](https://github.com/balaji87-z/planted-release-tools): CONFIRMED

- 1 build ran balaji87-z/planted-release-step@v2 while that label pointed at the bad commit c9df6e0, which the build log names: build 3 of release.yml on 2026-11-28 at 17:51 UTC ([build](https://github.com/balaji87-z/planted-release-tools/actions/runs/46172723413))

| Done | To do |
|---|---|
| yes | Replace `RELEASE_TOKEN` (publishes packages or images): replaced on 2026-11-28 |
| **no** | Replace `SIGNING_KEY` (signs releases): NOT REPLACED, last changed 2026-11-28 |

## Open items

- planted-infra-scripts: Replace `INFRA_RELEASE_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2026-11-28
- planted-infra-scripts: Move off the poisoned code: `.github/workflows/release.yml` pins balaji87-z/planted-release-step to the bad commit c9df6e0
- planted-release-tools: Replace `SIGNING_KEY` (signs releases): NOT REPLACED, last changed 2026-11-28
- For every replaced secret: whether its old value was cancelled where it was issued, and whether it was used since the attack began. The tool cannot see either.

## Projects that are clear

17 projects: planted-admin-portal, planted-careful-app, planted-checkout-api, planted-data-pipeline, planted-docs-site, planted-hidden-dep, planted-late-image, planted-legacy-widget, planted-locked-down, planted-mobile-backend, planted-monorepo, planted-near-miss, planted-pr-preview, planted-python-service, planted-registry, planted-release-step, planted-tools-image.

## What this report does not cover

- Builds and logs that GitHub has deleted. It keeps them for 90 days unless the organisation chose another period. Where the records do not reach back to the attack, the project says so and its verdict comes from the files alone.
- Build logs outside the attack. Logs are searched for the builds that ran while the poisoned version could be downloaded; where an incident does not record when it was removed, that is taken as the 3 days after it appeared.
- Workflows and build steps kept in another file or repository (reusable workflows, composite steps), and installs inside a Dockerfile. A build that hands over to one is listed under its project as not checked.
- A build that was run again. It is dated by its first run, so a second run during the attack of a build first made before it is missed.
- Whether the old value of a replaced secret was cancelled where it was issued. GitHub records that a secret was given a new value, and nothing more.
- Developer laptops, and build systems other than GitHub Actions.

## How this report was made

- mad-act 0.1.0-dev read the files of 19 projects on GitHub, on every branch and pull request and in every earlier commit, and their build records: 32 builds read, 37 build logs searched, in 147 requests to GitHub. Every one of them was a read.
- What the poisoned code is, and when it could be downloaded, comes from the incident file `planted-release-step`, whose sources are: https://github.com/balaji87-z/mad-act/blob/main/planted/README.md
- Whether a secret was replaced is read from the date GitHub records for its last change. The tool never sees the value of a secret.
