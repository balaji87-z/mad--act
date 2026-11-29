# Incident report: fast-cache 6.0.0 poisoned

Incident `2026-fast-cache`. Written by mad-act 1.2.3 on 2026-02-20 at 12:00 UTC.

## Summary

- **Poisoned:** fast-cache 6.0.0. Available from 2026-01-12 09:35 UTC to 2026-01-12 13:00 UTC.
- **What it does:** This malware steals secrets from the machine that runs it. It starts from an install script, so a build with install scripts switched off did not run it.
- **Checked:** 14 projects of acme: 2 confirmed, 2 listed, 1 possible, 2 unknown, 7 clear.
- **Result:** 5 projects were reached. **7 items are open**, listed below.
- **Time to safe:** not there yet. 3 of the 5 secrets are not replaced, 39 days after the attack was made public on 2026-01-12 at 12:40 UTC. 1 secret is not counted, because GitHub gave no date for it.

## Timeline

Times are in UTC.

| When | What |
|---|---|
| 2026-01-12 09:35 | The attack began: the poisoned code could be downloaded |
| 2026-01-12 09:52 | checkout-api: a build ran the poisoned code |
| 2026-01-12 10:31 | admin-portal: a build may have run the poisoned code |
| 2026-01-12 11:01 | data-pipeline: a build ran the poisoned code |
| 2026-01-12 11:20 | mobile-backend: a build may have run the poisoned code |
| 2026-01-12 12:40 | The attack was made public |
| 2026-01-12 13:00 | The attack ended: the poisoned code could no longer be downloaded |
| 2026-01-13 08:00 | admin-portal: `DATABASE_URL` replaced |
| 2026-01-14 08:00 | checkout-api: `AWS_DEPLOY_KEY` replaced |
| 2026-02-20 12:00 | This report |

## Projects that were reached

### [checkout-api](https://github.example/acme/checkout-api): CONFIRMED

- 1 build installed fast-cache 6.0.0: build 41 of ci.yml on 2026-01-12 at 09:52 UTC ([build](https://github.example/acme/checkout-api/actions/runs/1002))
- "example-exfil.invalid", a web address this malware contacts, is in the log of 1 build: build 41 of ci.yml on 2026-01-12 at 09:52 UTC ([build](https://github.example/acme/checkout-api/actions/runs/1002))
- package-lock.json named fast-cache 6.0.0 in the past, first in commit 1771a43 on 2026-01-12; the current file does not

| Done | To do |
|---|---|
| yes | Replace `AWS_DEPLOY_KEY` (cloud account): replaced on 2026-01-14 |
| **no** | Replace `NPM_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2025-11-02 |
| **no** | Replace `STRIPE_API_KEY` (payments): NOT REPLACED, last changed 2025-06-01 (organisation secret) |
| yes | Move off the poisoned code: no file names it now (`package-lock.json` named fast-cache 6.0.0, first in commit 1771a43) |

### [data-pipeline](https://github.example/acme/data-pipeline): CONFIRMED

- 1 build installed fast-cache 6.0.0: build 3 of ci.yml on 2026-01-12 at 11:01 UTC ([build](https://github.example/acme/data-pipeline/actions/runs/1202))
- pnpm-lock.yaml names fast-cache 6.0.0

| Done | To do |
|---|---|
| yes | `WAREHOUSE_PASSWORD` needs no replacing: the jobs that hold it install with install scripts off, and this malware starts from an install script |
| **no** | Move off the poisoned code: `pnpm-lock.yaml` names fast-cache 6.0.0 |

### [admin-portal](https://github.example/acme/admin-portal): LISTED

- yarn.lock names fast-cache 6.0.0
- 1 build started to install fast-cache 6.0.0 and the record does not show the install finishing: build 8 of build.yml on 2026-01-12 at 10:31 UTC ([build](https://github.example/acme/admin-portal/actions/runs/1102))

| Done | To do |
|---|---|
| yes | Replace `DATABASE_URL` (database): replaced on 2026-01-13 |
| **no** | Replace `SLACK_WEBHOOK` (chat or notification): NOT REPLACED, last changed 2024-09-09 |
| **no** | Move off the poisoned code: `yarn.lock` names fast-cache 6.0.0 |

### [locked-down](https://github.example/acme/locked-down): LISTED

- package-lock.json names fast-cache 6.0.0 (at node_modules/fast-cache)

| Done | To do |
|---|---|
| yes | `VAULT_TOKEN` needs no replacing: the jobs that hold it install with install scripts off, and this malware starts from an install script |
| **no** | Move off the poisoned code: `package-lock.json` names fast-cache 6.0.0 |

Note: GitHub holds no build of this project from before the attack began. It deletes old builds, after 90 days unless the organisation chose another period. So the records cannot show whether a build ran the poisoned code, and this comes from the files alone.

### [mobile-backend](https://github.example/acme/mobile-backend): POSSIBLE

- package.json asks for fast-cache "^6.0.0", which accepts the poisoned 6.0.0, and there is no lockfile to say which version was installed
- 1 build installed packages without a lockfile while fast-cache 6.0.0 could be downloaded: build 2 of ci.yml on 2026-01-12 at 11:20 UTC ([build](https://github.example/acme/mobile-backend/actions/runs/1402))

| Done | To do |
|---|---|
| **no** | Replace `PUSH_KEY` (can change code): GitHub has no secret of this name for the project now |

## Open items

- checkout-api: Replace `NPM_TOKEN` (publishes packages or images): NOT REPLACED, last changed 2025-11-02
- checkout-api: Replace `STRIPE_API_KEY` (payments): NOT REPLACED, last changed 2025-06-01 (organisation secret)
- data-pipeline: Move off the poisoned code: `pnpm-lock.yaml` names fast-cache 6.0.0
- admin-portal: Replace `SLACK_WEBHOOK` (chat or notification): NOT REPLACED, last changed 2024-09-09
- admin-portal: Move off the poisoned code: `yarn.lock` names fast-cache 6.0.0
- locked-down: Move off the poisoned code: `package-lock.json` names fast-cache 6.0.0
- mobile-backend: Replace `PUSH_KEY` (can change code): GitHub has no secret of this name for the project now
- For every replaced secret: whether its old value was cancelled where it was issued, and whether it was used since the attack began. The tool cannot see either.

How to replace each kind of secret is written in the task of each project (`mad-act tasks`), and `mad-act guide NAME` prints it for one secret.

## Projects that could not be settled

The files of these projects do not record enough to say either way.

- docs-site: package.json has no lockfile, so the versions of packages that its packages bring in are not recorded
- legacy-widget: package.json has no lockfile, so the versions of packages that its packages bring in are not recorded

## Projects that are clear

7 projects: careful-app, infra-scripts, monorepo, near-miss, python-service, release-tools, tools-image.

tools-image: 1 build command fetches packages outside the lockfile; the tool did not follow what they bring in: "npx some-linter ."

tools-image: going by the files alone this would be POSSIBLE: .github/workflows/image.yml, job image, runs "sudo npm install -g fast-cache", which fetches fast-cache fresh instead of using the lockfile. GitHub's build records go back past the start of the attack and show no build that could have fetched the poisoned code, so builds are ruled out.

## What this report does not cover

- Builds and logs that GitHub has deleted. It keeps them for 90 days unless the organisation chose another period. Where the records do not reach back to the attack, the project says so and its verdict comes from the files alone.
- Build logs outside the attack. Logs are searched for the builds that ran while the poisoned version could be downloaded; where an incident does not record when it was removed, that is taken as the 3 days after it appeared.
- Workflows and build steps kept in another file or repository (reusable workflows, composite steps), and installs inside a Dockerfile. A build that hands over to one is listed under its project as not checked.
- A build that was run again. It is dated by its first run, so a second run during the attack of a build first made before it is missed.
- Whether the old value of a replaced secret was cancelled where it was issued. GitHub records that a secret was given a new value, and nothing more.
- Developer laptops, and build systems other than GitHub Actions.

## How this report was made

- mad-act 1.2.3 read the files of 14 projects on GitHub, on every branch and pull request and in every earlier commit, and their build records: 8 builds read, 12 build logs searched, in 85 requests to GitHub. Every one of them was a read.
- What the poisoned code is, and when it could be downloaded, comes from the incident file `2026-fast-cache`, whose sources are: https://example.com/advisory
- Whether a secret was replaced is read from the date GitHub records for its last change. The tool never sees the value of a secret.


# Incident report: acme/release-step build step hijacked

Incident `2026-release-step`. Written by mad-act 1.2.3 on 2026-02-20 at 12:00 UTC.

## Summary

- **Poisoned:** build step acme/release-step. Available from 2026-02-03 08:00 UTC to 2026-02-03 19:30 UTC.
- **What it does:** This malware steals secrets from the machine that runs it.
- **Checked:** 14 projects of acme: 1 confirmed, 1 listed, 12 clear.
- **Result:** 2 projects were reached. **2 items are open**, listed below.
- **Time to safe:** not there yet. 1 of the 2 secrets is not replaced, 17 days after the attack ended on 2026-02-03 at 19:30 UTC.

## Timeline

Times are in UTC.

| When | What |
|---|---|
| 2026-02-03 08:00 | The attack began: the poisoned code could be downloaded |
| 2026-02-03 10:15 | release-tools: a build ran the poisoned code |
| 2026-02-03 19:30 | The attack ended: the poisoned code could no longer be downloaded |
| 2026-02-04 08:00 | release-tools: `RELEASE_TOKEN` replaced |
| 2026-02-20 12:00 | This report |

## Projects that were reached

### [release-tools](https://github.example/acme/release-tools): CONFIRMED

- 1 build ran acme/release-step@v2 while that label pointed at the bad commit 1111111, which the build log names: build 12 of release.yml on 2026-02-03 at 10:15 UTC ([build](https://github.example/acme/release-tools/actions/runs/2002))

| Done | To do |
|---|---|
| yes | Replace `RELEASE_TOKEN` (publishes packages or images): replaced on 2026-02-04 |
| **no** | Replace `SIGNING_KEY` (signs releases): NOT REPLACED, last changed 2025-08-08 |

Note: 1 build ran acme/release-step@v2 during the attack and got a commit that the incident does not name as bad, going by the build log; not counted.

### [infra-scripts](https://github.example/acme/infra-scripts): LISTED

- .github/workflows/release.yml, job publish, runs acme/release-step pinned to the bad commit 1111111

| Done | To do |
|---|---|
| **no** | Move off the poisoned code: `.github/workflows/release.yml` pins acme/release-step to the bad commit 1111111 |

Note: GitHub's build records go back past the start of the attack and show no build that ran the poisoned code, so no build secrets are listed.

## Open items

- release-tools: Replace `SIGNING_KEY` (signs releases): NOT REPLACED, last changed 2025-08-08
- infra-scripts: Move off the poisoned code: `.github/workflows/release.yml` pins acme/release-step to the bad commit 1111111
- For every replaced secret: whether its old value was cancelled where it was issued, and whether it was used since the attack began. The tool cannot see either.

How to replace each kind of secret is written in the task of each project (`mad-act tasks`), and `mad-act guide NAME` prints it for one secret.

## Projects that are clear

12 projects: admin-portal, careful-app, checkout-api, data-pipeline, docs-site, legacy-widget, locked-down, mobile-backend, monorepo, near-miss, python-service, tools-image.

## What this report does not cover

- Builds and logs that GitHub has deleted. It keeps them for 90 days unless the organisation chose another period. Where the records do not reach back to the attack, the project says so and its verdict comes from the files alone.
- Build logs outside the attack. Logs are searched for the builds that ran while the poisoned version could be downloaded; where an incident does not record when it was removed, that is taken as the 3 days after it appeared.
- Workflows and build steps kept in another file or repository (reusable workflows, composite steps), and installs inside a Dockerfile. A build that hands over to one is listed under its project as not checked.
- A build that was run again. It is dated by its first run, so a second run during the attack of a build first made before it is missed.
- Whether the old value of a replaced secret was cancelled where it was issued. GitHub records that a secret was given a new value, and nothing more.
- Developer laptops, and build systems other than GitHub Actions.

## How this report was made

- mad-act 1.2.3 read the files of 14 projects on GitHub, on every branch and pull request and in every earlier commit, and their build records: 8 builds read, 12 build logs searched, in 85 requests to GitHub. Every one of them was a read.
- What the poisoned code is, and when it could be downloaded, comes from the incident file `2026-release-step`, whose sources are: https://example.com/advisory-2
- Whether a secret was replaced is read from the date GitHub records for its last change. The tool never sees the value of a secret.
