# mad-act

A free, open-source tool that tells a software team whether a poisoned open-source package or build step reached their projects, which projects were hit, and which secrets must be replaced.

**Status:** early. The tool checks projects on disk today, and picks up new incidents from the public [OSV](https://osv.dev) list by itself. The scan of a whole GitHub organisation, with build records, is not built yet. The full plan is in [IDEA.md](IDEA.md).

## What it does today

Give it a folder of projects and it compares each one with a list of known attacks:

- reads npm, Yarn and pnpm lockfiles, as they are now and in every earlier commit
- reads the version rules in `package.json` where there is no lockfile
- reads GitHub Actions workflow files, to list the secrets each build job was given and what its built-in token could do
- notes whether install scripts were switched off, and which build commands fetch packages outside the lockfile
- looks for hijacked build steps, by commit ID and by label
- lists the secrets to replace, the ones that matter most first
- says, for each project that was exposed, what would keep the next attack out

It never sees secret values. `mad-act check` does not use the network; `mad-act feed` does, and what it sends is described [below](#pick-up-new-incidents-by-itself).

## Try it

You need [Go](https://go.dev/dl/) 1.24 or newer.

```
go build -o mad-act ./cmd/mad-act

./mad-act check ~/code            # every project in a folder
./mad-act check .                 # one project
./mad-act incidents               # the attacks the tool knows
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

## Verdicts

| Verdict | Meaning |
|---|---|
| LISTED | The project's own files name the poisoned version: a lockfile, now or in an earlier commit, or a workflow pinned to a bad commit. |
| POSSIBLE | The files allowed the poisoned version but do not record which version was installed. |
| UNKNOWN | The files do not record enough to say either way, usually because there is no lockfile. |
| CLEAR | The files rule the poisoned version out. |

A fifth verdict, CONFIRMED, needs build records and arrives with the GitHub scan.

The command exits with status 1 when any project is LISTED or POSSIBLE, so it can be used in a script.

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

## What it does not check

- **Build records.** LISTED and POSSIBLE mean the files allowed the poisoned version, not that a build installed it.
- **What a secret can do.** The order of the to-do list is a guess from each secret's name. A name the tool does not recognise is placed in the middle.
- **Attacks nobody has reported**, and old attacks that OSV holds only as an ordinary advisory, not as a malicious-package record. The well-known ones of that kind are among the built-in incident files.
- **Indirect packages of projects without a lockfile.** Their names are written down nowhere, so the feed cannot be asked about them.
- **Developer laptops**, and build systems other than GitHub Actions.
- **Bun lockfiles.** A project that only has one is reported as UNKNOWN.
- **What build commands outside the lockfile bring in**, such as `npx some-tool`. These are listed with `--all`, not followed.
- **Reusable workflows and build steps kept in other repositories.** The tool reads the workflow files in the project only.

## Incident files

Each known attack is one YAML file in [incidents/](incidents/), built into the program. Every file names its public sources, and the start times are the publish times recorded by the npm registry.

| File | Attack |
|---|---|
| `2021-10-ua-parser-js` | ua-parser-js, three poisoned versions |
| `2025-03-tj-actions-changed-files` | the tj-actions/changed-files build step |
| `2025-09-chalk-debug` | chalk, debug and 17 related packages |
| `2026-03-axios` | axios and the plain-crypto-js package it pulled in |
| `2026-08-keyv-cacheable` | keyv and the cacheable packages |

To check your own incident file, run `./mad-act validate my-incident.yaml`, then pass it with `--incident`. The format is described in [IDEA.md](IDEA.md#incident-file).

The incident files that `mad-act feed` makes from OSV records are in the same format, in the `incidents` folder of its state folder. They are rewritten when a record changes. To add what a record does not say, copy the file, edit the copy and pass it with `--incident`.

## Development

```
go test ./...
```

[testdata/org](testdata/README.md) is a planted organisation: 14 made-up projects, each built to produce a known verdict. [testdata/feed](testdata/README.md) holds made-up OSV records and registry answers, which the tests serve from a local server in place of the real ones. After an intended change to the report, run `go test ./cmd/mad-act -update` and read the difference in `testdata/expected-report.txt` and `testdata/expected-feed-report.txt` before committing.
