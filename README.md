# mad-act

A free, open-source tool that tells a software team whether a poisoned open-source package or build step reached their projects, which projects were hit, and which secrets must be replaced.

**Status:** early. The tool checks projects on disk today. The scan of a whole GitHub organisation, with build records, is the next step. The full plan is in [IDEA.md](IDEA.md).

## What it does today

Give it a folder of projects and it compares each one with a list of known attacks:

- reads npm, Yarn and pnpm lockfiles, as they are now and in every earlier commit
- reads the version rules in `package.json` where there is no lockfile
- reads GitHub Actions workflow files, to list the secrets each build job was given and what its built-in token could do
- notes whether install scripts were switched off, and which build commands fetch packages outside the lockfile
- looks for hijacked build steps, by commit ID and by label

It never sees secret values, and it does not need the network.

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

POSSIBLE  mobile-backend
          package.json asks for fast-cache "^6.0.0", which accepts the poisoned 6.0.0, and there
            is no lockfile to say which version was installed
          Build jobs that would have fetched it:
            ci.yml, job build (installs packages)
              install scripts: not switched off
              secrets in reach: PUSH_KEY
              built-in token: could request short-lived cloud keys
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

## What it does not check

- **Build records.** LISTED and POSSIBLE mean the files allowed the poisoned version, not that a build installed it.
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

## Development

```
go test ./...
```

[testdata/org](testdata/README.md) is a planted organisation: 14 made-up projects, each built to produce a known verdict. After an intended change to the report, run `go test ./cmd/mad-act -update` and read the difference in `testdata/expected-report.txt` before committing.
