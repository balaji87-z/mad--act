# Test data

Everything in this folder is made up for the tests. The package names
(`fast-cache`, `web-kit` and the rest), the build step `acme/release-step`,
the versions, the secrets and the incidents do not describe real attacks.

`org/` is a planted organisation: one folder per project, each built to
produce a known verdict. `incidents/` holds the two made-up incidents the
projects are checked against.

| Project | fast-cache incident | release-step incident | Why |
|---|---|---|---|
| checkout-api | LISTED | CLEAR | npm lockfile names fast-cache 6.0.0 |
| admin-portal | LISTED | CLEAR | Yarn lockfile names it |
| data-pipeline | LISTED | CLEAR | pnpm lockfile names it; the build installs with scripts off |
| locked-down | LISTED | CLEAR | npm lockfile names it; `.npmrc` switches install scripts off |
| mobile-backend | POSSIBLE | CLEAR | no lockfile, and the version rule accepts 6.0.0 |
| tools-image | POSSIBLE | CLEAR | a build runs `npm install -g fast-cache` |
| docs-site | UNKNOWN | CLEAR | no lockfile, package not asked for directly |
| legacy-widget | UNKNOWN | CLEAR | no lockfile; its own rule excludes 6.0.0 but indirect packages are not recorded |
| near-miss | CLEAR | CLEAR | lockfile pins fast-cache 4.5.4 |
| monorepo | CLEAR | CLEAR | a workspace asks for ^6.0.0 but the top lockfile pins 5.2.0 |
| python-service | CLEAR | CLEAR | does not use npm packages |
| release-tools | CLEAR | POSSIBLE | uses acme/release-step by a label that was moved |
| infra-scripts | CLEAR | LISTED | uses acme/release-step pinned to the bad commit |
| careful-app | CLEAR | CLEAR | uses acme/release-step pinned to a good commit |

## Feed

`feed/osv/` holds made-up OSV records and `feed/registry/` the made-up
answers of the npm registry for the packages they name. The tests serve both
from a local server, so no test uses the network. The record IDs start with
`MAL-0000-`, which no real record does. `expected-feed-report.txt` is the
report for the planted organisation checked against the two incident files
above and this feed.

| Record | Package | What it tests | Result |
|---|---|---|---|
| MAL-0000-101 | fast-cache 6.0.0 | a record an incident file already covers | left out, named in the opening lines |
| MAL-0000-102 | tiny-queue 2.4.0 | listed versions; the window start comes from the registry | checkout-api and admin-portal LISTED |
| MAL-0000-103 | markdown-thing, every version | a whole package; npm's placeholder version is not a poisoned one | docs-site POSSIBLE |
| MAL-0000-104 | some-linter 1.0.0 up to 1.2.0 | a run of versions instead of a list | tools-image POSSIBLE, through `npx some-linter` |
| MAL-0000-105 | web-kit "2.x" | a record with no exact version | not converted, named in the opening lines |
