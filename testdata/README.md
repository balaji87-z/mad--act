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
