package workflow

import (
	"reflect"
	"strings"
	"testing"
)

const sample = `
name: CI
on: [push]
permissions:
  contents: read
env:
  SENTRY: ${{ secrets.SENTRY_TOKEN }}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
      - name: Install
        run: npm ci --ignore-scripts
      - run: npm test
        env:
          DB: ${{ secrets.DATABASE_URL }}
  deploy:
    name: Deploy to production
    runs-on: ubuntu-latest
    permissions:
      contents: write
      packages: write
      id-token: write
    env:
      AWS_KEY: ${{ secrets.AWS_DEPLOY_KEY }}
    steps:
      - uses: ./.github/actions/local
      - uses: docker://alpine:3.20
      - uses: tj-actions/changed-files@v45
      - name: Install and publish
        run: |
          npm ci
          npx semantic-release
          echo "//registry.npmjs.org/:_authToken=${{ secrets['npm_token'] }}" > .npmrc
        env:
          GH: ${{ secrets.GITHUB_TOKEN }}
  release:
    uses: org/shared/.github/workflows/release.yml@main
    secrets: inherit
  dump:
    runs-on: ubuntu-latest
    permissions: {}
    steps:
      - run: echo '${{ toJSON(secrets) }}'
`

func parseSample(t *testing.T) map[string]Job {
	t.Helper()
	file, err := Parse(".github/workflows/ci.yml", []byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if file.Name != "CI" {
		t.Errorf("workflow name = %q", file.Name)
	}
	jobs := map[string]Job{}
	var order []string
	for _, j := range file.Jobs {
		jobs[j.ID] = j
		order = append(order, j.ID)
	}
	if want := []string{"test", "deploy", "release", "dump"}; !reflect.DeepEqual(order, want) {
		t.Errorf("job order = %v, want %v", order, want)
	}
	return jobs
}

func TestSecretsAreListedPerJob(t *testing.T) {
	jobs := parseSample(t)

	// A job sees its own secrets plus the ones set for the whole workflow,
	// and not the secrets of other jobs.
	if got, want := jobs["test"].Secrets, []string{"DATABASE_URL", "SENTRY_TOKEN"}; !reflect.DeepEqual(got, want) {
		t.Errorf("test secrets = %v, want %v", got, want)
	}
	if got, want := jobs["deploy"].Secrets, []string{"AWS_DEPLOY_KEY", "NPM_TOKEN", "SENTRY_TOKEN"}; !reflect.DeepEqual(got, want) {
		t.Errorf("deploy secrets = %v, want %v", got, want)
	}
	if jobs["test"].AllSecrets || jobs["deploy"].AllSecrets {
		t.Error("test and deploy do not receive every secret")
	}
	if !jobs["release"].AllSecrets {
		t.Error("release uses secrets: inherit, so it receives every secret")
	}
	if !jobs["dump"].AllSecrets {
		t.Error("dump uses toJSON(secrets), so it receives every secret")
	}
	if jobs["release"].Reusable != "org/shared/.github/workflows/release.yml@main" {
		t.Errorf("release reusable = %q", jobs["release"].Reusable)
	}
}

func TestTokenPermissions(t *testing.T) {
	jobs := parseSample(t)

	if got := jobs["test"].Token.Describe(); got != "read only" {
		t.Errorf("test token = %q, want the workflow-level read only", got)
	}
	deploy := jobs["deploy"].Token
	if got, want := deploy.Describe(), "could change code, request short-lived cloud keys, publish packages"; got != want {
		t.Errorf("deploy token = %q, want %q", got, want)
	}
	if !deploy.CanRequestCloudKeys() {
		t.Error("deploy has id-token: write")
	}
	if got := jobs["dump"].Token.Describe(); got != "no access" {
		t.Errorf("dump token = %q, want no access", got)
	}

	unstated, err := Parse("x.yml", []byte("jobs:\n  a:\n    steps:\n      - run: npm ci\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := unstated.Jobs[0].Token.Describe(); !strings.HasPrefix(got, "not set in the workflow") {
		t.Errorf("unstated token = %q", got)
	}

	writeAll, err := Parse("x.yml", []byte("permissions: write-all\njobs:\n  a:\n    steps:\n      - run: npm ci\n"))
	if err != nil {
		t.Fatal(err)
	}
	if token := writeAll.Jobs[0].Token; !strings.Contains(token.Describe(), "write-all") || !token.CanRequestCloudKeys() {
		t.Errorf("write-all token = %q", token.Describe())
	}
}

func TestInstallsAndBuildSteps(t *testing.T) {
	jobs := parseSample(t)

	test := jobs["test"]
	if len(test.Installs) != 1 || test.Installs[0].Command != "npm ci --ignore-scripts" || test.Installs[0].Step != "Install" {
		t.Fatalf("test installs = %+v", test.Installs)
	}
	if !test.ScriptsOff() {
		t.Error("test installs with --ignore-scripts")
	}
	wantActions := []ActionRef{
		{Name: "actions/checkout", Ref: "v4", Step: "step 1", Shown: "Run actions/checkout@v4"},
		{Name: "actions/setup-node", Ref: "49933ea5288caeca8642d1e84afbd3f7d6820020", Pinned: true, Step: "step 2",
			Shown: "Run actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020"},
	}
	if !reflect.DeepEqual(test.Actions, wantActions) {
		t.Errorf("test actions = %+v, want %+v", test.Actions, wantActions)
	}

	deploy := jobs["deploy"]
	if deploy.ScriptsOff() {
		t.Error("deploy runs a plain npm ci")
	}
	if len(deploy.Installs) != 2 {
		t.Fatalf("deploy installs = %+v", deploy.Installs)
	}
	if in := deploy.Installs[1]; in.Manager != "npx" || !in.Outside || in.Packages[0].Name != "semantic-release" {
		t.Errorf("deploy npx install = %+v", in)
	}
	// Local steps and container images are not fetched from another repository.
	if len(deploy.Actions) != 1 || deploy.Actions[0].Name != "tj-actions/changed-files" || deploy.Actions[0].Pinned {
		t.Errorf("deploy actions = %+v", deploy.Actions)
	}
	if deploy.Label() != "deploy (Deploy to production)" {
		t.Errorf("deploy label = %q", deploy.Label())
	}
}

func TestScriptsOffFromEnvironment(t *testing.T) {
	file, err := Parse("x.yml", []byte(`
jobs:
  a:
    env:
      NPM_CONFIG_IGNORE_SCRIPTS: "true"
    steps:
      - run: npm ci
  b:
    steps:
      - run: yarn install --frozen-lockfile
        env:
          YARN_ENABLE_SCRIPTS: false
  c:
    steps:
      - run: npm ci
      - run: npm ci --ignore-scripts
`))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, true, false} {
		if got := file.Jobs[i].ScriptsOff(); got != want {
			t.Errorf("job %s ScriptsOff = %v, want %v", file.Jobs[i].ID, got, want)
		}
	}
}

func TestFindInstalls(t *testing.T) {
	tests := []struct {
		script string
		want   []Install
	}{
		{"npm ci", []Install{{Manager: "npm", Command: "npm ci"}}},
		{"npm install", []Install{{Manager: "npm", Command: "npm install", Loose: true}}},
		{"npm i --no-audit --prefix web", []Install{{Manager: "npm", Command: "npm i --no-audit --prefix web", Loose: true}}},
		{"cd web && npm ci && npm run build", []Install{{Manager: "npm", Command: "npm ci"}}},
		{"sudo npm install -g cache-manager@7", []Install{{Manager: "npm", Command: "sudo npm install -g cache-manager@7", Outside: true, Global: true,
			Packages: []PackageSpec{{Name: "cache-manager", Spec: "7"}}}}},
		{"npm install keyv @cacheable/net@latest --save-dev", []Install{{Manager: "npm", Command: "npm install keyv @cacheable/net@latest --save-dev", Outside: true,
			Packages: []PackageSpec{{Name: "keyv"}, {Name: "@cacheable/net", Spec: "latest"}}}}},
		{"npm install ./local-package", []Install{{Manager: "npm", Command: "npm install ./local-package", Loose: true}}},
		{"npx --yes keyv@6", []Install{{Manager: "npx", Command: "npx --yes keyv@6", Outside: true, Packages: []PackageSpec{{Name: "keyv", Spec: "6"}}}}},
		{"npx -p typescript tsc --noEmit", []Install{{Manager: "npx", Command: "npx -p typescript tsc --noEmit", Outside: true, Packages: []PackageSpec{{Name: "typescript"}}}}},
		{"npm exec -- eslint .", []Install{{Manager: "npx", Command: "npm exec -- eslint .", Outside: true, Packages: []PackageSpec{{Name: "eslint"}}}}},
		{"yarn", []Install{{Manager: "yarn", Command: "yarn"}}},
		{"yarn install --immutable --mode=skip-build", []Install{{Manager: "yarn", Command: "yarn install --immutable --mode=skip-build", ScriptsOff: true}}},
		{"yarn --frozen-lockfile", []Install{{Manager: "yarn", Command: "yarn --frozen-lockfile"}}},
		{"yarn global add ecto", []Install{{Manager: "yarn", Command: "yarn global add ecto", Outside: true, Global: true, Packages: []PackageSpec{{Name: "ecto"}}}}},
		{"yarn dlx create-thing", []Install{{Manager: "npx", Command: "yarn dlx create-thing", Outside: true, Packages: []PackageSpec{{Name: "create-thing"}}}}},
		{"pnpm install --frozen-lockfile --ignore-scripts", []Install{{Manager: "pnpm", Command: "pnpm install --frozen-lockfile --ignore-scripts", ScriptsOff: true}}},
		{"pnpm install --no-frozen-lockfile", []Install{{Manager: "pnpm", Command: "pnpm install --no-frozen-lockfile", Loose: true}}},
		{"pnpm add -g flat-cache", []Install{{Manager: "pnpm", Command: "pnpm add -g flat-cache", Outside: true, Global: true, Packages: []PackageSpec{{Name: "flat-cache"}}}}},
		{"CI=true npm ci 2>&1 | tee install.log", []Install{{Manager: "npm", Command: "CI=true npm ci 2>&1"}}},
		{"npm ci \\\n  --ignore-scripts", []Install{{Manager: "npm", Command: "npm ci --ignore-scripts", ScriptsOff: true}}},
		{"bun install", []Install{{Manager: "bun", Command: "bun install", Loose: true}}},
		{"bun install --frozen-lockfile", []Install{{Manager: "bun", Command: "bun install --frozen-lockfile"}}},
		{"bun ci", []Install{{Manager: "bun", Command: "bun ci"}}},

		// Not installs.
		{"npm test", nil},
		{"npm run build", nil},
		{"yarn build", nil},
		{"pnpm test", nil},
		{"echo npm install keyv", nil},
		{"# npm ci", nil},
		{"npm publish --access public", nil},
	}
	for _, tt := range tests {
		got := FindInstalls(tt.script, ".")
		for i := range got {
			got[i].Dir = "" // the folders are tested below
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("FindInstalls(%q)\n got %+v\nwant %+v", tt.script, got, tt.want)
		}
	}
}

// Which lockfile an install uses depends on the folder it runs in. A
// project with several lockfiles needs this to tell which builds installed
// from the one that names a poisoned version.
func TestInstallFolders(t *testing.T) {
	tests := []struct {
		script, start string
		want          []string // the folder of each install, in order
	}{
		{"npm ci", ".", []string{"."}},
		{"npm ci", "web", []string{"web"}},
		{"npm ci --prefix studio/app", ".", []string{"studio/app"}},
		{"npm --prefix=web ci", "apps", []string{"apps/web"}},
		{"pnpm install -C packages/api", ".", []string{"packages/api"}},
		{"yarn --cwd ./web install", ".", []string{"web"}},
		{"cd web && npm ci && npm run build", ".", []string{"web"}},
		// A change of folder lasts for the rest of the script.
		{"cd web\nnpm ci\ncd ../api\nnpm ci", ".", []string{"web", "api"}},
		// Unless it is inside brackets.
		{"(cd web && npm ci)\nnpm ci", ".", []string{"web", "."}},
		{"pushd web\nnpm ci\npopd\nnpm ci", ".", []string{"web", "."}},
		// An expression stands for a folder the file does not name.
		{"npm ci", "labs/${{ matrix.lab }}/web", []string{"labs/${{matrix.lab}}/web"}},
		{"cd labs/${{ matrix.lab }} && npm ci", ".", []string{"labs/${{matrix.lab}}"}},
		{"cd ${{ github.workspace }}/web && npm ci", "tools", []string{"web"}},
		{"cd \"$GITHUB_WORKSPACE\" && npm ci", "tools", []string{"."}},
		// Where the text does not say, the folder is not known.
		{"cd \"$APP_DIR\" && npm ci", ".", []string{""}},
		{"cd ../.. && npm ci", "web", []string{""}},
		{"cd /srv/app && npm ci", ".", []string{""}},
		{"cd && npm ci", ".", []string{""}},
		{"npm ci", "", []string{""}},
	}
	for _, tt := range tests {
		var got []string
		for _, in := range FindInstalls(tt.script, Folder(".", tt.start)) {
			got = append(got, in.Dir)
		}
		if tt.start == "" {
			got = nil
			for _, in := range FindInstalls(tt.script, "") {
				got = append(got, in.Dir)
			}
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q starting in %q: folders %q, want %q", tt.script, tt.start, got, tt.want)
		}
	}

	// The starting folder comes from the step, or else the job, or else
	// the workflow.
	file, err := Parse(".github/workflows/ci.yml", []byte(`
defaults:
  run:
    working-directory: services
jobs:
  api:
    defaults:
      run:
        working-directory: ./services/api/
    steps:
      - run: npm ci
      - run: npm ci
        working-directory: docs
  web:
    steps:
      - run: npm ci
`))
	if err != nil {
		t.Fatal(err)
	}
	api, web := file.Jobs[0], file.Jobs[1]
	if api.Installs[0].Dir != "services/api" || api.Installs[1].Dir != "docs" || web.Installs[0].Dir != "services" {
		t.Errorf("folders: api %q and %q, web %q", api.Installs[0].Dir, api.Installs[1].Dir, web.Installs[0].Dir)
	}
}

func TestParseRejectsFilesThatAreNotWorkflows(t *testing.T) {
	if _, err := Parse("x.yml", []byte("- just\n- a list\n")); err == nil {
		t.Error("want an error for a file that is not a mapping")
	}
	if _, err := Parse("x.yml", []byte("jobs: [unclosed")); err == nil {
		t.Error("want an error for broken YAML")
	}
}

// The names in a build record are the ones GitHub shows, which are not
// always the ones the workflow file writes.
func TestNamesInBuildRecords(t *testing.T) {
	file, err := Parse(".github/workflows/ci.yml", []byte(`
jobs:
  test:
    strategy:
      matrix:
        node: [18, 20]
    steps:
      - run: |
          npm ci
          npm test
      - name: Install ${{ matrix.node }} tools
        run: npm install -g some-tool
  deploy:
    name: Deploy to ${{ inputs.target }}
    environment: production
    steps:
      - run: npm ci
  publish:
    name: Publish
    environment:
      name: registry
      url: https://example.com
    uses: acme/workflows/.github/workflows/publish.yml@v1
`))
	if err != nil {
		t.Fatal(err)
	}
	test, deploy, publish := file.Jobs[0], file.Jobs[1], file.Jobs[2]

	if got := test.Installs[0].Shown; got != "Run npm ci" {
		t.Errorf("an unnamed step is shown as %q, want the first line of its script", got)
	}
	if got := test.Installs[1].Shown; !SameName(got, "Install 20 tools") || SameName(got, "Install") {
		t.Errorf("step name %q does not match as it should", got)
	}
	if deploy.Environment != "production" || publish.Environment != "registry" {
		t.Errorf("environments = %q, %q", deploy.Environment, publish.Environment)
	}

	for shown, want := range map[string]Job{
		"test (18)":              test,
		"test (20)":              test,
		"Deploy to staging":      deploy,
		"Deploy to (eu) cluster": deploy,
		"Publish / upload":       publish,
		"Publish / upload (npm)": publish,
	} {
		for _, job := range file.Jobs {
			if got := job.Shows(shown); got != (job.ID == want.ID) {
				t.Errorf("job %s shows %q = %v", job.ID, shown, got)
			}
		}
	}
}
