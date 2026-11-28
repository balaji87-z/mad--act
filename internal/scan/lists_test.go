package scan

import (
	"reflect"
	"strings"
	"testing"

	"github.com/balaji87-z/mad-act/internal/check"
)

// The logs below are cut from real ones: the builds of the planted test
// organisation on GitHub of 2026-11-28, and "yarn list" run by hand.
func TestListsInALog(t *testing.T) {
	for _, c := range []struct {
		name, log string
		lists     []check.Listing
		installed map[string][]string
	}{
		{"npm, the whole tree", `2026-11-28T17:51:37.1Z ##[group]Run npm install
2026-11-28T17:51:37.2Z ` + "\x1b[36;1mnpm install\x1b[0m" + `
2026-11-28T17:51:37.3Z ##[endgroup]
2026-11-28T17:51:38.0Z added 2 packages in 512ms
2026-11-28T17:51:38.3189291Z ##[group]Run npm ls --all || true
2026-11-28T17:51:38.3189523Z ` + "\x1b[36;1mnpm ls --all || true\x1b[0m" + `
2026-11-28T17:51:38.3221431Z shell: /usr/bin/bash -e {0}
2026-11-28T17:51:38.3221630Z ##[endgroup]
2026-11-28T17:51:38.5498939Z mobile-backend@1.0.0 /home/runner/work/planted-mobile-backend/planted-mobile-backend
2026-11-28T17:51:38.5499739Z ├── fast-cache-planted@6.0.0
2026-11-28T17:51:38.5500190Z └─┬ web-kit-planted@2.3.0
2026-11-28T17:51:38.5500453Z   └── fast-cache-planted@6.0.0 deduped
2026-11-28T17:51:38.5500676Z 
2026-11-28T17:51:38.5804589Z Post job cleanup.
2026-11-28T17:51:38.6472443Z ├── not-a-package@9.9.9
`,
			[]check.Listing{{Manager: "npm", Full: true}},
			map[string][]string{"fast-cache-planted": {"6.0.0"}, "web-kit-planted": {"2.3.0"}}},

		{"pnpm, five levels", `2026-11-28T17:51:37.3391103Z ##[group]Run pnpm ls --depth 5 || true
2026-11-28T17:51:37.3391426Z ` + "\x1b[36;1mpnpm ls --depth 5 || true\x1b[0m" + `
2026-11-28T17:51:37.3420972Z ##[endgroup]
2026-11-28T17:51:37.6122887Z Legend: production dependency, optional only, dev only
2026-11-28T17:51:37.6123175Z 
2026-11-28T17:51:37.6123436Z data-pipeline@1.0.0 /home/runner/work/planted-data-pipeline/planted-data-pipeline (PRIVATE)
2026-11-28T17:51:37.6123821Z 
2026-11-28T17:51:37.6123915Z dependencies:
2026-11-28T17:51:37.6124141Z web-kit-planted 2.3.0
2026-11-28T17:51:37.6124645Z └── fast-cache-planted 6.0.0
2026-11-28T17:51:37.6271825Z Post job cleanup.
`,
			[]check.Listing{{Manager: "pnpm"}},
			map[string][]string{"fast-cache-planted": {"6.0.0"}, "web-kit-planted": {"2.3.0"}}},

		{"npm, the machine's packages", `2026-11-28T17:51:37.9910605Z ##[group]Run npm ls -g --depth 0 || true
2026-11-28T17:51:37.9911216Z ` + "\x1b[36;1mnpm ls -g --depth 0 || true\x1b[0m" + `
2026-11-28T17:51:37.9936195Z ##[endgroup]
2026-11-28T17:51:38.2553792Z /usr/local/lib
2026-11-28T17:51:38.2554886Z ├── @bazel/bazelisk@v1.28.1
2026-11-28T17:51:38.2555718Z ├── corepack@0.36.0
2026-11-28T17:51:38.2556670Z ├── fast-cache-planted@6.0.0
2026-11-28T17:51:38.2558847Z └── yarn@1.22.22
`,
			[]check.Listing{{Manager: "npm", Global: true, Full: true}},
			map[string][]string{"@bazel/bazelisk": {"1.28.1"}, "corepack": {"0.36.0"}, "fast-cache-planted": {"6.0.0"}, "yarn": {"1.22.22"}}},

		{"Yarn, in the second line of a script", `2026-01-12T10:00:00.1Z ##[group]Run yarn install --frozen-lockfile
2026-01-12T10:00:00.2Z ` + "\x1b[36;1myarn install --frozen-lockfile\x1b[0m" + `
2026-01-12T10:00:00.2Z ` + "\x1b[36;1myarn list\x1b[0m" + `
2026-01-12T10:00:00.3Z ##[endgroup]
2026-01-12T10:00:01.0Z yarn list v1.22.22
2026-01-12T10:00:01.0Z ├─ @types/ms@0.7.34
2026-01-12T10:00:01.0Z ├─ debug@4.3.4
2026-01-12T10:00:01.0Z │  └─ ms@^2.1.1
2026-01-12T10:00:01.0Z └─ ms@2.1.2
2026-01-12T10:00:01.0Z Done in 0.02s.
`,
			[]check.Listing{{Manager: "yarn", Full: true}},
			map[string][]string{"@types/ms": {"0.7.34"}, "debug": {"4.3.4"}, "ms": {"2.1.2"}}},

		{"a package that is asked for and missing", `2026-01-12T10:00:00.1Z ##[group]Run npm ls --all
2026-01-12T10:00:00.3Z ##[endgroup]
2026-01-12T10:00:01.0Z app@1.0.0 /home/runner/work/app/app
2026-01-12T10:00:01.0Z ├── UNMET DEPENDENCY fast-cache@6.0.0
2026-01-12T10:00:01.0Z └── keyv@5.0.0
`,
			[]check.Listing{{Manager: "npm", Full: true}},
			map[string][]string{"keyv": {"5.0.0"}}},

		{"no list", `2026-01-12T10:00:00.1Z ##[group]Run npm ci
2026-01-12T10:00:00.3Z ##[endgroup]
2026-01-12T10:00:01.0Z ├── keyv@5.0.0
`, nil, nil},
	} {
		log := &check.Log{}
		reader := &listReader{log: log}
		for _, line := range strings.SplitAfter(c.log, "\n") {
			reader.line([]byte(line))
		}
		reader.finish()
		if !reflect.DeepEqual(log.Lists, c.lists) {
			t.Errorf("%s: lists = %+v, want %+v", c.name, log.Lists, c.lists)
		}
		if !reflect.DeepEqual(log.Installed, c.installed) {
			t.Errorf("%s: installed = %v, want %v", c.name, log.Installed, c.installed)
		}
	}
}

func TestListCommands(t *testing.T) {
	for _, c := range []struct {
		line string
		want *check.Listing
	}{
		{"npm ls --all", &check.Listing{Manager: "npm", Full: true}},
		{"npm ls", &check.Listing{Manager: "npm"}},
		{"npm ci && npm ls -a || true", &check.Listing{Manager: "npm", Full: true}},
		{"npm ls --all --omit=dev", &check.Listing{Manager: "npm", Partial: true}},
		{"npm ls keyv --all", &check.Listing{Manager: "npm", Partial: true}},
		{"npm ls --all --json", nil},
		{"sudo npm ls -g", &check.Listing{Manager: "npm", Global: true, Full: true}},
		{"pnpm ls --depth Infinity", &check.Listing{Manager: "pnpm", Full: true}},
		{"pnpm -r ls --depth=infinity", &check.Listing{Manager: "pnpm", Full: true}},
		{"pnpm ls", &check.Listing{Manager: "pnpm"}},
		{"yarn list", &check.Listing{Manager: "yarn", Full: true}},
		{"yarn list --depth=0", &check.Listing{Manager: "yarn"}},
		{"yarn global list", &check.Listing{Manager: "yarn", Global: true, Full: true}},
		{"npm install", nil},
		{"ls -la", nil},
		{"echo npm; ls", nil},
	} {
		got, ok := listCommand(c.line)
		switch {
		case c.want == nil && ok:
			t.Errorf("%q is taken for a list: %+v", c.line, got)
		case c.want != nil && (!ok || got != *c.want):
			t.Errorf("%q = %+v, %v; want %+v", c.line, got, ok, *c.want)
		}
	}
}
