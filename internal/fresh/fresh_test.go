package fresh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/project"
	"github.com/balaji87-z/mad-act/internal/registry"
	"github.com/balaji87-z/mad-act/internal/testrepo"
)

// Every package name, version and time in these tests is made up.

func at(stamp string) time.Time {
	when, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		panic(err)
	}
	return when
}

// fakeRegistry answers from a table and remembers what it was asked.
type fakeRegistry struct {
	releases map[string]map[string]string
	down     bool

	mu    sync.Mutex
	asked []string
}

func (f *fakeRegistry) PublishTimes(_ context.Context, name string) (map[string]time.Time, error) {
	f.mu.Lock()
	f.asked = append(f.asked, name)
	f.mu.Unlock()
	if f.down {
		return nil, errors.New("the registry is down")
	}
	versions, ok := f.releases[name]
	if !ok {
		return nil, registry.ErrNotFound
	}
	times := map[string]time.Time{}
	for version, stamp := range versions {
		times[version] = at(stamp)
	}
	return times, nil
}

func (f *fakeRegistry) askedFor() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.asked...)
	sort.Strings(out)
	return out
}

var releases = map[string]map[string]string{
	"fast-cache": {"5.2.0": "2025-03-02T08:00:00Z", "6.0.0": "2026-01-12T09:35:00Z"},
	"web-kit":    {"2.2.0": "2025-02-11T08:00:00Z", "2.3.0": "2025-06-10T08:00:00Z"},
	"tiny-queue": {"2.2.0": "2025-06-01T07:00:00Z", "2.3.0": "2025-11-20T14:00:00Z", "2.4.0": "2026-05-02T08:10:00Z"},
	"date-bits":  {"1.0.0": "2026-04-30T09:00:00Z"},
}

var options = Options{AsOf: at("2026-05-04T12:00:00Z"), Wait: 7 * 24 * time.Hour, Since: 365 * 24 * time.Hour}

func incidents(t *testing.T) []*incident.Incident {
	t.Helper()
	loaded, err := incident.LoadPath(filepath.Join("..", "..", "testdata", "incidents"))
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// input reads a project from disk, with its git history when it has one.
func input(t *testing.T, root string) Input {
	t.Helper()
	p, err := project.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	h, err := p.VersionHistory()
	if err != nil {
		t.Fatal(err)
	}
	return Input{Project: p, History: h}
}

func checkOne(t *testing.T, in Input, source Source, opts Options) Result {
	t.Helper()
	report := Check(context.Background(), []Input{in}, incidents(t), &Times{Source: source}, opts, nil)
	if len(report.Results) != 1 {
		t.Fatalf("got %d results, want 1", len(report.Results))
	}
	return report.Results[0]
}

func names(items []Item) []string {
	var out []string
	for _, item := range items {
		out = append(out, item.Label.String()+" "+item.Name+" "+item.Version)
	}
	return out
}

func TestLabelsWithoutHistory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "shop")
	write(t, root, "package.json", `{"name": "shop", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "package-lock.json", testrepo.NPMLock(map[string]string{
		"fast-cache":       "6.0.0",          // named in the fast-cache incident
		"tiny-queue":       "2.4.0",          // released two days before the check
		"web-kit":          "2.3.0",          // released months before
		"date-bits":        "1.0.0",          // released four days before
		"@acme/design-kit": "3.1.0",          // the registry does not have it
		"local-thing":      "file:../local",  // not from the registry at all
		"tiny-queue-old":   "npm:tiny-queue", // not a version number
	}))
	// The same version in a second lockfile is one version in use, not two.
	write(t, root, "tools/yarn.lock", "web-kit@^2.0.0:\n  version \"2.3.0\"\n")
	write(t, root, "tools/package.json", `{"name": "tools", "dependencies": {"web-kit": "^2.0.0"}}`)
	// A package.json with nothing to say which versions it installs.
	write(t, root, "scripts/package.json", `{"name": "scripts", "dependencies": {"web-kit": "^2.0.0"}}`)
	write(t, root, "scripts/bun.lockb", "binary")
	write(t, root, ".github/workflows/ci.yml", `
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: acme/release-step@1111111111111111111111111111111111111111
      - uses: acme/release-step@2222222222222222222222222222222222222222
  again:
    steps:
      - uses: actions/checkout@v4
`)

	source := &fakeRegistry{releases: releases}
	r := checkOne(t, input(t, root), source, options)

	want := []string{
		"POISONED fast-cache 6.0.0",
		"POISONED acme/release-step 1111111111111111111111111111111111111111",
		"TOO FRESH date-bits 1.0.0",
		"TOO FRESH tiny-queue 2.4.0",
	}
	if got := names(r.Items); !reflect.DeepEqual(got, want) {
		t.Errorf("items = %q, want %q", got, want)
	}
	if r.Label != Poisoned {
		t.Errorf("label = %s, want POISONED", r.Label)
	}
	if text := r.Items[3].Text; text != "released 2 days ago" {
		t.Errorf("tiny-queue text = %q", text)
	}
	if r.Items[3].Taken != nil {
		t.Error("without git history there is no time the version was taken")
	}
	if want := []string{"@acme/design-kit 3.1.0", "local-thing file:../local", "tiny-queue-old npm:tiny-queue"}; !reflect.DeepEqual(r.NotOnRegistry, want) {
		t.Errorf("not on the registry = %q, want %q", r.NotOnRegistry, want)
	}
	if want := []string{"scripts/package.json"}; !reflect.DeepEqual(r.Unrecorded, want) {
		t.Errorf("unrecorded = %q, want %q", r.Unrecorded, want)
	}
	if r.Packages != 7 || r.Lockfiles != 2 || r.BuildSteps != 3 || r.StepsByLabel != 1 {
		t.Errorf("packages %d, lockfiles %d, build steps %d (%d by label)", r.Packages, r.Lockfiles, r.BuildSteps, r.StepsByLabel)
	}
	if packages, steps := r.Fine(); packages != 1 || steps != 2 {
		t.Errorf("fine: %d packages and %d build steps, want 1 and 2", packages, steps)
	}
	if r.History != HistoryNone || r.Pace != nil {
		t.Errorf("history %q, pace %+v", r.History, r.Pace)
	}
	// The poisoned package needs no release time, and what is not a version
	// number is never looked up.
	if got, want := source.askedFor(), []string{"@acme/design-kit", "date-bits", "tiny-queue", "web-kit"}; !reflect.DeepEqual(got, want) {
		t.Errorf("asked the registry for %q, want %q", got, want)
	}
}

func TestWaitingPeriod(t *testing.T) {
	root := filepath.Join(t.TempDir(), "shop")
	write(t, root, "package-lock.json", testrepo.NPMLock(map[string]string{"tiny-queue": "2.4.0", "date-bits": "1.0.0"}))
	write(t, root, "package.json", `{"name": "shop"}`)
	in := input(t, root)

	for _, c := range []struct {
		days float64
		want []string
	}{
		{1, nil},
		{3, []string{"TOO FRESH tiny-queue 2.4.0"}},
		{7, []string{"TOO FRESH date-bits 1.0.0", "TOO FRESH tiny-queue 2.4.0"}},
	} {
		opts := options
		opts.Wait = time.Duration(c.days * 24 * float64(time.Hour))
		r := checkOne(t, in, &fakeRegistry{releases: releases}, opts)
		if got := names(r.Items); !reflect.DeepEqual(got, c.want) {
			t.Errorf("waiting %v days: items = %q, want %q", c.days, got, c.want)
		}
	}

	// Judged at an earlier moment, a version that had not been released yet
	// is as fresh as can be.
	opts := options
	opts.AsOf = at("2026-05-01T00:00:00Z")
	r := checkOne(t, in, &fakeRegistry{releases: releases}, opts)
	if len(r.Items) != 2 || r.Items[1].Text != "released after the date checked" {
		t.Errorf("items = %+v", r.Items)
	}
}

// quickShop updates tiny-queue within hours of each release.
func quickShop(t *testing.T, root string) *testrepo.Repo {
	repo := testrepo.New(t, root)
	repo.Write("package.json", `{"name": "quick-shop"}`)
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "2.2.0", "tiny-queue": "2.2.0", "fast-cache": "5.2.0"}))
	repo.Commit("2025-08-01T10:00:00Z", "start")
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "2.2.0", "tiny-queue": "2.3.0", "fast-cache": "5.2.0"}))
	repo.Commit("2025-11-20T17:00:00Z", "update tiny-queue")
	// date-bits is new to the lockfile, so it is not an update.
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "2.3.0", "tiny-queue": "2.3.0", "fast-cache": "5.2.0", "date-bits": "1.0.0"}))
	repo.Commit("2026-04-30T15:00:00Z", "update web-kit, add date-bits")
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"web-kit": "2.3.0", "tiny-queue": "2.4.0", "fast-cache": "5.2.0", "date-bits": "1.0.0"}))
	repo.Commit("2026-05-02T11:10:00Z", "update tiny-queue")
	return repo
}

func TestHistorySaysWhenAVersionWasTaken(t *testing.T) {
	repo := quickShop(t, filepath.Join(t.TempDir(), "quick-shop"))
	source := &fakeRegistry{releases: releases}
	r := checkOne(t, input(t, repo.Root), source, options)

	if got, want := names(r.Items), []string{"TOO FRESH date-bits 1.0.0", "TOO FRESH tiny-queue 2.4.0"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("items = %q, want %q", got, want)
	}
	if got, want := r.Items[0].Text, "released 4 days ago; this project took it 6 hours after its release"; got != want {
		t.Errorf("date-bits: %q, want %q", got, want)
	}
	if got, want := r.Items[1].Text, "released 2 days ago; this project took it 3 hours after its release"; got != want {
		t.Errorf("tiny-queue: %q, want %q", got, want)
	}
	if taken := r.Items[1].Taken; taken == nil || !taken.Equal(at("2026-05-02T11:10:00Z")) {
		t.Errorf("tiny-queue taken at %v", taken)
	}

	// fast-cache 5.2.0 has been in the lockfile since long before the
	// waiting period and was never updated, so nothing needs its release
	// time.
	if got, want := source.askedFor(), []string{"date-bits", "tiny-queue", "web-kit"}; !reflect.DeepEqual(got, want) {
		t.Errorf("asked the registry for %q, want %q", got, want)
	}

	pace := r.Pace
	if r.History != HistoryRead || pace == nil {
		t.Fatalf("history %q, pace %+v", r.History, pace)
	}
	// Three updates: tiny-queue 2.3.0 and 2.4.0, three hours after release
	// each, and web-kit 2.3.0, months after.
	if pace.Updates != 3 || pace.Early != 2 || pace.Median() != 3*time.Hour {
		t.Errorf("pace = %+v (median %s)", pace, pace.Median())
	}
	if q := pace.Quickest; q == nil || q.Name != "tiny-queue" || q.Version != "2.3.0" || q.After() != 3*time.Hour {
		t.Errorf("quickest = %+v", q)
	}
}

func TestPaceCountsOnlyThePeriod(t *testing.T) {
	repo := quickShop(t, filepath.Join(t.TempDir(), "quick-shop"))
	opts := options
	opts.Since = 30 * 24 * time.Hour // from 2026-04-04
	r := checkOne(t, input(t, repo.Root), &fakeRegistry{releases: releases}, opts)
	if r.Pace == nil || r.Pace.Updates != 2 || r.Pace.Early != 1 {
		t.Errorf("pace = %+v, want the two updates since April", r.Pace)
	}
}

// The versions in the first commit of a lockfile were chosen at some time
// before it, so the commit says nothing about how fresh they were taken.
func TestFirstCommitOfALockfile(t *testing.T) {
	repo := testrepo.New(t, filepath.Join(t.TempDir(), "new-shop"))
	repo.Write("package.json", `{"name": "new-shop"}`)
	repo.Write("package-lock.json", testrepo.NPMLock(map[string]string{"tiny-queue": "2.4.0", "web-kit": "2.3.0"}))
	repo.Commit("2026-05-03T10:00:00Z", "start")

	r := checkOne(t, input(t, repo.Root), &fakeRegistry{releases: releases}, options)
	if got, want := names(r.Items), []string{"TOO FRESH tiny-queue 2.4.0"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("items = %q, want %q", got, want)
	}
	if r.Items[0].Text != "released 2 days ago" || r.Items[0].Taken != nil {
		t.Errorf("item = %+v", r.Items[0])
	}
	if r.Pace == nil || r.Pace.Updates != 0 {
		t.Errorf("pace = %+v, want no updates", r.Pace)
	}

	// Once the lockfile has held a version for the whole waiting period,
	// the registry is not asked at all.
	source := &fakeRegistry{releases: releases}
	opts := options
	opts.AsOf = at("2026-06-01T00:00:00Z")
	r = checkOne(t, input(t, repo.Root), source, opts)
	if r.Label != Fine || len(source.askedFor()) != 0 {
		t.Errorf("label %s, asked %q", r.Label, source.askedFor())
	}
}

// A checkout with no lockfile in its history has no pace to report.
func TestNoPaceWithoutALockfile(t *testing.T) {
	repo := testrepo.New(t, filepath.Join(t.TempDir(), "infra"))
	repo.Write(".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n")
	repo.Commit("2026-04-01T10:00:00Z", "start")
	r := checkOne(t, input(t, repo.Root), &fakeRegistry{}, options)
	if r.History != HistoryRead || r.Pace != nil || r.Label != Fine || r.BuildSteps != 1 {
		t.Errorf("result = %+v", r)
	}
}

// A label means bad code only while the attack lasts; a commit ID means the
// same code for ever.
func TestBuildStepLabels(t *testing.T) {
	root := filepath.Join(t.TempDir(), "release-tools")
	write(t, root, ".github/workflows/release.yml", "jobs:\n  release:\n    steps:\n      - uses: acme/release-step@v2\n      - uses: acme/release-step@v3\n")
	in := input(t, root)

	// The made-up incident moved the label v2 from 08:00 to 19:30 on
	// 2026-02-03.
	for moment, want := range map[string][]string{
		"2026-02-03T07:00:00Z": nil,
		"2026-02-03T12:00:00Z": {"POISONED acme/release-step v2"},
		"2026-02-03T20:00:00Z": nil,
	} {
		opts := options
		opts.AsOf = at(moment)
		r := checkOne(t, in, &fakeRegistry{}, opts)
		if got := names(r.Items); !reflect.DeepEqual(got, want) {
			t.Errorf("at %s: items = %q, want %q", moment, got, want)
		}
	}

	// With no end time in the incident file, the label cannot be called
	// fine again.
	all := incidents(t)
	for _, inc := range all {
		for i := range inc.Actions {
			inc.Actions[i].Window.End = nil
		}
	}
	opts := options
	opts.AsOf = at("2026-09-01T00:00:00Z")
	report := Check(context.Background(), []Input{in}, all, &Times{Source: &fakeRegistry{}}, opts, nil)
	items := report.Results[0].Items
	if len(items) != 1 || !strings.Contains(items[0].Text, "does not say that it was moved back") {
		t.Errorf("items = %+v", items)
	}
}

func TestRegistryFailureIsReported(t *testing.T) {
	root := filepath.Join(t.TempDir(), "shop")
	write(t, root, "package.json", `{"name": "shop"}`)
	write(t, root, "package-lock.json", testrepo.NPMLock(map[string]string{"tiny-queue": "2.4.0", "fast-cache": "6.0.0"}))

	report := Check(context.Background(), []Input{input(t, root)}, incidents(t), &Times{Source: &fakeRegistry{down: true}}, options, nil)
	r := report.Results[0]
	// A poisoned version is still found: that needs no registry.
	if got, want := names(r.Items), []string{"POISONED fast-cache 6.0.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("items = %q, want %q", got, want)
	}
	if r.Unread != 1 || report.FailedPackages != 1 || !strings.Contains(report.Failure, "the registry is down") {
		t.Errorf("unread %d, failed %d, failure %q", r.Unread, report.FailedPackages, report.Failure)
	}
	// The version that could not be judged is not counted as fine.
	if packages, _ := r.Fine(); packages != 0 {
		t.Errorf("fine packages = %d, want 0", packages)
	}
}

func TestSpan(t *testing.T) {
	const day = 24 * time.Hour
	for d, want := range map[time.Duration]string{
		20 * time.Second: "less than a minute",
		40 * time.Minute: "40 minutes",
		90 * time.Minute: "1 hour",
		23 * time.Hour:   "23 hours",
		36 * time.Hour:   "1 day",
		13 * day:         "13 days",
		15 * day:         "2 weeks",
		75 * day:         "2 months",
		800 * day:        "2 years",
		-3 * time.Hour:   "3 hours",
	} {
		if got := Span(d); got != want {
			t.Errorf("Span(%s) = %q, want %q", d, got, want)
		}
	}
}
