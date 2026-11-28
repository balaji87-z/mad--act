package fresh

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

func fetch(times *Times, name string, versions ...string) {
	times.Fetch(context.Background(), map[string][]string{name: versions}, nil)
}

func TestReleaseTimesAreKeptBetweenRuns(t *testing.T) {
	dir := t.TempDir()
	source := &fakeRegistry{releases: map[string]map[string]string{
		"tiny-queue":    {"2.3.0": "2025-11-20T14:00:00Z"},
		"@acme/web-kit": {"1.0.0": "2025-01-01T00:00:00Z"},
	}}

	first := &Times{Source: source, Dir: dir}
	fetch(first, "tiny-queue", "2.3.0")
	fetch(first, "@acme/web-kit", "1.0.0")
	fetch(first, "tiny-queue", "2.3.0") // already known in this run
	if got, answer := first.Of("tiny-queue", "2.3.0"); answer != Known || !got.Equal(at("2025-11-20T14:00:00Z")) {
		t.Fatalf("tiny-queue 2.3.0: %v, answer %d", got, answer)
	}
	if first.Asked != 2 {
		t.Errorf("asked about %d packages, want 2", first.Asked)
	}

	// A later run finds both on disk, the scoped name included.
	second := &Times{Source: source, Dir: dir}
	fetch(second, "tiny-queue", "2.3.0")
	fetch(second, "@acme/web-kit", "1.0.0")
	if _, answer := second.Of("@acme/web-kit", "1.0.0"); answer != Known || second.Asked != 0 {
		t.Errorf("second run: answer %d after asking about %d packages, want none asked", answer, second.Asked)
	}

	// A version the record lacks may have been released since. A record
	// made moments ago is trusted; an older one is fetched again.
	source.releases["tiny-queue"]["2.4.0"] = "2026-05-02T08:10:00Z"
	fetch(second, "tiny-queue", "2.4.0")
	if _, answer := second.Of("tiny-queue", "2.4.0"); answer != NotOnRegistry || second.Asked != 0 {
		t.Errorf("fresh record: answer %d after asking about %d packages", answer, second.Asked)
	}
	age(t, second.file("tiny-queue"), 2*time.Hour)
	third := &Times{Source: source, Dir: dir}
	fetch(third, "tiny-queue", "2.4.0")
	if _, answer := third.Of("tiny-queue", "2.4.0"); answer != Known || third.Asked != 1 {
		t.Errorf("old record: answer %d after asking about %d packages, want it fetched again", answer, third.Asked)
	}
}

func TestPackagesTheRegistryDoesNotHave(t *testing.T) {
	dir := t.TempDir()
	source := &fakeRegistry{releases: map[string]map[string]string{}}
	first := &Times{Source: source, Dir: dir}
	fetch(first, "@acme/private", "1.0.0")
	if _, answer := first.Of("@acme/private", "1.0.0"); answer != NotOnRegistry {
		t.Errorf("answer %d, want not on the registry", answer)
	}
	if err, n := first.Failure(); err != nil || n != 0 {
		t.Errorf("a package the registry does not have is not a failure: %v", err)
	}

	// That answer is kept too, so a private package is not asked about on
	// every run, but not for ever: the name may be published one day.
	second := &Times{Source: source, Dir: dir}
	fetch(second, "@acme/private", "1.0.0")
	if second.Asked != 0 {
		t.Errorf("asked again about a package known to be missing")
	}
	age(t, second.file("@acme/private"), 2*time.Hour)
	third := &Times{Source: source, Dir: dir}
	fetch(third, "@acme/private", "1.0.0")
	if third.Asked != 1 {
		t.Errorf("asked about %d packages, want the old answer checked again", third.Asked)
	}
}

func TestRegistryDown(t *testing.T) {
	dir := t.TempDir()
	up := &fakeRegistry{releases: map[string]map[string]string{"tiny-queue": {"2.3.0": "2025-11-20T14:00:00Z"}}}
	fetch(&Times{Source: up, Dir: dir}, "tiny-queue", "2.3.0")
	age(t, (&Times{Dir: dir}).file("tiny-queue"), 2*time.Hour)

	times := &Times{Source: &fakeRegistry{down: true}, Dir: dir}
	times.Fetch(context.Background(), map[string][]string{"tiny-queue": {"2.3.0", "2.4.0"}, "web-kit": {"2.3.0"}}, nil)

	// What an earlier run kept still answers.
	if _, answer := times.Of("tiny-queue", "2.3.0"); answer != Known {
		t.Errorf("tiny-queue 2.3.0: answer %d, want known from the earlier run", answer)
	}
	for _, c := range [][2]string{{"tiny-queue", "2.4.0"}, {"web-kit", "2.3.0"}} {
		if _, answer := times.Of(c[0], c[1]); answer != Failed {
			t.Errorf("%s %s: answer %d, want failed", c[0], c[1], answer)
		}
	}
	if err, n := times.Failure(); err == nil || n != 2 {
		t.Errorf("failure = %v for %d packages, want 2", err, n)
	}
}

func TestNothingIsKeptWithoutAFolder(t *testing.T) {
	source := &fakeRegistry{releases: map[string]map[string]string{"tiny-queue": {"2.3.0": "2025-11-20T14:00:00Z"}}}
	fetch(&Times{Source: source}, "tiny-queue", "2.3.0")
	fetch(&Times{Source: source}, "tiny-queue", "2.3.0")
	if got, want := source.askedFor(), []string{"tiny-queue", "tiny-queue"}; !reflect.DeepEqual(got, want) {
		t.Errorf("asked for %q, want %q", got, want)
	}
}

// age rewrites a kept record so that it looks older.
func age(t *testing.T, file string, by time.Duration) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Fetched = rec.Fetched.Add(-by)
	if data, err = json.Marshal(rec); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
