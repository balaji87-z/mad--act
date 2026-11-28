package fresh

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/balaji87-z/mad-act/internal/registry"
)

// Source answers when each version of a package was released.
// registry.Client is the real one.
type Source interface {
	PublishTimes(ctx context.Context, name string) (map[string]time.Time, error)
}

// Answer is what is known about the release time of one version.
type Answer int

const (
	// Known means the release time was found.
	Known Answer = iota
	// NotOnRegistry means the registry does not have the package, or not at
	// that version: a private package, or one installed from somewhere else.
	NotOnRegistry
	// Failed means the registry could not be asked.
	Failed
)

const (
	// A record that lacks a version is trusted for this long before the
	// registry is asked again, since the version may have been released
	// after the record was made.
	recheckAfter = time.Hour
	parallel     = 8
)

// Times collects release times, keeping them in a folder between runs. A
// release time never changes, so a record is only fetched again when it
// lacks a version that is asked for.
type Times struct {
	Source Source
	// Dir is the folder the records are kept in. Empty keeps nothing.
	Dir string

	mu      sync.Mutex
	records map[string]*record
	failed  map[string]error
	// Asked counts the packages the registry was asked about.
	Asked int
}

type record struct {
	Fetched time.Time `json:"fetched"`
	// Missing is set when the registry does not know the package.
	Missing bool                 `json:"missing,omitempty"`
	Times   map[string]time.Time `json:"times,omitempty"`
}

func (r *record) has(versions []string) bool {
	for _, v := range versions {
		if _, ok := r.Times[v]; !ok {
			return false
		}
	}
	return true
}

// Fetch makes the release times of the given versions, by package name,
// available to Of. started is called once before the registry is asked,
// with the number of packages it will be asked about.
func (t *Times) Fetch(ctx context.Context, wanted map[string][]string, started func(packages int)) {
	t.mu.Lock()
	if t.records == nil {
		t.records = map[string]*record{}
		t.failed = map[string]error{}
	}
	var ask []string
	now := time.Now()
	for name, versions := range wanted {
		if name == "" {
			continue
		}
		rec := t.records[name]
		if rec == nil {
			rec = t.load(name)
		}
		if rec != nil {
			t.records[name] = rec
			if (!rec.Missing && rec.has(versions)) || now.Sub(rec.Fetched) < recheckAfter {
				continue
			}
		}
		ask = append(ask, name)
	}
	t.mu.Unlock()
	if len(ask) == 0 {
		return
	}
	sort.Strings(ask)
	if started != nil {
		started(len(ask))
	}

	names := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range names {
				t.ask(ctx, name)
			}
		}()
	}
	for _, name := range ask {
		names <- name
	}
	close(names)
	wg.Wait()
}

func (t *Times) ask(ctx context.Context, name string) {
	times, err := t.Source.PublishTimes(ctx, name)
	rec := &record{Fetched: time.Now().UTC(), Times: times}
	if errors.Is(err, registry.ErrNotFound) {
		rec.Missing, err = true, nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.Asked++
	if err != nil {
		// An older record, if there is one, still answers for the versions
		// it holds.
		t.failed[name] = err
		return
	}
	t.records[name] = rec
	t.save(name, rec)
}

// Of returns the release time of one version. Fetch must have been called
// for it first.
func (t *Times) Of(name, version string) (time.Time, Answer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if rec := t.records[name]; rec != nil {
		if at, ok := rec.Times[version]; ok {
			return at, Known
		}
	}
	if t.failed[name] != nil || t.records[name] == nil {
		return time.Time{}, Failed
	}
	return time.Time{}, NotOnRegistry
}

// Failure returns one of the errors met while asking the registry, and how
// many packages could not be asked about.
func (t *Times) Failure() (error, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var names []string
	for name := range t.failed {
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil, 0
	}
	sort.Strings(names)
	return t.failed[names[0]], len(names)
}

// file is where the record of a package is kept. Escaping the name keeps a
// scoped package ("@scope/name") in the same folder as the rest.
func (t *Times) file(name string) string {
	return filepath.Join(t.Dir, url.PathEscape(name)+".json")
}

func (t *Times) load(name string) *record {
	if t.Dir == "" {
		return nil
	}
	data, err := os.ReadFile(t.file(name))
	if err != nil {
		return nil
	}
	var rec record
	if json.Unmarshal(data, &rec) != nil {
		return nil
	}
	return &rec
}

// save keeps a record for the next run. A record that cannot be written is
// only fetched again next time, so errors are not reported.
func (t *Times) save(name string, rec *record) {
	if t.Dir == "" {
		return
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	if os.MkdirAll(t.Dir, 0o755) != nil {
		return
	}
	tmp, err := os.CreateTemp(t.Dir, "record-*")
	if err != nil {
		return
	}
	_, err = tmp.Write(data)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), t.file(name))
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
}
