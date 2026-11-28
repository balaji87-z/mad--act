// Package feed picks up new incidents without anyone typing them in. It
// asks OSV which of the packages a set of projects uses have a
// malicious-package record, turns each record into an incident file, and
// remembers what earlier runs saw so a scheduled run can say what is new.
package feed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/osv"
	"github.com/balaji87-z/mad-act/internal/registry"
)

const (
	stateFile    = "state.json"
	incidentsDir = "incidents"

	// workers is how many records are fetched at the same time.
	workers = 6
)

type Options struct {
	// Dir holds the converted incident files and the state between runs.
	Dir string
	// Offline uses the incident files saved by earlier runs and contacts
	// nobody.
	Offline  bool
	OSV      *osv.Client
	Registry *registry.Client
	// Known are the hand-written incidents the check also uses. A record
	// that one of them already covers is not turned into a second incident.
	Known []*incident.Incident
	Now   time.Time
}

// Feed is one run's view of the public feed.
type Feed struct {
	opts  Options
	state *state
	// unseen are the records no earlier run had saved.
	unseen map[string]bool

	Summary Summary
	// Incidents are the records that apply to the packages asked about and
	// that no known incident covers, sorted by ID.
	Incidents []*incident.Incident
}

type Summary struct {
	Source string `json:"source"`
	// Offline is set when saved incident files were used instead of asking.
	Offline bool `json:"offline,omitempty"`
	// Asked is how many package names were looked up.
	Asked int `json:"package_names_asked"`
	// Excluded is how many names were held back because they match an
	// exclude pattern. It is set by the caller.
	Excluded int `json:"package_names_excluded,omitempty"`
	// Records is how many malicious-package records name one of them.
	Records int       `json:"records"`
	Covered []Covered `json:"already_covered,omitempty"`
	Skipped []Skipped `json:"not_converted,omitempty"`
	// PreviousRun is when the feed was last read with this state folder.
	PreviousRun *time.Time `json:"previous_run,omitempty"`
	// NewIncidents are the incidents no earlier run had seen. It is empty on
	// the first run, when everything is new.
	NewIncidents []string `json:"new_incidents,omitempty"`
	// NewFindings counts the projects whose verdict is new or worse than in
	// the previous run. It is filled in by Compare.
	NewFindings int `json:"new_findings"`
}

type Covered struct {
	Record string `json:"record"`
	By     string `json:"covered_by"`
}

type Skipped struct {
	Record string `json:"record"`
	Reason string `json:"reason"`
}

type state struct {
	Version int       `json:"version"`
	LastRun time.Time `json:"last_run"`
	// Records is keyed by OSV record ID.
	Records map[string]*recordState `json:"records"`
	// Reported is the verdict each project had for each incident at the end
	// of the previous run, keyed by incident ID and then project folder.
	Reported map[string]map[string]string `json:"reported"`
}

type recordState struct {
	Modified  time.Time `json:"modified"`
	FirstSeen time.Time `json:"first_seen"`
	// Skipped is why the record could not be turned into an incident.
	Skipped string `json:"skipped,omitempty"`
	// Packages are the npm packages the record names, so a run without the
	// network can tell which saved incidents apply.
	Packages []string `json:"packages,omitempty"`
	// TimesMissing is set when the registry could not be asked for publish
	// times, so the next run tries again.
	TimesMissing bool `json:"times_missing,omitempty"`
}

// Read brings the incident files in opts.Dir up to date for the given
// package names and returns the incidents that apply to them.
func Read(ctx context.Context, names []string, opts Options) (*Feed, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	opts.Now = opts.Now.UTC().Truncate(time.Second)

	f := &Feed{opts: opts, unseen: map[string]bool{}}
	if err := f.loadState(); err != nil {
		return nil, err
	}
	f.Summary = Summary{Source: "OSV (osv.dev)", Offline: opts.Offline, Asked: len(names)}
	firstRun := f.state.LastRun.IsZero()
	if !firstRun {
		previous := f.state.LastRun
		f.Summary.PreviousRun = &previous
	}

	var ids []string
	if opts.Offline {
		ids = f.savedFor(names)
	} else {
		var err error
		if ids, err = f.refresh(ctx, names); err != nil {
			return nil, err
		}
	}
	f.Summary.Records = len(ids)

	for _, id := range ids {
		rec := f.state.Records[id]
		if rec.Skipped != "" {
			f.Summary.Skipped = append(f.Summary.Skipped, Skipped{Record: id, Reason: rec.Skipped})
			continue
		}
		inc, err := incident.LoadFile(f.incidentPath(id))
		if err != nil {
			return nil, fmt.Errorf("reading a saved feed incident: %w", err)
		}
		if by := CoveredBy(inc, opts.Known); by != "" {
			f.Summary.Covered = append(f.Summary.Covered, Covered{Record: id, By: by})
			continue
		}
		f.Incidents = append(f.Incidents, inc)
		if !firstRun && f.unseen[id] {
			f.Summary.NewIncidents = append(f.Summary.NewIncidents, inc.ID)
		}
	}
	return f, nil
}

// refresh asks OSV about the names and fetches every record that is new or
// has changed since it was saved. It returns the IDs of the records that
// name one of the packages.
func (f *Feed) refresh(ctx context.Context, names []string) ([]string, error) {
	found, err := f.opts.OSV.Malicious(ctx, names)
	if err != nil {
		return nil, err
	}
	modified := map[string]time.Time{}
	for _, refs := range found {
		for _, ref := range refs {
			modified[ref.ID] = ref.Modified
		}
	}
	ids := make([]string, 0, len(modified))
	for id := range modified {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var stale []string
	for _, id := range ids {
		rec := f.state.Records[id]
		switch {
		case rec == nil, !rec.Modified.Equal(modified[id]), rec.TimesMissing:
			stale = append(stale, id)
		case rec.Skipped == "":
			if _, err := os.Stat(f.incidentPath(id)); err != nil {
				stale = append(stale, id)
			}
		}
	}
	if len(stale) == 0 {
		return ids, nil
	}
	if err := os.MkdirAll(filepath.Join(f.opts.Dir, incidentsDir), 0o755); err != nil {
		return nil, err
	}

	type fetched struct {
		id  string
		rec *recordState
		err error
	}
	results := make([]fetched, len(stale))
	var wg sync.WaitGroup
	slots := make(chan struct{}, workers)
	for i, id := range stale {
		wg.Add(1)
		slots <- struct{}{}
		go func(i int, id string) {
			defer wg.Done()
			defer func() { <-slots }()
			rec, err := f.fetch(ctx, id)
			results[i] = fetched{id, rec, err}
		}(i, id)
	}
	wg.Wait()

	var errs []error
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		r.rec.FirstSeen = f.opts.Now
		if old := f.state.Records[r.id]; old != nil {
			r.rec.FirstSeen = old.FirstSeen
		} else {
			f.unseen[r.id] = true
		}
		f.state.Records[r.id] = r.rec
	}
	// A record that could not be read is an incident that was not checked,
	// so the run fails instead of reporting a clean result.
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return ids, nil
}

// fetch reads one record, converts it and saves the incident file.
func (f *Feed) fetch(ctx context.Context, id string) (*recordState, error) {
	record, err := f.opts.OSV.Record(ctx, id)
	if err != nil {
		return nil, err
	}
	rec := &recordState{Modified: record.Modified}
	for _, affected := range record.Affected {
		rec.Packages = append(rec.Packages, affected.Package.Name)
	}
	rec.Packages = unique(rec.Packages)

	times := func(name string) map[string]time.Time {
		if f.opts.Registry == nil {
			return nil
		}
		published, err := f.opts.Registry.PublishTimes(ctx, name)
		// A package the registry has forgotten will not come back, so only
		// other failures are worth another try.
		if err != nil && !errors.Is(err, registry.ErrNotFound) {
			rec.TimesMissing = true
		}
		return published
	}
	inc, reason := Convert(record, times)
	if inc == nil {
		rec.Skipped = reason
		os.Remove(f.incidentPath(id))
		return rec, nil
	}

	data, err := inc.Marshal()
	if err != nil {
		return nil, err
	}
	header := fmt.Sprintf("# Written by \"mad-act feed\" from the OSV record %s (last changed %s).\n"+
		"# It is rewritten when the record changes, so edits here are lost. To add what\n"+
		"# the record does not say, copy it and pass the copy with --incident.\n",
		id, record.Modified.UTC().Format("2006-01-02"))
	if err := os.WriteFile(f.incidentPath(id), append([]byte(header), data...), 0o644); err != nil {
		return nil, err
	}
	return rec, nil
}

// savedFor returns the saved records that name one of the packages.
func (f *Feed) savedFor(names []string) []string {
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}
	var ids []string
	for id, rec := range f.state.Records {
		for _, name := range rec.Packages {
			if wanted[name] {
				ids = append(ids, id)
				break
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// Compare marks what is new in this run's results against the previous run:
// a project is new for an incident when its verdict is LISTED or POSSIBLE
// and is worse than the one the previous run saved. It returns the new
// findings by incident ID and project folder.
func (f *Feed) Compare(results map[string][]check.Result) map[string]map[string]bool {
	fresh := map[string]map[string]bool{}
	for id, list := range results {
		for _, r := range list {
			if r.Verdict < check.Possible {
				continue
			}
			before, _ := check.ParseVerdict(f.state.Reported[id][r.Path])
			if r.Verdict > before {
				if fresh[id] == nil {
					fresh[id] = map[string]bool{}
				}
				fresh[id][r.Path] = true
				f.Summary.NewFindings++
			}
		}
	}
	return fresh
}

// Save records this run, so the next one can tell what is new. Verdicts of
// projects that were not part of this run are kept.
func (f *Feed) Save(results map[string][]check.Result) error {
	for id, list := range results {
		for _, r := range list {
			if r.Verdict < check.Possible {
				delete(f.state.Reported[id], r.Path)
				continue
			}
			if f.state.Reported[id] == nil {
				f.state.Reported[id] = map[string]string{}
			}
			f.state.Reported[id][r.Path] = r.Verdict.String()
		}
		if len(f.state.Reported[id]) == 0 {
			delete(f.state.Reported, id)
		}
	}
	f.state.LastRun = f.opts.Now

	data, err := json.MarshalIndent(f.state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.opts.Dir, 0o755); err != nil {
		return err
	}
	// Written to one side and renamed, so a run that is cut short cannot
	// leave half a file behind.
	tmp := filepath.Join(f.opts.Dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(f.opts.Dir, stateFile))
}

func (f *Feed) loadState() error {
	f.state = &state{Version: 1}
	data, err := os.ReadFile(filepath.Join(f.opts.Dir, stateFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(data, f.state); err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(f.opts.Dir, stateFile), err)
		}
	}
	if f.state.Records == nil {
		f.state.Records = map[string]*recordState{}
	}
	if f.state.Reported == nil {
		f.state.Reported = map[string]map[string]string{}
	}
	return nil
}

func (f *Feed) incidentPath(recordID string) string {
	return filepath.Join(f.opts.Dir, incidentsDir, strings.ToLower(recordID)+".yaml")
}
