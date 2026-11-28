// Package fresh is the safe-version check. It labels every package version
// and build step a project uses as poisoned, too fresh or fine, and measures
// how soon after release the project takes new versions.
package fresh

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/project"
)

// Label is the answer for one version in use. The order matters: a higher
// label is worse.
type Label int

const (
	Fine Label = iota
	// TooFresh is a version released so recently that nobody has had time
	// to notice a problem with it.
	TooFresh
	// Poisoned is a version that a known incident names.
	Poisoned
)

func (l Label) String() string {
	switch l {
	case Poisoned:
		return "POISONED"
	case TooFresh:
		return "TOO FRESH"
	}
	return "FINE"
}

func (l Label) MarshalJSON() ([]byte, error) { return json.Marshal(l.String()) }

const (
	KindPackage   = "package"
	KindBuildStep = "build step"
)

// Item is one version in use that is not fine.
type Item struct {
	Label   Label  `json:"label"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// File is the lockfile or workflow file that names it.
	File      string     `json:"file"`
	Incidents []string   `json:"incidents,omitempty"`
	Released  *time.Time `json:"released,omitempty"`
	// Taken is when the project's lockfile first named the version, where
	// git history says. It is left out for a version that was already in
	// the first commit of the lockfile.
	Taken *time.Time `json:"taken,omitempty"`
	Text  string     `json:"text"`
}

// Pace is how soon after release a project has been updating to new
// versions.
type Pace struct {
	// Updates is how many times in the period a lockfile moved a package it
	// already had to a version it had not named before. Packages that are
	// new to the lockfile are left out: they arrive at whatever version is
	// current, however old, which says nothing about how eagerly the
	// project updates.
	Updates int `json:"updates"`
	// MedianHours is how old the new version was in half of the updates, or
	// less.
	MedianHours float64 `json:"median_hours_after_release"`
	// Early is how many updates took a version before the waiting period
	// had passed.
	Early    int   `json:"updates_within_waiting_period"`
	Quickest *Took `json:"quickest,omitempty"`
}

func (p *Pace) Median() time.Duration { return time.Duration(p.MedianHours * float64(time.Hour)) }

// Took is one version a project updated to.
type Took struct {
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Released time.Time `json:"released"`
	Taken    time.Time `json:"taken"`
}

func (t Took) After() time.Duration { return t.Taken.Sub(t.Released) }

// What the git history of a project could say.
const (
	HistoryRead    = "read"
	HistoryNone    = "none"    // not a git checkout, or reading was switched off
	HistoryShallow = "shallow" // only the newest commits are present
)

type Result struct {
	Project string `json:"project"`
	// Label is the worst label of any version the project uses.
	Label Label `json:"label"`
	// Items are the versions that are not fine, worst first.
	Items []Item `json:"items,omitempty"`
	// Packages is how many different package versions the lockfiles name.
	Packages   int `json:"packages"`
	Lockfiles  int `json:"lockfiles"`
	BuildSteps int `json:"build_steps"`
	// StepsByLabel is how many of the build steps are named by a label,
	// which can be moved to other code, and not by a commit ID.
	StepsByLabel int `json:"build_steps_by_label"`
	// NotOnRegistry lists the package versions whose release time the
	// registry does not have, so they could not be judged.
	NotOnRegistry []string `json:"not_on_registry,omitempty"`
	// Unread is how many package versions could not be judged because the
	// registry could not be asked.
	Unread int `json:"release_time_unread,omitempty"`
	// Unrecorded lists the package.json files with no lockfile the tool
	// can read, and files that could not be read: the versions they install
	// are not written down.
	Unrecorded []string `json:"unrecorded,omitempty"`
	History    string   `json:"history"`
	Pace       *Pace    `json:"pace,omitempty"`
}

// Fine is how many package versions and build steps were judged fine.
func (r *Result) Fine() (packages, steps int) {
	packages = r.Packages - len(r.NotOnRegistry) - r.Unread
	steps = r.BuildSteps
	for _, item := range r.Items {
		if item.Kind == KindBuildStep {
			steps--
		} else {
			packages--
		}
	}
	return packages, steps
}

// Input is one project to check. History is nil when the project is not a
// git checkout or its history is not to be used.
type Input struct {
	Project *project.Project
	History *project.VersionHistory
}

type Options struct {
	// AsOf is the moment the versions are judged at.
	AsOf time.Time
	// Wait is the waiting period: a version released less than this long
	// before AsOf is too fresh.
	Wait time.Duration
	// Since is how far back the pace is measured.
	Since time.Duration
	// FeedIncidents is how many of the incidents were saved by the feed
	// reader, and FeedRead is when it last ran, or nil if it never has.
	// They are only passed on to the report.
	FeedIncidents int
	FeedRead      *time.Time
}

type Report struct {
	AsOf      time.Time `json:"as_of"`
	WaitDays  float64   `json:"waiting_period_days"`
	SinceDays float64   `json:"pace_measured_over_days"`
	Incidents int       `json:"incidents_known"`
	// FeedIncidents is how many of them the feed reader saved, and FeedRead
	// is when it last ran.
	FeedIncidents int        `json:"incidents_from_feed"`
	FeedRead      *time.Time `json:"feed_last_read,omitempty"`
	Results       []Result   `json:"projects"`
	// Failure is set when the registry could not be asked about some
	// packages; FailedPackages says how many.
	Failure        string `json:"registry_failure,omitempty"`
	FailedPackages int    `json:"registry_failed_packages,omitempty"`
}

// Worst is the worst label of any project.
func (r *Report) Worst() Label {
	worst := Fine
	for _, result := range r.Results {
		if result.Label > worst {
			worst = result.Label
		}
	}
	return worst
}

type nameVersion struct{ name, version string }

// use is one package version named by a project's lockfiles now.
type use struct {
	file string
	// since is the time of the earliest commit in which a lockfile named
	// it; zero when history does not say.
	since time.Time
	// taken is set when since is also when the project took the version.
	// It is not for a version in the first commit of a lockfile, which was
	// chosen at some earlier time that nobody recorded.
	taken     bool
	incidents []string
}

func (u *use) takenAt() *time.Time {
	if !u.taken {
		return nil
	}
	return &u.since
}

// scan is what Check gathers about one project before asking the registry.
type scan struct {
	result Result
	uses   map[nameVersion]*use
	// ask holds the uses whose release time decides their label.
	ask []nameVersion
	// took holds the versions the project updated to in the period.
	took map[nameVersion]time.Time
	// paced is set when git history holds a lockfile, so there is a pace
	// to measure.
	paced bool
}

// Check labels the versions each project uses. started is called before the
// registry is asked, with the number of packages it will be asked about.
func Check(ctx context.Context, inputs []Input, incidents []*incident.Incident, times *Times, opts Options, started func(packages int)) Report {
	scans := make([]*scan, len(inputs))
	wanted := map[string]map[string]bool{}
	want := func(k nameVersion) {
		if wanted[k.name] == nil {
			wanted[k.name] = map[string]bool{}
		}
		wanted[k.name][k.version] = true
	}
	for i, in := range inputs {
		s := gather(in, incidents, opts)
		scans[i] = s
		for _, k := range s.ask {
			want(k)
		}
		for k := range s.took {
			want(k)
		}
	}

	versions := make(map[string][]string, len(wanted))
	for name, set := range wanted {
		for v := range set {
			versions[name] = append(versions[name], v)
		}
	}
	times.Fetch(ctx, versions, started)

	report := Report{
		AsOf:      opts.AsOf,
		WaitDays:  opts.Wait.Hours() / 24,
		SinceDays: opts.Since.Hours() / 24,
		Incidents: len(incidents),

		FeedIncidents: opts.FeedIncidents,
		FeedRead:      opts.FeedRead,
	}
	for _, s := range scans {
		s.judge(times, opts)
		report.Results = append(report.Results, s.result)
	}
	sort.SliceStable(report.Results, func(i, j int) bool {
		a, b := report.Results[i], report.Results[j]
		if a.Label != b.Label {
			return a.Label > b.Label
		}
		return a.Project < b.Project
	})
	if err, n := times.Failure(); err != nil {
		report.Failure, report.FailedPackages = err.Error(), n
	}
	return report
}

// gather reads what a project uses and settles everything that needs no
// release time: poisoned versions, build steps, and versions that git
// history shows were already in the lockfile before the waiting period.
func gather(in Input, incidents []*incident.Incident, opts Options) *scan {
	p := in.Project
	s := &scan{result: Result{Project: p.Name, History: HistoryNone}, uses: map[nameVersion]*use{}, took: map[nameVersion]time.Time{}}
	h := in.History
	switch {
	case h != nil && h.Shallow:
		s.result.History = HistoryShallow
		h = nil
	case h != nil:
		s.result.History = HistoryRead
	}

	for _, lf := range p.Lockfiles {
		for _, e := range lf.Entries {
			k := nameVersion{e.Name, e.Version}
			u := s.uses[k]
			if u == nil {
				u = &use{file: lf.Path}
				for _, inc := range incidents {
					if inc.IsBad(e.Name, e.Version) {
						u.incidents = append(u.incidents, inc.ID)
					}
				}
				s.uses[k] = u
			}
			if h != nil {
				if at, ok := h.First[project.VersionKey{Path: lf.Path, Name: e.Name, Version: e.Version}]; ok && (u.since.IsZero() || at.Before(u.since)) {
					u.since = at
					u.taken = at.After(h.Started[lf.Path])
				}
			}
		}
	}
	s.result.Packages = len(s.uses)
	s.result.Lockfiles = len(p.Lockfiles)

	for k, u := range s.uses {
		switch {
		case len(u.incidents) > 0:
			s.result.Items = append(s.result.Items, Item{Label: Poisoned, Kind: KindPackage, Name: k.name, Version: k.version,
				File: u.file, Incidents: u.incidents, Taken: u.takenAt(),
				Text: "named in " + incidentList(u.incidents)})
		case !onRegistry(k.version):
			s.result.NotOnRegistry = append(s.result.NotOnRegistry, k.name+" "+k.version)
		case !u.since.IsZero() && opts.AsOf.Sub(u.since) >= opts.Wait:
			// A lockfile cannot name a version before its release, so one
			// that has been in the lockfile for the whole waiting period
			// is older than that. The registry need not be asked.
		default:
			s.ask = append(s.ask, k)
		}
	}

	if h != nil && len(h.Started) > 0 {
		s.paced = true
		// arrived is when each lockfile first named each package, at any
		// version.
		type pathName struct{ path, name string }
		arrived := map[pathName]time.Time{}
		for k, at := range h.First {
			pn := pathName{k.Path, k.Name}
			if first, seen := arrived[pn]; !seen || at.Before(first) {
				arrived[pn] = at
			}
		}
		from := opts.AsOf.Add(-opts.Since)
		for k, at := range h.First {
			if !at.After(arrived[pathName{k.Path, k.Name}]) || at.Before(from) || at.After(opts.AsOf) || !onRegistry(k.Version) {
				continue
			}
			nv := nameVersion{k.Name, k.Version}
			if first, seen := s.took[nv]; !seen || at.Before(first) {
				s.took[nv] = at
			}
		}
	}

	s.buildSteps(p, incidents, opts)

	for _, mf := range p.Manifests {
		if _, ok := p.LockfileFor(mf.Path); !ok && len(mf.Manifest.Rules) > 0 {
			s.result.Unrecorded = append(s.result.Unrecorded, mf.Path)
		}
	}
	for _, problem := range p.Problems {
		s.result.Unrecorded = append(s.result.Unrecorded, problem.Path)
	}
	sort.Strings(s.result.Unrecorded)
	return s
}

// buildSteps counts the ready-made build steps the workflows use and marks
// the ones a known incident names.
func (s *scan) buildSteps(p *project.Project, incidents []*incident.Incident, opts Options) {
	seen := map[string]bool{}
	for _, wf := range p.Workflows {
		for _, job := range wf.Jobs {
			for _, ref := range job.Actions {
				id := strings.ToLower(ref.Name) + "@" + ref.Ref
				if seen[id] {
					continue
				}
				seen[id] = true
				s.result.BuildSteps++
				if !ref.Pinned {
					s.result.StepsByLabel++
				}

				var ids []string
				text := ""
				for _, inc := range incidents {
					bad := inc.Action(ref.Name)
					switch {
					case bad == nil:
					case ref.Pinned && bad.HasCommit(ref.Ref):
						ids = append(ids, inc.ID)
						text = "pinned to the bad commit of"
					case !ref.Pinned && bad.TagMoved(ref.Ref) && stillMoved(bad.Window, opts.AsOf):
						ids = append(ids, inc.ID)
						if text == "" {
							text = "this label was moved to bad code in"
							if bad.Window.End == nil {
								text = "this label was moved to bad code, and the incident file does not say that it was moved back, in"
							}
						}
					}
				}
				if len(ids) > 0 {
					s.result.Items = append(s.result.Items, Item{Label: Poisoned, Kind: KindBuildStep, Name: ref.Name, Version: ref.Ref,
						File: wf.Path, Incidents: ids, Text: text + " " + incidentList(ids)})
				}
			}
		}
	}
}

// stillMoved reports whether a label that an attack moved to bad code could
// still point there at the given moment. A version number always means the
// same code; a label only meant bad code while the attack lasted.
func stillMoved(w incident.Window, at time.Time) bool {
	if w.Start != nil && at.Before(*w.Start) {
		return false
	}
	return w.End == nil || at.Before(*w.End)
}

// judge labels the versions that needed a release time and works out the
// pace.
func (s *scan) judge(times *Times, opts Options) {
	for _, k := range s.ask {
		u := s.uses[k]
		released, answer := times.Of(k.name, k.version)
		switch answer {
		case NotOnRegistry:
			s.result.NotOnRegistry = append(s.result.NotOnRegistry, k.name+" "+k.version)
			continue
		case Failed:
			s.result.Unread++
			continue
		}
		age := opts.AsOf.Sub(released)
		if age >= opts.Wait {
			continue
		}
		text := "released " + Span(age) + " ago"
		if age < 0 {
			text = "released after the date checked"
		}
		if u.taken && !u.since.Before(released) {
			text += "; this project took it " + Span(u.since.Sub(released)) + " after its release"
		}
		s.result.Items = append(s.result.Items, Item{Label: TooFresh, Kind: KindPackage, Name: k.name, Version: k.version,
			File: u.file, Released: &released, Taken: u.takenAt(), Text: text})
	}

	sort.Slice(s.result.Items, func(i, j int) bool {
		a, b := s.result.Items[i], s.result.Items[j]
		if a.Label != b.Label {
			return a.Label > b.Label
		}
		if a.Kind != b.Kind {
			return a.Kind > b.Kind // packages before build steps
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	sort.Strings(s.result.NotOnRegistry)
	for _, item := range s.result.Items {
		if item.Label > s.result.Label {
			s.result.Label = item.Label
		}
	}

	if s.paced {
		s.result.Pace = s.pace(times, opts)
	}
}

func (s *scan) pace(times *Times, opts Options) *Pace {
	var all []Took
	for k, at := range s.took {
		released, answer := times.Of(k.name, k.version)
		// A lockfile that names a version before its release time was
		// filled from somewhere other than this registry.
		if answer != Known || at.Before(released) {
			continue
		}
		all = append(all, Took{Name: k.name, Version: k.version, Released: released, Taken: at})
	}
	pace := &Pace{Updates: len(all)}
	if len(all) == 0 {
		return pace
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].After() != all[j].After() {
			return all[i].After() < all[j].After()
		}
		if all[i].Name != all[j].Name {
			return all[i].Name < all[j].Name
		}
		return all[i].Version < all[j].Version
	})
	for _, t := range all {
		if t.After() < opts.Wait {
			pace.Early++
		}
	}
	pace.MedianHours = all[(len(all)-1)/2].After().Hours()
	pace.Quickest = &all[0]
	return pace
}

// onRegistry reports whether a lockfile's version is a plain version number,
// as the registry gives out. Anything else (a git address, a file path, a
// workspace link) was not installed from the registry.
func onRegistry(version string) bool {
	_, err := semver.StrictNewVersion(version)
	return err == nil
}

func incidentList(ids []string) string {
	if len(ids) == 1 {
		return "incident " + ids[0]
	}
	return "incidents " + strings.Join(ids, ", ")
}

// Span writes a length of time the way a person would say it: "3 hours",
// "2 days", "5 weeks".
func Span(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	const day = 24 * time.Hour
	unit := func(n int, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return fmt.Sprintf("%d %ss", n, name)
	}
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return unit(int(d/time.Minute), "minute")
	case d < day:
		return unit(int(d/time.Hour), "hour")
	case d < 14*day:
		return unit(int(d/day), "day")
	case d < 60*day:
		return unit(int(d/(7*day)), "week")
	case d < 730*day:
		return unit(int(d/(30*day)), "month")
	}
	return unit(int(d/(365*day)), "year")
}
