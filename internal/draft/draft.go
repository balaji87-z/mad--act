// Package draft starts an incident file from the public record: the OSV
// records that name a package or build step as malicious, and the npm
// registry's own account of when each version was published and whether it
// can still be downloaded. What no public record holds is left for a person
// to fill in, and the file says which parts those are.
package draft

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/balaji87-z/mad-act/internal/feed"
	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/osv"
	"github.com/balaji87-z/mad-act/internal/registry"
)

const (
	npm           = "npm"
	githubActions = "GitHub Actions"

	// maxRecords bounds how many records one file is built from. Records
	// point at each other, and a worm can leave hundreds.
	maxRecords = 60
	// maxReferences keeps the list of links readable. The OSV pages that
	// come first link to the rest.
	maxReferences = 12
	// lookups is how many packages the registry is asked about at once.
	lookups = 8
)

// Package is an npm package a person asked about. Without versions, the
// versions are the ones the public records name.
type Package struct {
	Name     string
	Versions []string
}

// Action is a build step a person asked about.
type Action struct {
	Name    string
	Commits []string
	Tags    []string
}

// Asked is what the person typed.
type Asked struct {
	Packages []Package
	Actions  []Action
	// Records are OSV record IDs to start from, such as MAL-2026-2307.
	Records []string

	ID, Title, Target, StartsFrom string
	// Sources are links to public reports, put first in the references.
	Sources []string
	// Today is the day the file is started.
	Today time.Time
}

// Sources are the two public services the file is built from.
type Sources struct {
	OSV      *osv.Client
	Registry *registry.Client
}

// Draft is an incident file that has been started.
type Draft struct {
	Incident *incident.Incident
	// Notes are what the person should know about how the file was made:
	// what was added that they did not ask for, and what looks wrong.
	Notes []string

	header      []string
	summaryFrom string
	about       map[string][]string // comment lines, by package or action name
}

var recordID = regexp.MustCompile(`^(MAL|GHSA)-[A-Za-z0-9-]+$`)

// IsRecordID reports whether text is the ID of a record this package can
// start from.
func IsRecordID(text string) bool { return recordID.MatchString(text) }

type entry struct {
	name     string
	asked    bool
	versions map[string]bool
	ranges   []incident.Range
	whole    bool
	found    *registry.Package
	unknown  bool // the registry does not know the package
}

type builder struct {
	ask   Asked
	src   Sources
	draft *Draft

	records []*osv.Record
	seen    map[string]bool
	byID    map[string]bool               // records the person asked for by ID
	conv    map[string]*incident.Incident // the npm part of each record, by ID

	packages []*entry
	byName   map[string]*entry
	actions  []*incident.Action
}

// Start builds the file. It fails when a service cannot be reached, because
// a file with a gap in it would look the same as a complete one.
func Start(ctx context.Context, ask Asked, src Sources) (*Draft, error) {
	b := &builder{
		ask: ask, src: src,
		draft:  &Draft{about: map[string][]string{}},
		seen:   map[string]bool{},
		byID:   map[string]bool{},
		conv:   map[string]*incident.Incident{},
		byName: map[string]*entry{},
	}
	if len(ask.Packages) == 0 && len(ask.Actions) == 0 && len(ask.Records) == 0 {
		return nil, errors.New("name a package, a build step or a record")
	}
	if err := b.collect(ctx); err != nil {
		return nil, err
	}
	b.merge()
	if err := b.lookUp(ctx); err != nil {
		return nil, err
	}
	if err := b.assemble(); err != nil {
		return nil, err
	}
	return b.draft, nil
}

func (b *builder) note(format string, args ...any) {
	b.draft.Notes = append(b.draft.Notes, fmt.Sprintf(format, args...))
}

func (b *builder) use(record *osv.Record) {
	if b.seen[record.ID] {
		return
	}
	b.seen[record.ID] = true
	b.records = append(b.records, record)
	if inc, _ := feed.Convert(record, nil); inc != nil {
		b.conv[record.ID] = inc
	}
}

// collect finds the records the file is built from: the ones asked for by
// ID, the malicious-code records that name what was asked about, and the
// records those point at.
func (b *builder) collect(ctx context.Context) error {
	for _, id := range b.ask.Records {
		record, err := b.src.OSV.Record(ctx, id)
		if err != nil {
			return err
		}
		if record.Withdrawn != nil {
			return fmt.Errorf("%s was withdrawn on %s", id, record.Withdrawn.Format("2006-01-02"))
		}
		b.byID[record.ID] = true
		b.use(record)
	}

	for _, p := range b.ask.Packages {
		records, err := b.src.OSV.Records(ctx, npm, p.Name)
		if err != nil {
			return err
		}
		var others []string
		var matched []*osv.Record
		for _, record := range records {
			if record.Withdrawn != nil || !names(record, p) {
				continue
			}
			if record.Malicious() {
				b.use(record)
				matched = append(matched, record)
			} else if len(p.Versions) > 0 {
				others = append(others, record.ID)
			}
		}
		if len(matched) == 0 && len(p.Versions) == 0 {
			return fmt.Errorf("no public record calls a version of %s malicious. Say which versions are poisoned, as in %s@1.2.3", p.Name, p.Name)
		}
		if len(p.Versions) == 0 && separate(matched) {
			var ids []string
			for _, record := range matched {
				ids = append(ids, record.ID)
			}
			b.note("%d records call versions of %s malicious: %s. If they are separate attacks, make a file for each by naming its versions.",
				len(ids), p.Name, few(ids, 8))
		}
		if len(others) > 0 {
			b.note("OSV also holds ordinary bug reports that cover %s %s: %s. They were not used. If one of them is about this attack, pass its ID.",
				p.Name, list(p.Versions), few(others, 5))
		}
	}

	for _, a := range b.ask.Actions {
		// GitHub does not tell upper case from lower in a name. OSV does,
		// and files most build steps in lower case.
		spellings := []string{a.Name}
		if lower := strings.ToLower(a.Name); lower != a.Name {
			spellings = append(spellings, lower)
		}
		matched := false
		for _, name := range spellings {
			records, err := b.src.OSV.Records(ctx, githubActions, name)
			if err != nil {
				return err
			}
			for _, record := range records {
				if record.Withdrawn == nil && record.Malicious() {
					b.use(record)
					matched = true
				}
			}
		}
		if !matched {
			b.note("No record in OSV says the build step %s was hijacked. The file names it because you asked.", a.Name)
		}
	}

	// A record names its twins in other lists as aliases. For a worm, or
	// an attack on several packages at once, that is how the rest of the
	// attack is found.
	for i := 0; i < len(b.records); i++ {
		for _, alias := range b.records[i].Aliases {
			if b.seen[alias] || !IsRecordID(alias) {
				continue
			}
			if len(b.records) >= maxRecords {
				b.note("The records point at more records than the %d that were read. The list of packages may be incomplete: say so in the file's \"incomplete\" field.", maxRecords)
				return nil
			}
			record, err := b.src.OSV.Record(ctx, alias)
			if errors.Is(err, osv.ErrNoRecord) {
				b.seen[alias] = true
				continue
			}
			if err != nil {
				return err
			}
			if record.Withdrawn != nil || !record.Malicious() {
				b.seen[alias] = true
				continue
			}
			b.use(record)
		}
	}
	return nil
}

// separate reports whether two of the records are not tied to each other
// by an alias, which is how one attack shows up in two lists.
func separate(records []*osv.Record) bool {
	if len(records) < 2 {
		return false
	}
	ids := func(r *osv.Record) map[string]bool {
		set := map[string]bool{r.ID: true}
		for _, alias := range r.Aliases {
			set[alias] = true
		}
		return set
	}
	base := ids(records[0])
	for _, record := range records[1:] {
		tied := false
		for id := range ids(record) {
			tied = tied || base[id]
		}
		if !tied {
			return true
		}
	}
	return false
}

// names reports whether the record is about the package, and about one of
// the versions asked for when there are any.
func names(record *osv.Record, p Package) bool {
	about := false
	for _, affected := range record.Affected {
		if strings.EqualFold(affected.Package.Ecosystem, npm) && affected.Package.Name == p.Name {
			about = true
		}
	}
	if !about || len(p.Versions) == 0 {
		return about
	}
	inc, _ := feed.Convert(record, nil)
	if inc == nil {
		return false
	}
	for _, v := range p.Versions {
		if inc.IsBad(p.Name, v) {
			return true
		}
	}
	return false
}

func (b *builder) entry(name string) *entry {
	e := b.byName[name]
	if e == nil {
		e = &entry{name: name, versions: map[string]bool{}}
		b.byName[name] = e
		b.packages = append(b.packages, e)
	}
	return e
}

func (b *builder) action(name string) *incident.Action {
	for _, a := range b.actions {
		if strings.EqualFold(a.Name, name) {
			return a
		}
	}
	a := &incident.Action{Name: name}
	b.actions = append(b.actions, a)
	return a
}

// merge puts what was asked for and what the records say into one list of
// packages and build steps, and notes everything the records added.
func (b *builder) merge() {
	for _, p := range b.ask.Packages {
		e := b.entry(p.Name)
		e.asked = true
		for _, v := range p.Versions {
			e.versions[v] = true
		}
	}
	for _, a := range b.ask.Actions {
		entry := b.action(a.Name)
		entry.Commits = appendNew(entry.Commits, a.Commits...)
		entry.Tags = appendNew(entry.Tags, a.Tags...)
	}

	for _, record := range b.records {
		used := false
		if inc := b.conv[record.ID]; inc != nil {
			used = true
			for _, p := range inc.Packages {
				e, known := b.byName[p.Name]
				if !known {
					e = b.entry(p.Name)
					if !b.byID[record.ID] {
						b.note("%s also names the package %s. It was added.", record.ID, describe(p))
					}
				}
				var added []string
				for _, v := range p.Versions {
					if !e.versions[v] {
						e.versions[v] = true
						added = append(added, v)
					}
				}
				if known && e.asked && len(added) > 0 && len(b.asked(p.Name)) > 0 {
					b.note("%s also names %s %s. Added.", record.ID, p.Name, list(added))
				}
				e.ranges = append(e.ranges, p.Ranges...)
				e.whole = e.whole || p.AllVersions
			}
		}
		for _, affected := range record.Affected {
			if !strings.EqualFold(affected.Package.Ecosystem, githubActions) || affected.Package.Name == "" {
				continue
			}
			used = true
			known := false
			for _, a := range b.actions {
				known = known || strings.EqualFold(a.Name, affected.Package.Name)
			}
			b.action(affected.Package.Name)
			if !known && !b.byID[record.ID] {
				b.note("%s also names the build step %s. It was added.", record.ID, affected.Package.Name)
			}
		}
		if !used {
			b.note("%s names no npm package or GitHub build step the tool can match. Nothing was taken from it but its links.", record.ID)
		}
	}

	for _, p := range b.ask.Packages {
		var unnamed []string
		for _, v := range p.Versions {
			named := false
			for _, inc := range b.conv {
				named = named || inc.IsBad(p.Name, v)
			}
			if !named {
				unnamed = append(unnamed, v)
			}
		}
		if len(unnamed) > 0 {
			b.note("No record in OSV calls %s %s malicious. The file names it because you asked.", p.Name, list(unnamed))
		}
	}
}

// asked returns the versions the person named for a package.
func (b *builder) asked(name string) []string {
	for _, p := range b.ask.Packages {
		if p.Name == name {
			return p.Versions
		}
	}
	return nil
}

// lookUp asks the registry about every package, a few at a time.
func (b *builder) lookUp(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error
		queue = make(chan *entry)
	)
	for i := 0; i < lookups; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range queue {
				found, err := b.src.Registry.Package(ctx, e.name)
				switch {
				case errors.Is(err, registry.ErrNotFound):
					e.unknown = true
				case err != nil:
					mu.Lock()
					if first == nil {
						first = err
						cancel()
					}
					mu.Unlock()
				default:
					e.found = found
				}
			}
		}()
	}
	for _, e := range b.packages {
		queue <- e
	}
	close(queue)
	wg.Wait()
	return first
}

// assemble writes the incident and the comments that go with it.
func (b *builder) assemble() error {
	inc := &incident.Incident{Target: b.ask.Target}
	if inc.Target == "" {
		inc.Target = incident.TargetUnknown
	}

	var open []string // packages that can still be installed
	for _, e := range b.packages {
		p, lines, still := b.pack(e)
		if p == nil {
			continue
		}
		p.StartsFrom = b.ask.StartsFrom
		inc.Packages = append(inc.Packages, *p)
		b.draft.about[p.Name] = lines
		if still {
			open = append(open, p.Name)
		}
	}
	for _, a := range b.actions {
		a := *a
		var lines []string
		if len(a.Tags) == 0 {
			a.AllTags = true
			lines = append(lines, "No list of the labels that were moved, so every label is treated as moved. List the moved ones under \"tags\" and take \"all_tags\" out.")
		}
		if len(a.Commits) == 0 {
			line := "The bad commit is not known. With it, under \"commits\", a build log can show whether a build ran the bad code."
			if linked := b.linkedCommits(a.Name); len(linked) > 0 {
				line += " The records link to these commits of the step, without saying which is the bad one: " + few(linked, 4) + "."
			}
			lines = append(lines, line)
		}
		lines = append(lines, "There is no window, because an OSV record holds no times for a build step. Until it has a start, \"mad-act scan\" reads no builds for this step and judges by the files alone.")
		inc.Actions = append(inc.Actions, a)
		b.draft.about[a.Name] = lines
	}
	if len(inc.Packages) == 0 && len(inc.Actions) == 0 {
		return errors.New("the records name no npm package or GitHub build step the tool can match")
	}

	var from []string
	for _, record := range b.records {
		from = append(from, record.ID)
		inc.Traces.Domains = appendNew(inc.Traces.Domains, oneLine(record.Database.IOCs.Domains)...)
		inc.Traces.Strings = appendNew(inc.Traces.Strings, oneLine(record.Database.IOCs.IPs)...)
		inc.Traces.Strings = appendNew(inc.Traces.Strings, oneLine(record.Database.IOCs.URLs)...)
		if text := summary(record.Details); inc.Summary == "" && text != "" {
			inc.Summary, b.draft.summaryFrom = text, record.ID
		}
	}

	for _, source := range b.ask.Sources {
		inc.References = appendNew(inc.References, source)
	}
	for _, record := range b.records {
		inc.References = appendNew(inc.References, "https://osv.dev/vulnerability/"+record.ID)
	}
	for _, record := range b.records {
		for _, ref := range record.References {
			// A link of the kind "PACKAGE" is the package's home page,
			// which says nothing about the attack.
			if strings.HasPrefix(ref.URL, "https://") && ref.Type != "PACKAGE" {
				inc.References = appendNew(inc.References, oneLine([]string{ref.URL})...)
			}
		}
	}
	if extra := len(inc.References) - maxReferences; extra > 0 {
		inc.References = inc.References[:maxReferences]
		b.note("The records hold %d more links than the %d kept in the file.", extra, maxReferences)
	}
	if len(inc.References) == 0 {
		return errors.New("no public record names this, and every incident file needs a public source. Give a link to a report with --source")
	}

	when := b.when(inc)
	inc.ID = b.ask.ID
	if inc.ID == "" {
		inc.ID = when.Format("2006-01") + "-" + slug(first(inc))
	}
	inc.Title = strings.TrimSpace(b.ask.Title)
	if inc.Title == "" {
		inc.Title = title(inc, when)
	}
	if err := inc.Validate(); err != nil {
		return fmt.Errorf("the file would not be a valid incident file: %w", err)
	}
	b.draft.Incident = inc
	b.draft.header = b.header(inc, from)

	if len(open) > 0 {
		b.note("STILL ON THE REGISTRY: a poisoned version of %s can be installed today. The attack is not over.", list(open))
	}
	return nil
}

// pack turns one package into its entry in the file, with the comment lines
// that go above it. still reports whether a poisoned version can be
// installed today.
func (b *builder) pack(e *entry) (p *incident.Package, lines []string, still bool) {
	p = &incident.Package{Ecosystem: npm, Name: e.name, AllVersions: e.whole}
	var published map[string]time.Time
	if e.found != nil {
		published = e.found.Times
	}

	if !e.whole {
		// A run of versions is replaced by the versions the registry
		// lists inside it, which is exact. A run without an end stays,
		// because a later version may still fall in it.
		for _, r := range e.ranges {
			inside := 0
			probe := incident.Package{Ranges: []incident.Range{r}}
			for version := range published {
				if _, err := semver.StrictNewVersion(version); err == nil && probe.Has(version) {
					e.versions[version] = true
					inside++
				}
			}
			if (r.Before == "" && r.Through == "") || inside == 0 {
				p.Ranges = append(p.Ranges, r)
			}
		}
	}
	for v := range e.versions {
		p.Versions = append(p.Versions, v)
	}
	feed.SortVersions(p.Versions)
	if len(p.Versions) == 0 && len(p.Ranges) == 0 && !p.AllVersions {
		return nil, nil, false
	}

	if e.unknown {
		lines = append(lines, "The npm registry does not know this package, so there is no publish time to start the window from.")
		b.note("The npm registry does not know the package %s. Check the name.", e.name)
		return p, lines, false
	}
	p.Window = feed.Window(*p, published)

	// For a package that is malicious as a whole, every version counts.
	bad := p.Versions
	if e.whole {
		bad = nil
		for version := range published {
			if !incident.IsPlaceholder(version) {
				bad = append(bad, version)
			}
		}
		feed.SortVersions(bad)
	}
	var never, there, gone []string
	for _, v := range p.Versions {
		if _, ok := published[v]; !ok {
			never = append(never, v)
		}
	}
	for _, v := range bad {
		if _, ok := published[v]; !ok {
			continue
		}
		if _, ok := e.found.Version(v); ok {
			there = append(there, v)
		} else {
			gone = append(gone, v)
		}
	}
	if len(never) > 0 {
		lines = append(lines, fmt.Sprintf("CHECK: the npm registry has no record that %s was ever published. Either the version is mistyped, or npm wiped the package's history when it took the package over, and then the window below starts too late.", list(never)))
		b.note("The npm registry has no record that %s %s was ever published. Check the version.", e.name, list(never))
	}

	if times := publishedAt(p.Versions, published); len(times) > 1 {
		lines = append(lines, "Published: "+strings.Join(times, ", ")+".")
	}
	switch {
	case len(there) > 0:
		still = true
		line := fmt.Sprintf("STILL ON THE REGISTRY on %s: %s can be installed today", b.ask.Today.Format("2006-01-02"), list(there))
		for _, v := range there {
			switch {
			case v != e.found.Latest:
			case len(there) == 1:
				line += ", and is what an install without a version gets"
			default:
				line += fmt.Sprintf(", and %s is what an install without a version gets", v)
			}
		}
		lines = append(lines, line+".")
		if len(gone) > 0 {
			lines = append(lines, fmt.Sprintf("npm has removed %s.", list(gone)))
		}
	case len(gone) > 0 && p.Window.End == nil:
		lines = append(lines, "npm has removed these versions. The registry does not record when, so the window has no end.")
	}
	for _, v := range there {
		lines = append(lines, changes(e, v)...)
	}
	return p, lines, still
}

// changes describes what a version that is still on the registry does that
// the version before it did not: a script that runs during an install, or
// a package it pulls in. Both are ways a poisoned version carries its
// malware.
func changes(e *entry, version string) []string {
	this, _ := e.found.Version(version)
	before, had := previous(e, version)
	var earlier registry.Version
	if had {
		earlier, _ = e.found.Version(before)
	}

	var lines []string
	var scripts []string
	for _, name := range []string{"preinstall", "install", "postinstall"} {
		if script, ok := this.InstallScripts[name]; ok && earlier.InstallScripts[name] != script {
			scripts = append(scripts, name+": "+short(script, 100))
		}
	}
	if len(scripts) > 0 {
		line := fmt.Sprintf("%s runs a script during an install", version)
		if had {
			line += fmt.Sprintf(" that %s did not", before)
		}
		lines = append(lines, line+" ("+strings.Join(scripts, "; ")+").")
	}

	if had {
		var added []string
		for dep, rule := range this.Dependencies {
			if _, ok := earlier.Dependencies[dep]; !ok {
				added = append(added, short(dep, 80)+" "+short(rule, 40))
			}
		}
		sort.Strings(added)
		if len(added) > 0 {
			lines = append(lines, fmt.Sprintf("%s pulls in what %s did not: %s. If the malware is in there, name that package too.",
				version, before, few(added, 6)))
		}
	}
	return lines
}

// previous returns the newest version below the given one that is still on
// the registry and is not itself poisoned.
func previous(e *entry, version string) (string, bool) {
	v, err := semver.NewVersion(version)
	if err != nil || e.whole {
		return "", false
	}
	var best *semver.Version
	for other := range e.found.Times {
		if e.versions[other] || incident.IsPlaceholder(other) {
			continue
		}
		if _, ok := e.found.Version(other); !ok {
			continue
		}
		o, err := semver.StrictNewVersion(other)
		if err != nil || o.Prerelease() != "" || !o.LessThan(v) {
			continue
		}
		if best == nil || o.GreaterThan(best) {
			best = o
		}
	}
	if best == nil {
		return "", false
	}
	return best.Original(), true
}

// publishedAt lists the versions with their publish times, earliest first.
func publishedAt(versions []string, published map[string]time.Time) []string {
	type at struct {
		version string
		time    time.Time
	}
	var known []at
	for _, v := range versions {
		if t, ok := published[v]; ok {
			known = append(known, at{v, t})
		}
	}
	sort.SliceStable(known, func(i, j int) bool { return known[i].time.Before(known[j].time) })
	var out []string
	for _, k := range known {
		out = append(out, k.version+" at "+k.time.UTC().Format("2006-01-02 15:04:05Z"))
	}
	return out
}

// when is the month the attack is filed under: the earliest publish time,
// or else the earliest record, or else today.
func (b *builder) when(inc *incident.Incident) time.Time {
	var earliest time.Time
	for _, p := range inc.Packages {
		if s := p.Window.Start; s != nil && (earliest.IsZero() || s.Before(earliest)) {
			earliest = *s
		}
	}
	if earliest.IsZero() {
		for _, record := range b.records {
			if !record.Published.IsZero() && (earliest.IsZero() || record.Published.Before(earliest)) {
				earliest = record.Published
			}
		}
	}
	if earliest.IsZero() {
		earliest = b.ask.Today
	}
	return earliest.UTC()
}

// first is the name the file is filed under.
func first(inc *incident.Incident) string {
	if len(inc.Packages) > 0 {
		return inc.Packages[0].Name
	}
	return inc.Actions[0].Name
}

var notSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slug(name string) string {
	s := strings.Trim(notSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if s == "" {
		return "incident"
	}
	return s
}

func title(inc *incident.Incident, when time.Time) string {
	month := when.Format("January 2006")
	names := inc.PackageNames()
	switch {
	case len(names) == 1:
		return fmt.Sprintf("%s poisoned (%s)", names[0], month)
	case len(names) == 2:
		return fmt.Sprintf("%s and %s poisoned (%s)", names[0], names[1], month)
	case len(names) > 2:
		return fmt.Sprintf("%s and %d other packages poisoned (%s)", names[0], len(names)-1, month)
	case len(inc.Actions) == 1:
		return fmt.Sprintf("%s build step hijacked (%s)", inc.Actions[0].Name, month)
	}
	return fmt.Sprintf("%s and %d other build steps hijacked (%s)", inc.Actions[0].Name, len(inc.Actions)-1, month)
}

// header is the comment at the top of the file: where it came from and
// what a person still has to add.
func (b *builder) header(inc *incident.Incident, records []string) []string {
	lines := []string{fmt.Sprintf("Started by \"mad-act new\" on %s from the public record:", b.ask.Today.Format("2006-01-02"))}
	if len(records) > 0 {
		lines = append(lines, "  - OSV: "+few(records, 8)+" (what is poisoned, and the links)")
	} else {
		lines = append(lines, "  - no OSV record names this yet: what is poisoned is as it was typed in")
	}
	if len(inc.Packages) > 0 {
		lines = append(lines, "  - the npm registry: when each version was published, which is the start of its window")
	}

	var todo []string
	if inc.Target == incident.TargetUnknown {
		todo = append(todo, "  - target: what the malware goes after, build-secrets or browser")
	}
	if len(inc.Packages) > 0 && b.ask.StartsFrom == "" {
		todo = append(todo, "  - starts_from, for each package: install-script, package-code or both")
	}
	noEnd := false
	for _, p := range inc.Packages {
		noEnd = noEnd || p.Window.End == nil
	}
	if noEnd {
		todo = append(todo, "  - the end of each window, when a report says when the versions were removed")
	}
	if len(inc.Actions) > 0 {
		todo = append(todo, "  - for each build step: the bad commit, the labels that were moved, and the window")
	}
	if len(inc.Traces.Files)+len(inc.Traces.Domains)+len(inc.Traces.Strings) == 0 {
		todo = append(todo, "  - traces: files, web addresses or text the malware leaves behind")
	}
	if inc.Summary == "" {
		todo = append(todo, "  - summary: two or three sentences on what happened")
	}
	var careful []string
	if inc.Target == incident.TargetUnknown {
		careful = append(careful, "build secrets are at risk")
	}
	if len(inc.Packages) > 0 && b.ask.StartsFrom == "" {
		careful = append(careful, "switching install scripts off did not help")
	}
	if noEnd {
		careful = append(careful, "a version whose window has no end can still be downloaded")
	}
	if len(todo) > 0 {
		lines = append(lines, "", "Read it against a public report before relying on it, and fill in what the record does not say:")
		lines = append(lines, todo...)
	}
	if len(careful) > 0 {
		lines = append(lines, "", "Left as it is, the tool takes the careful reading of each gap: "+and(careful)+".")
	}
	return lines
}

// summaryLimit keeps the text copied from a record short.
const summaryLimit = 400

// summary is the first paragraph of plain text in a record's description.
// Headings, and the rulers and notes the OpenSSF collection puts between
// its sources, are stepped over.
func summary(details string) string {
	var words []string
	for _, line := range strings.Split(details, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" && len(words) > 0:
			return short(strings.Join(words, " "), summaryLimit)
		case line == "", strings.HasPrefix(line, "#"), strings.HasPrefix(line, "---"), strings.HasPrefix(line, "_-="):
			if len(words) > 0 {
				return short(strings.Join(words, " "), summaryLimit)
			}
		default:
			words = append(words, line)
		}
	}
	return short(strings.Join(words, " "), summaryLimit)
}

var commitLink = regexp.MustCompile(`^https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{40})$`)

// linkedCommits returns the commits of a build step's repository that the
// records link to. One of them is often the bad commit, and another the
// repair; the records do not say which is which.
func (b *builder) linkedCommits(action string) []string {
	var commits []string
	for _, record := range b.records {
		for _, ref := range record.References {
			if m := commitLink.FindStringSubmatch(ref.URL); m != nil && strings.EqualFold(m[1], action) {
				commits = appendNew(commits, m[2])
			}
		}
	}
	return commits
}

func describe(p incident.Package) string {
	if p.AllVersions {
		return p.Name + " (every version)"
	}
	parts := []string{}
	if len(p.Versions) > 0 {
		parts = append(parts, list(p.Versions))
	}
	for _, r := range p.Ranges {
		parts = append(parts, r.String())
	}
	return p.Name + " " + strings.Join(parts, ", ")
}

func list(items []string) string { return few(items, 12) }

// and joins items as a sentence does: "a, b and c".
func and(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// few joins items, and counts the rest past a limit.
func few(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:limit], ", "), len(items)-limit)
}

// short makes text from a public service safe to put on one line of a
// comment: no line breaks or control characters, and not too long.
func short(text string, limit int) string {
	text = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == '\u2028' || r == '\u2029' || r == '\u0085' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, ""))), " ")
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit]) + "..."
	}
	return text
}

// oneLine keeps the items that are a single line of printable text with no
// spaces in it, which is what a web address or a host name is. Anything
// else in that place is not what it claims to be.
func oneLine(items []string) []string {
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" && item == short(item, len(item)) && !strings.ContainsAny(item, " \"'") {
			out = append(out, item)
		}
	}
	return out
}

func appendNew(list []string, items ...string) []string {
	for _, item := range items {
		item = strings.TrimSpace(item)
		found := item == ""
		for _, have := range list {
			found = found || have == item
		}
		if !found {
			list = append(list, item)
		}
	}
	return list
}
