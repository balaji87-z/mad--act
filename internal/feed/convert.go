package feed

import (
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/balaji87-z/mad-act/internal/incident"
	"github.com/balaji87-z/mad-act/internal/osv"
)

// summaryLimit keeps the description copied from a record short. The full
// text is one click away, at the first reference.
const summaryLimit = 400

// Times returns the publish time of each version of a package, or nil when
// they are not known.
type Times func(name string) map[string]time.Time

// Convert turns an OSV malicious-package record into an incident. It returns
// a reason instead when the record cannot be expressed as one.
//
// A record says which versions are malicious and little else, so the result
// has no "starts_from" and its target is "unknown". The time window is
// filled in from the registry's publish times.
func Convert(record *osv.Record, times Times) (inc *incident.Incident, reason string) {
	if record.Withdrawn != nil {
		return nil, "the record was withdrawn"
	}

	type pkg struct {
		versions map[string]bool
		ranges   []incident.Range
		whole    bool
	}
	packages := map[string]*pkg{}
	var order []string
	for _, affected := range record.Affected {
		if !strings.EqualFold(affected.Package.Ecosystem, "npm") {
			continue
		}
		name := affected.Package.Name
		p := packages[name]
		if p == nil {
			p = &pkg{versions: map[string]bool{}}
			packages[name] = p
			order = append(order, name)
		}
		if affected.WholePackage() {
			p.whole = true
		} else {
			p.ranges = append(p.ranges, ranges(affected)...)
		}
		for _, v := range affected.Versions {
			v = strings.TrimPrefix(v, "v")
			if incident.IsPlaceholder(v) {
				continue
			}
			if _, err := semver.StrictNewVersion(v); err == nil {
				p.versions[v] = true
			}
		}
	}

	inc = &incident.Incident{
		ID:      strings.ToLower(record.ID),
		Title:   strings.TrimSpace(record.Summary),
		Summary: summarise(record.Details),
		Target:  incident.TargetUnknown,
	}
	for _, name := range order {
		p := packages[name]
		if len(p.versions) == 0 && len(p.ranges) == 0 && !p.whole {
			continue
		}
		out := incident.Package{Ecosystem: "npm", Name: name, AllVersions: p.whole}
		if !p.whole {
			out.Ranges = p.ranges
		}
		for v := range p.versions {
			out.Versions = append(out.Versions, v)
		}
		SortVersions(out.Versions)
		if times != nil {
			out.Window = Window(out, times(name))
		}
		inc.Packages = append(inc.Packages, out)
	}
	if len(inc.Packages) == 0 {
		return nil, "the record names no npm version the tool can match"
	}
	if inc.Title == "" {
		inc.Title = "Malicious code in " + inc.Packages[0].Name + " (npm)"
	}

	iocs := record.Database.IOCs
	inc.Traces.Domains = unique(iocs.Domains)
	inc.Traces.Strings = unique(append(append([]string{}, iocs.IPs...), iocs.URLs...))

	inc.References = []string{"https://osv.dev/vulnerability/" + record.ID}
	for _, ref := range record.References {
		if strings.HasPrefix(ref.URL, "https://") {
			inc.References = append(inc.References, ref.URL)
		}
	}
	inc.References = unique(inc.References)

	if err := inc.Validate(); err != nil {
		return nil, "the record does not fit the incident format: " + strings.ReplaceAll(err.Error(), "\n", "; ")
	}
	return inc, ""
}

// ranges turns the runs of versions in a record into the incident format. A
// record gives each run as events in order: where it starts, then where it
// was fixed or which version was the last affected.
func ranges(affected osv.Affected) []incident.Range {
	exact := func(v string) bool {
		_, err := semver.StrictNewVersion(v)
		return err == nil
	}
	var out []incident.Range
	for _, r := range affected.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		var current *incident.Range
		for _, e := range r.Events {
			switch {
			case e.Introduced == "0":
				current = &incident.Range{}
			case e.Introduced != "":
				current = nil
				if exact(e.Introduced) {
					current = &incident.Range{From: e.Introduced}
				}
			case current != nil && e.Fixed != "" && exact(e.Fixed):
				current.Before = e.Fixed
				out = append(out, *current)
				current = nil
			case current != nil && e.LastAffected != "" && exact(e.LastAffected):
				current.Through = e.LastAffected
				out = append(out, *current)
				current = nil
			}
		}
		// A run that starts at a version and never ends.
		if current != nil && current.From != "" {
			out = append(out, *current)
		}
	}
	return out
}

// Window is the time the package's bad versions could be downloaded: from
// the first one's publish time until npm put its placeholder in the
// package's place, where it did.
func Window(p incident.Package, published map[string]time.Time) incident.Window {
	var w incident.Window
	for version, at := range published {
		at := at
		switch {
		case incident.IsPlaceholder(version):
			if p.AllVersions && (w.End == nil || at.Before(*w.End)) {
				w.End = &at
			}
		case p.Has(version):
			if w.Start == nil || at.Before(*w.Start) {
				w.Start = &at
			}
		}
	}
	if w.Start == nil || (w.End != nil && !w.End.After(*w.Start)) {
		w.End = nil
	}
	return w
}

// summarise keeps the first paragraph of a record's description. Records in
// the OpenSSF collection follow it with a block of per-source notes.
func summarise(details string) string {
	text, _, _ := strings.Cut(details, "\n---")
	text = strings.Join(strings.Fields(text), " ")
	if len(text) <= summaryLimit {
		return text
	}
	cut := strings.LastIndex(text[:summaryLimit], " ")
	if cut <= 0 {
		cut = summaryLimit
	}
	return strings.ToValidUTF8(text[:cut], "") + " ..."
}

// SortVersions puts versions in release order.
func SortVersions(versions []string) {
	sort.Slice(versions, func(i, j int) bool {
		a, errA := semver.StrictNewVersion(versions[i])
		b, errB := semver.StrictNewVersion(versions[j])
		if errA != nil || errB != nil || a.Equal(b) {
			return versions[i] < versions[j]
		}
		return a.LessThan(b)
	})
}

func unique(items []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" && !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

// CoveredBy returns the ID of a known incident that already names every
// version this one names, or "". A hand-written incident file says more than
// a converted record, so the record is then left out.
func CoveredBy(inc *incident.Incident, known []*incident.Incident) string {
	for _, k := range known {
		// A known incident with the record's own ID is an edited copy of
		// it, which replaces the record whatever versions it now names.
		if k.ID == inc.ID || covers(k, inc) {
			return k.ID
		}
	}
	return ""
}

func covers(known, inc *incident.Incident) bool {
	if len(inc.Actions) > 0 {
		return false
	}
	for _, p := range inc.Packages {
		if len(p.Versions) == 0 || len(p.Ranges) > 0 {
			if !known.AllVersions(p.Name) {
				return false
			}
			continue
		}
		for _, v := range p.Versions {
			if !known.IsBad(p.Name, v) {
				return false
			}
		}
	}
	return true
}
