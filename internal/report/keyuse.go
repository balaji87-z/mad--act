package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
	"github.com/balaji87-z/mad-act/internal/timeline"
)

// KeyUse is one report on what a record of activity says was done after
// an incident began: what was done with each exposed key (package keyuse)
// and the timeline of what stands out (package timeline). Both are made
// from the same record, the same times and the same logs, and the report
// says where they meet: which exposed key a line of the timeline was done
// with, and how many uses of a key are lines of the timeline.
//
// It is held to what a timeline is held to. A key is called by the name
// the team gave it. The ID of a key, the programs that used it and what
// it was used on are in the findings of the key-use check and are not
// taken over; the accounts and the operations that are, are kept as a
// timeline keeps them.
type KeyUse struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	// Keys are the exposed keys in the order of the key-use check: the
	// one that needs attention soonest first, and by name within a state.
	Keys     []KeyFinding `json:"keys"`
	Activity KeyActivity  `json:"activity"`
}

// KeyFinding is what the key-use check says about one exposed key, with
// how much of it the timeline shows.
type KeyFinding struct {
	Name   string       `json:"name"`
	Source string       `json:"source"`
	State  keyuse.State `json:"state"`
	// Why says what is missing when the state is Unknown.
	Why    string    `json:"why,omitempty"`
	Before KeyBefore `json:"before"`
	// Uses is how many uses of the key are judged, and AsBefore how many
	// of them came from an address and an account it was used from
	// before, or from the team's own addresses.
	Uses       int             `json:"uses"`
	AsBefore   int             `json:"as_before"`
	Unfamiliar []KeyPlace      `json:"unfamiliar,omitempty"`
	Uncompared []KeyPlace      `json:"not_compared,omitempty"`
	Missing    []keyuse.Period `json:"not_covered,omitempty"`
	Unread     int             `json:"log_entries_not_read,omitempty"`
	// Listed is how many of the uses are lines of the timeline. A use is
	// compared with the earlier uses of the key, and a line with what its
	// account did before, so the two can differ.
	Listed int `json:"in_timeline"`
	// Spread counts those lines that may have carried the attack further,
	// by kind, and Tried the ones of such a kind that were refused.
	Spread map[timeline.Spread]int `json:"may_have_spread,omitempty"`
	Tried  map[timeline.Spread]int `json:"tried_and_refused,omitempty"`
}

// KeyBefore is what a key did before the incident began.
type KeyBefore struct {
	keyuse.Span
	Addresses []string `json:"addresses,omitempty"`
	Accounts  []string `json:"accounts,omitempty"`
}

// KeyPlace is one address and account a key was used from.
type KeyPlace struct {
	IP         string `json:"ip"`
	Account    string `json:"account"`
	NewIP      bool   `json:"new_ip,omitempty"`
	NewAccount bool   `json:"new_account,omitempty"`
	Trap       bool   `json:"used_trap_key,omitempty"`
	keyuse.Span
	Refused int `json:"refused,omitempty"`
	Early   int `json:"before_the_incident,omitempty"`
	// Actions are the operations that were done from there, each named
	// once, and Spread the kinds among them that carry an attack further.
	// Which of the actions were refused is said by the lines of the
	// timeline, not here.
	Actions []string          `json:"actions,omitempty"`
	Spread  []timeline.Spread `json:"could_spread,omitempty"`
	// Listed is how many of the events are lines of the timeline.
	Listed int `json:"in_timeline"`
}

// KeyActivity is the timeline of the record, with the exposed keys of
// each line.
type KeyActivity struct {
	State    timeline.State `json:"state"`
	Why      string         `json:"why,omitempty"`
	TrapUses int            `json:"trap_key_uses"`
	// WithKey is how many of the actions listed were done with an exposed
	// key, and WithoutKey how many with none of the keys that were given.
	// The use of a trap key is in neither.
	WithKey    int       `json:"by_an_exposed_key"`
	WithoutKey int       `json:"by_no_exposed_key"`
	Lines      []KeyLine `json:"timeline"`
	// Unlisted are the actions of a kind that spreads an attack that the
	// timeline keeps apart from its lines, each with the exposed keys it
	// was done with. They are in none of the counts above, and no finding
	// about a key is made from them.
	Unlisted []KeyUnlisted `json:"could_spread_not_listed"`
	// Followed are the accounts that were added or given a key since the
	// incident began, with what each did afterwards, as the timeline has
	// them, and each of those actions with the exposed keys it was done
	// with. They are in none of the counts either.
	Followed []KeyFollowed     `json:"new_keys_and_members"`
	Sources  []timeline.Source `json:"sources"`
}

// KeyLine is a line of the timeline with the exposed keys the action was
// done with: the keys the log names for it, or, when it names none, the
// keys that sign in as its account. Mostly that is one key or none.
type KeyLine struct {
	timeline.Line
	Keys []string `json:"exposed_keys,omitempty"`
}

// KeyUnlisted is an action that the timeline keeps apart from its lines,
// with the exposed keys it was done with, as a KeyLine has them.
type KeyUnlisted struct {
	timeline.Unlisted
	Keys []string `json:"exposed_keys,omitempty"`
}

// KeyFollowed is an account that was added or given a key, as the
// timeline has it, with the exposed keys of each action it did
// afterwards. An action by an account that was given a key, done with
// none of the exposed keys, was done with a key that is not on the list:
// the new one is such a key.
type KeyFollowed struct {
	Source  string            `json:"source"`
	Account string            `json:"account"`
	By      []timeline.Making `json:"made_by"`
	Before  int               `json:"actions_before"`
	Trail   timeline.Trail    `json:"afterwards"`
	Actions []KeyFollowing    `json:"actions"`
}

// KeyFollowing is an action of a KeyFollowed, with the exposed keys it
// was done with, as a KeyLine has them.
type KeyFollowing struct {
	timeline.Following
	Keys []string `json:"exposed_keys,omitempty"`
}

// report returns the timeline as package timeline made it.
func (a KeyActivity) report(since, until time.Time) timeline.Report {
	t := timeline.Report{Since: since, Until: until, State: a.State, Why: a.Why, TrapUses: a.TrapUses, Lines: []timeline.Line{},
		Unlisted: []timeline.Unlisted{}, Followed: []timeline.Followed{}, Sources: a.Sources}
	for _, line := range a.Lines {
		t.Lines = append(t.Lines, line.Line)
	}
	for _, action := range a.Unlisted {
		t.Unlisted = append(t.Unlisted, action.Unlisted)
	}
	for _, f := range a.Followed {
		followed := timeline.Followed{Source: f.Source, Account: f.Account, By: f.By, Before: f.Before, Trail: f.Trail, Actions: []timeline.Following{}}
		for _, action := range f.Actions {
			followed.Actions = append(followed.Actions, action.Following)
		}
		t.Followed = append(t.Followed, followed)
	}
	return t
}

// NewKeyUse makes the report of a record: the events, in any order, the
// exposed keys as the logs name them, and what the key-use check and the
// timeline are both given: when the incident began, the end of the time
// to check, the logs that were read and the team's own addresses.
//
// A record that holds something shaped like a secret gives no report,
// and neither does a key whose name is not a plain name. The message
// repeats neither.
func NewKeyUse(events []activity.Event, keys []keyuse.Key, opts keyuse.Options) (KeyUse, error) {
	lines, places, err := timeline.Placed(events, opts)
	if err != nil {
		return KeyUse{}, err
	}
	from, aside := places.Lines, places.Unlisted
	found, err := keyuse.Check(events, keys, opts)
	if err != nil {
		return KeyUse{}, err
	}
	// The keys are told apart by their names, and a name is printed: it
	// has to be a name, and one key's alone.
	named := map[string]int{}
	for i, key := range keys {
		if timeline.NamesKey(key.Name) {
			return KeyUse{}, fmt.Errorf("exposed key %d cannot be put in a report: its name has the form of the ID of a key or of a long number. Give it the name the team calls it by", i+1)
		}
		if first, twice := named[key.Name]; twice {
			return KeyUse{}, fmt.Errorf("exposed keys %d and %d have one name: a report tells the keys apart by their names", first, i+1)
		}
		named[key.Name] = i + 1
	}

	report := KeyUse{Since: lines.Since, Until: lines.Until, Keys: []KeyFinding{},
		Activity: KeyActivity{State: lines.State, Why: lines.Why, TrapUses: lines.TrapUses, Lines: []KeyLine{}, Unlisted: []KeyUnlisted{},
			Followed: []KeyFollowed{}, Sources: lines.Sources}}
	for i, line := range lines.Lines {
		with := KeyLine{Line: line}
		for _, key := range keys {
			if key.Did(events[from[i]]) {
				with.Keys = append(with.Keys, key.Name)
			}
		}
		switch {
		case line.Source == activity.Trap:
		case len(with.Keys) > 0:
			report.Activity.WithKey++
		default:
			report.Activity.WithoutKey++
		}
		report.Activity.Lines = append(report.Activity.Lines, with)
	}
	for i, action := range lines.Unlisted {
		with := KeyUnlisted{Unlisted: action}
		for _, key := range keys {
			if key.Did(events[aside[i]]) {
				with.Keys = append(with.Keys, key.Name)
			}
		}
		report.Activity.Unlisted = append(report.Activity.Unlisted, with)
	}
	for i, f := range lines.Followed {
		followed := KeyFollowed{Source: f.Source, Account: f.Account, By: f.By, Before: f.Before, Trail: f.Trail, Actions: []KeyFollowing{}}
		for j, action := range f.Actions {
			with := KeyFollowing{Following: action}
			for _, key := range keys {
				if key.Did(events[places.Followed[i][j]]) {
					with.Keys = append(with.Keys, key.Name)
				}
			}
			followed.Actions = append(followed.Actions, with)
		}
		report.Activity.Followed = append(report.Activity.Followed, followed)
	}

	for _, f := range found.Findings {
		finding := KeyFinding{Name: f.Key.Name, Source: f.Key.Source, State: f.State, Why: f.Why,
			Before: KeyBefore{Span: f.Before.Span, Addresses: f.Before.Addresses, Accounts: guarded(f.Before.Accounts, timeline.Account)},
			Uses:   f.Uses, AsBefore: f.AsBefore, Missing: f.Missing, Unread: f.Unread,
			Unfamiliar: keyPlaces(f.Key.Source, f.Unfamiliar), Uncompared: keyPlaces(f.Key.Source, f.Uncompared)}
		for i, line := range report.Activity.Lines {
			if !has(line.Keys, finding.Name) {
				continue
			}
			finding.Listed++
			switch {
			case line.MayHaveSpread():
				if finding.Spread == nil {
					finding.Spread = map[timeline.Spread]int{}
				}
				finding.Spread[line.Spread]++
			case line.Spread != "":
				if finding.Tried == nil {
					finding.Tried = map[timeline.Spread]int{}
				}
				finding.Tried[line.Spread]++
			}
			// The key-use check puts a use with a place by its address
			// and its account, and so every use from one address by one
			// account is in the same place.
			e := events[from[i]]
			if at := placeOf(f.Unfamiliar, e); at >= 0 {
				finding.Unfamiliar[at].Listed++
			} else if at := placeOf(f.Uncompared, e); at >= 0 {
				finding.Uncompared[at].Listed++
			}
		}
		report.Keys = append(report.Keys, finding)
	}
	return report, nil
}

// keyPlaces takes over the places of a finding: where, by whom, how often
// and when, and the operations by their names. What the operations were
// done to and the programs that did them are left behind.
func keyPlaces(source string, places []keyuse.Place) []KeyPlace {
	var out []KeyPlace
	for _, p := range places {
		place := KeyPlace{IP: p.IP, Account: timeline.Account(p.Account), NewIP: p.NewIP, NewAccount: p.NewAccount, Trap: p.Trap,
			Span: p.Span, Refused: p.Refused, Early: p.Early, Actions: guarded(p.Actions, timeline.Action)}
		kinds := map[timeline.Spread]bool{}
		for _, action := range p.Actions {
			kinds[timeline.SpreadOf(source, action)] = true
		}
		for _, kind := range timeline.Spreads {
			if kinds[kind] {
				place.Spread = append(place.Spread, kind)
			}
		}
		out = append(out, place)
	}
	return out
}

// placeOf returns which of the places of a finding an event is in, or -1.
// The account is compared as the key-use check compares it: without
// regard to capitals and to spaces around it.
func placeOf(places []keyuse.Place, e activity.Event) int {
	fold := func(account string) string { return strings.ToLower(strings.TrimSpace(account)) }
	for i, p := range places {
		if p.IP == e.IP && fold(p.Account) == fold(e.Account) {
			return i
		}
	}
	return -1
}

// guarded passes each text through a guard of the timeline and names
// each result once, in the order they first came.
func guarded(texts []string, guard func(string) string) []string {
	var out []string
	for _, text := range texts {
		if kept := guard(text); kept != "" && !has(out, kept) {
			out = append(out, kept)
		}
	}
	return out
}

func has(list []string, text string) bool {
	for _, t := range list {
		if t == text {
			return true
		}
	}
	return false
}

func KeyUseJSON(w io.Writer, r KeyUse) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// keyColumn is as wide as the longest state of a key, with the spaces
// after it.
const keyColumn = "            "

// KeyUseText prints the report for people: what was found about the keys
// and in the logs in a few lines, then each exposed key, then what the
// logs of each source prove and the actions in the order they happened,
// each with the exposed key it was done with.
func KeyUseText(w io.Writer, r KeyUse) {
	p := &printer{w: w}
	t := r.Activity.report(r.Since, r.Until)

	p.wrapped("", "  ", keysHeadline(r))
	if len(r.Keys) > 1 {
		var states []string
		for state := keyuse.Unfamiliar; state <= keyuse.NotUsed; state++ {
			if n := countState(r.Keys, state); n > 0 {
				states = append(states, fmt.Sprintf("%d %s", n, state))
			}
		}
		p.wrapped("  ", "  ", fmt.Sprintf("Of the %d keys: %s.", len(r.Keys), strings.Join(states, ", ")))
	}
	p.timelineHead(t)
	if listed := r.Activity.WithKey + r.Activity.WithoutKey; listed > 0 && len(r.Keys) > 0 {
		var text string
		switch {
		case r.Activity.WithKey == 0 && listed == 1:
			text = "The action listed was not done with an exposed key"
		case r.Activity.WithKey == 0:
			text = "None of the actions listed was done with an exposed key"
		case r.Activity.WithoutKey == 0 && listed == 1:
			text = "The action listed was done with an exposed key, and says which."
		case r.Activity.WithoutKey == 0:
			text = fmt.Sprintf("All %d actions listed were done with an exposed key, and say which.", listed)
		default:
			text = fmt.Sprintf("%s done with an exposed key, and %s which. %s done with none of the keys that were given", countVerb(r.Activity.WithKey, "of the actions listed was", "of the actions listed were"),
				plural(r.Activity.WithKey, "says", "say"), countVerb(r.Activity.WithoutKey, "was", "were"))
		}
		if r.Activity.WithoutKey > 0 {
			text += ": it may be a colleague, or a key that is not on the list."
		}
		// The use of a trap key is a line of the timeline, and is done
		// with no exposed key by what a trap key is.
		if trap := len(r.Activity.Lines) - listed; trap > 0 {
			text = fmt.Sprintf("Besides %s: %s", plural(trap, "the use of the trap key", "the uses of a trap key"), strings.ToLower(text[:1])+text[1:])
		}
		p.wrapped("  ", "  ", text)
	}
	p.wrapped("  ", "  ", "Both parts are made from one record of what the logs say was done, with the same times and the same logs. A use of a key is compared with the earlier uses of that key, and an action in the timeline with what its account did before, so a use can stand out in one part and not in the other. An action is put with an exposed key when the log names that key for it, or names no key and gives the account the key signs in as.")
	p.wrapped("  ", "  ", "A key is called by the name it was given. No key and no ID of a key is in this report, the name of a secret or a key is left out of every text taken from the logs, and a record that holds something shaped like a secret gives no report.")
	p.line("")

	if len(r.Keys) > 0 {
		p.line("Exposed keys")
		p.line("")
		for _, f := range r.Keys {
			p.keyFinding(f)
		}
		p.line("")
		p.line("Suspicious activity")
		p.line("")
	}

	var notes, aside []string
	var after [][]string
	if len(r.Keys) > 0 {
		for _, line := range r.Activity.Lines {
			switch {
			case line.Source == activity.Trap:
				notes = append(notes, "")
			default:
				notes = append(notes, keyNote(line.Keys))
			}
		}
		for _, action := range r.Activity.Unlisted {
			aside = append(aside, keyNote(action.Keys))
		}
		for _, f := range r.Activity.Followed {
			said := []string{}
			for _, action := range f.Actions {
				said = append(said, keyNote(action.Keys))
			}
			after = append(after, said)
		}
	}
	p.timelineBody(t, notes, aside, after)
}

// keyNote says under an action which exposed keys it was done with.
func keyNote(keys []string) string {
	if len(keys) == 0 {
		return "none of the exposed keys"
	}
	return "exposed key: " + strings.Join(keys, " or ")
}

func countState(keys []KeyFinding, state keyuse.State) int {
	n := 0
	for _, f := range keys {
		if f.State == state {
			n++
		}
	}
	return n
}

// keysHeadline says in one sentence what was found about the exposed
// keys: the state that needs attention soonest.
func keysHeadline(r KeyUse) string {
	since, until := r.Since.UTC().Format(buildTime), r.Until.UTC().Format(buildTime)
	all := len(r.Keys)
	if all == 0 {
		return fmt.Sprintf("Exposed keys since %s: none was given, so no key was looked for. Checked to %s.", since, until)
	}
	// who says "2 of 6 were", and it stands for the keys after that.
	who := func(n int) (string, string) {
		switch {
		case all == 1:
			return "the key was", "it"
		case n == 1:
			return fmt.Sprintf("1 of %d was", all), "it"
		case n == all:
			return fmt.Sprintf("all %d were", all), "them"
		}
		return fmt.Sprintf("%d of %d were", n, all), "them"
	}
	var found string
	switch unfamiliar, tried, unknown := countState(r.Keys, keyuse.Unfamiliar), countState(r.Keys, keyuse.Tried), countState(r.Keys, keyuse.Unknown); {
	case unfamiliar > 0:
		were, it := who(unfamiliar)
		found = fmt.Sprintf("%s used from an address or by an account that is new for %s.", were, it)
	case tried > 0:
		were, it := who(tried)
		found = fmt.Sprintf("%s tried from an address or by an account that is new for %s, and every try was refused.", were, it)
	case unknown > 0 && all == 1:
		found = "not known whether the key was used by someone else. The record does not show it, and does not show that it was not: see below."
	case unknown > 0:
		found = fmt.Sprintf("not known for %d of %d whether someone else used %s. The record does not show it, and does not show that it was not: see below.", unknown, all, plural(unknown, "it", "them"))
	case all == 1:
		found = "the key was not used from an address or by an account that is new for it, and the logs cover all of that time."
	default:
		found = fmt.Sprintf("none of the %d was used from an address or by an account that is new for it, and the logs cover all of that time.", all)
	}
	return fmt.Sprintf("Exposed keys since %s: %s Checked to %s.", since, found, until)
}

func (p *printer) keyFinding(f KeyFinding) {
	indent := keyColumn + "  "
	p.wrapped(fmt.Sprintf("%-12s", f.State), keyColumn, fmt.Sprintf("%s (%s)", f.Name, f.Source))

	// early are the uses from before the time given for the incident that
	// are judged with the later ones: those from an address that had used
	// a trap key. Such an address is unfamiliar, so they are all there.
	var unfamiliar, uncompared, early int
	for _, place := range f.Unfamiliar {
		unfamiliar += place.Events
		early += place.Early
	}
	for _, place := range f.Uncompared {
		uncompared += place.Events
	}
	var text string
	switch {
	case f.Uses == 0 && f.Before.Events == 0:
		text = "The record shows no use of this key, before the incident or since."
	case f.Uses == 0:
		text = "The record shows no use of it since the incident began."
	default:
		var parts []string
		if unfamiliar > 0 {
			parts = append(parts, fmt.Sprintf("%d from an address or by an account that is new for it", unfamiliar))
		}
		if uncompared > 0 {
			parts = append(parts, fmt.Sprintf("%d that could not be compared", uncompared))
		}
		if f.AsBefore > 0 {
			parts = append(parts, fmt.Sprintf("%d as before", f.AsBefore))
		}
		used := fmt.Sprintf("Used %s since the incident began", countVerb(f.Uses, "time", "times"))
		const trapped = "before the time given for it, from an address that had used a trap key"
		switch {
		case early == f.Uses:
			used = fmt.Sprintf("Not used since the incident began, and used %s %s", countVerb(early, "time", "times"), trapped)
		case early > 0:
			used = fmt.Sprintf("Used %s since the incident began, and %s %s", countVerb(f.Uses-early, "time", "times"), countVerb(early, "time", "times"), trapped)
		}
		text = fmt.Sprintf("%s: %s.", used, strings.Join(parts, ", "))
	}
	switch {
	case f.Before.Events > 0 && early > 0:
		text += fmt.Sprintf(" Its other uses before the incident: %s from %s, from %s on.", count(f.Before.Events, "use"), addressCount(len(f.Before.Addresses)), f.Before.First.UTC().Format("2006-01-02"))
	case early > 0:
		text += " The record shows no other use of this key before the incident."
	case f.Before.Events > 0:
		text += fmt.Sprintf(" Before the incident: %s from %s, from %s on.", count(f.Before.Events, "use"), addressCount(len(f.Before.Addresses)), f.Before.First.UTC().Format("2006-01-02"))
	case f.Uses > 0:
		text += " Before the incident, the record shows no use of this key."
	}
	p.wrapped(keyColumn, keyColumn, text)

	switch {
	case f.State == keyuse.Unknown:
		p.wrapped(keyColumn, keyColumn, "Not known: "+f.Why+".")
	case f.State == keyuse.Tried:
		p.wrapped(keyColumn, keyColumn, "Every action from there was refused. Whoever tried holds the key.")
	case f.State == keyuse.Familiar:
		p.wrapped(keyColumn, keyColumn, "The logs of this source cover all of the time, so nothing else was done with it.")
	case f.State == keyuse.NotUsed:
		p.wrapped(keyColumn, keyColumn, "The logs of this source cover all of the time, so it was not used.")
	}
	if len(f.Missing) > 0 {
		p.wrapped(keyColumn, indent, "No log covers: "+notCovered(f.Missing)+". A use of this key then would not show.")
	}
	if f.Unread > 0 {
		p.wrapped(keyColumn, indent, fmt.Sprintf("%s of the log could not be read and may be a use of this key.", countVerb(f.Unread, "entry", "entries")))
	}

	for _, place := range f.Unfamiliar {
		p.keyPlace(place, "")
	}
	for _, place := range f.Uncompared {
		why := "not compared: the log gives no address"
		if f.Before.Events == 0 {
			why = "not compared: nothing earlier to compare with"
		}
		p.keyPlace(place, why)
	}

	if f.Uses > 0 {
		switch {
		case f.Listed == 0 && f.Uses == 1:
			p.wrapped(keyColumn, indent, "In the timeline: not this use. It does not stand out there.")
		case f.Listed == 0:
			p.wrapped(keyColumn, indent, fmt.Sprintf("In the timeline: none of these %d uses. They do not stand out there.", f.Uses))
		case f.Listed == f.Uses && f.Uses == 1:
			p.wrapped(keyColumn, indent, "In the timeline: this use.")
		case f.Listed == f.Uses:
			p.wrapped(keyColumn, indent, fmt.Sprintf("In the timeline: all %d uses.", f.Uses))
		default:
			p.wrapped(keyColumn, indent, fmt.Sprintf("In the timeline: %d of these %d uses.", f.Listed, f.Uses))
		}
	}
	if n, kinds := spreadCounts(f.Spread); n > 0 {
		p.wrapped(keyColumn, indent, "MAY HAVE SPREAD: "+kinds+".")
	}
	if n, kinds := spreadCounts(f.Tried); n > 0 {
		p.wrapped(keyColumn, indent, "Tried, and refused: "+kinds+".")
	}
}

// keyPlace prints one address and account a key was used from. why says
// that the place could not be compared, or is "".
func (p *printer) keyPlace(place KeyPlace, why string) {
	from := "with no address"
	if place.IP != "" {
		from = "from " + place.IP
	}
	if place.Account != "" {
		from += " by " + place.Account
	}
	what := count(place.Events, "action")
	switch {
	case place.Refused == place.Events && place.Events == 1:
		what += ", refused"
	case place.Refused == place.Events:
		what += ", all refused"
	case place.Refused > 0:
		what += fmt.Sprintf(", %d refused", place.Refused)
	}
	notes := []string{}
	if place.NewIP {
		notes = append(notes, "new address for this key")
	}
	if place.NewAccount {
		notes = append(notes, "new account for this key")
	}
	if place.Trap {
		notes = append(notes, "this address used a trap key")
	}
	if why != "" {
		notes = append(notes, why)
	}
	if place.Early > 0 {
		notes = append(notes, fmt.Sprintf("%d before the time given for the incident", place.Early))
	}
	if missing := place.Events - place.Listed; missing > 0 && place.Listed > 0 {
		notes = append(notes, fmt.Sprintf("%d of them not in the timeline", missing))
	} else if missing > 0 {
		notes = append(notes, "not in the timeline")
	}
	indent := keyColumn + "    "
	text := fmt.Sprintf("%s: %s, %s", from, what, when(place.First, place.Last))
	if len(notes) > 0 {
		text += "; " + strings.Join(notes, "; ")
	}
	p.wrapped(keyColumn+"- ", indent, text)

	did, more := place.Actions, ""
	if len(did) > shown {
		did, more = did[:shown], fmt.Sprintf(" and %d more", len(did)-shown)
	}
	text = "did: " + strings.Join(did, ", ") + more
	if len(place.Spread) > 0 {
		var kinds []string
		for _, kind := range place.Spread {
			kinds = append(kinds, string(kind))
		}
		text += "; of a kind that spreads an attack: " + andList(strings.Join(kinds, ", "))
	}
	if len(did) > 0 {
		p.wrapped(indent, indent+"  ", text)
	}
}

// when says the time of one action, or from when to when several were
// done.
func when(first, last time.Time) string {
	first, last = first.UTC(), last.UTC()
	switch {
	case first.Equal(last):
		return "on " + first.Format(toTheSecond)
	case sameDay(first, last):
		return fmt.Sprintf("on %s from %s to %s UTC", first.Format("2006-01-02"), first.Format(clock), last.Format(clock))
	}
	return fmt.Sprintf("from %s to %s", first.Format(toTheSecond), last.Format(toTheSecond))
}

// addressCount says "2 addresses", or that the log gave none.
func addressCount(n int) string {
	switch n {
	case 0:
		return "no address the log gives"
	case 1:
		return "1 address"
	}
	return fmt.Sprintf("%d addresses", n)
}
