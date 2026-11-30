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

func TimelineJSON(w io.Writer, t timeline.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(t)
}

const (
	toTheSecond = "2006-01-02 at 15:04:05 UTC"
	clock       = "15:04:05"
	// shown is how many of the things one entry was done to are named.
	shown = 3
)

// entry is one or more actions of a timeline that differ only in when
// they were done and to what, and came one after another.
type entry struct {
	timeline.Line
	last      time.Time
	times     int
	resources []string
	// note is what a report that prints the timeline next to something
	// else says under the entry.
	note string
}

// entries folds the lines of a timeline: a thief's tool that fetches two
// hundred files is one entry, not two hundred. notes holds a note for
// each line, or is nil; lines with different notes are not one entry.
func entries(lines []timeline.Line, notes []string) []entry {
	var out []entry
	for i, line := range lines {
		note := ""
		if notes != nil {
			note = notes[i]
		}
		if n := len(out) - 1; n >= 0 && alike(out[n].Line, line) && sameDay(out[n].At, line.At) && out[n].note == note {
			out[n].last = line.At
			out[n].times++
			out[n].name(line.Resource)
			continue
		}
		e := entry{Line: line, last: line.At, times: 1, note: note}
		e.name(line.Resource)
		out = append(out, e)
	}
	return out
}

func (e *entry) name(resource string) {
	for _, r := range e.resources {
		if r == resource {
			return
		}
	}
	e.resources = append(e.resources, resource)
}

func alike(a, b timeline.Line) bool {
	if len(a.Why) != len(b.Why) {
		return false
	}
	for i := range a.Why {
		if a.Why[i] != b.Why[i] {
			return false
		}
	}
	return a.Source == b.Source && a.Action == b.Action && a.Account == b.Account && a.IP == b.IP &&
		a.NameLeftOut == b.NameLeftOut && a.Refused == b.Refused && a.Early == b.Early
}

func sameDay(a, b time.Time) bool {
	return a.UTC().Format("2006-01-02") == b.UTC().Format("2006-01-02")
}

// TimelineText prints a timeline for people: what it found in a few
// lines, what the logs of each source prove, and then the actions in the
// order they happened.
func TimelineText(w io.Writer, t timeline.Report) {
	p := &printer{w: w}
	p.timelineHead(t)
	p.wrapped("  ", "  ", "This is made from what the logs say about each action: when it was done, what, by which account, from which address and to what. Which key an action was done with is not used and is not in it. The name of a secret or a key is left out wherever a text holds one, and a record that holds something shaped like a secret gives no timeline.")
	p.line("")
	p.timelineBody(t, nil, nil)
}

// timelineHead says in a few lines what a timeline found.
func (p *printer) timelineHead(t timeline.Report) {
	var suspicious, refused, open, early, late int
	addresses, accounts := map[string]bool{}, map[string]bool{}
	for _, action := range t.Unlisted {
		if action.At.After(t.Until) {
			late++
		}
	}
	for _, line := range t.Lines {
		if line.At.After(t.Until) {
			late++
		}
		if !line.Compared() {
			open++
			continue
		}
		suspicious++
		if line.Early {
			early++
		}
		if line.Refused {
			refused++
		}
		if line.IP != "" {
			addresses[line.IP] = true
		}
		if line.Account != "" {
			accounts[strings.ToLower(line.Account)] = true
		}
	}

	since, until := t.Since.UTC().Format(buildTime), t.Until.UTC().Format(buildTime)
	switch {
	case suspicious > 0:
		text := fmt.Sprintf("Suspicious activity since %s: %s out", since, countVerb(suspicious, "action stands", "actions stand"))
		switch {
		case refused == suspicious && suspicious == 1:
			text += ", and it was refused"
		case refused == suspicious:
			text += ", and all of them were refused"
		case refused > 0:
			text += fmt.Sprintf(", %d of them refused", refused)
		}
		p.wrapped("", "  ", text+".")
		first, last := t.Lines[0].At, t.Lines[len(t.Lines)-1].At
		from := fmt.Sprintf("From %s, by %s.", count(len(addresses), "address"), count(len(accounts), "account"))
		if len(addresses) != 1 {
			from = fmt.Sprintf("From %d addresses, by %s.", len(addresses), count(len(accounts), "account"))
		}
		p.wrapped("  ", "  ", fmt.Sprintf("%s The first on %s, the last on %s. Checked to %s.", from, first.UTC().Format(toTheSecond), last.UTC().Format(toTheSecond), until))
		if t.TrapUses > 0 {
			p.wrapped("  ", "  ", fmt.Sprintf("A trap key was used %s. Nobody but a thief has a reason to use one, so nothing from an address that used one is taken as usual.", countVerb(t.TrapUses, "time", "times")))
		}
		// The first line says "since", and counts these with the rest.
		if early > 0 {
			which := countVerb(early, "of them is", "of them are")
			switch {
			case suspicious == 1:
				which = "It is"
			case early == suspicious:
				which = fmt.Sprintf("All %d are", early)
			}
			p.wrapped("  ", "  ", fmt.Sprintf("%s from before %s, the time given for the incident: %s the use of a trap key or came from an address that had used one, so the theft began earlier than that.",
				which, since, plural(early, "it is", "they are")))
		}
	case t.State == timeline.AsBefore:
		p.wrapped("", "  ", fmt.Sprintf("No suspicious activity from %s to %s: the logs cover all of that time, and everything in them was done by an account and from an address that they show before.", since, until))
	default:
		p.wrapped("", "  ", fmt.Sprintf("Not known whether anything suspicious was done since %s. Nothing stands out in what was read, and what was read does not show that nothing was done: see below. Checked to %s.", since, until))
	}
	if open > 0 {
		p.wrapped("  ", "  ", fmt.Sprintf("%s could not be compared, and %s listed too: the log gives no address, and the account did nothing like it before.", countVerb(open, "action", "actions"), plural(open, "is", "are")))
	}
	if text := spreadSummary(t.Lines); text != "" {
		p.wrapped("  ", "  ", text)
	}
	if text := unlistedSummary(t.Unlisted); text != "" {
		p.wrapped("  ", "  ", text)
	}
	// "Checked to" is about what the logs cover. The record can hold
	// actions from after that time, and they are judged too.
	if late > 0 {
		p.wrapped("  ", "  ", fmt.Sprintf("%s done after %s, the end of the time to check, and %s judged like the others. Whether the logs hold everything that was done after that time was not checked: that nothing else was done then is not shown.",
			countVerb(late, "of the actions in this report was", "of the actions in this report were"), until, plural(late, "is", "are")))
	}
}

// timelineBody prints what the logs of each source prove, and then the
// actions in the order they happened, each with its note when notes are
// given: one for each line of the timeline. After them, under a heading
// of their own, come the actions that the timeline keeps apart, with the
// notes of aside in the same way.
func (p *printer) timelineBody(t timeline.Report, notes, aside []string) {
	if len(t.Sources) == 0 {
		p.wrapped("", "  ", "No log was read.")
	}
	for _, s := range t.Sources {
		p.timelineSource(s)
	}

	day := ""
	for _, e := range entries(t.Lines, notes) {
		if d := e.At.UTC().Format("2006-01-02"); d != day {
			day = d
			p.line("")
			p.line("%s, times in UTC", day)
			p.line("")
		}
		p.timelineEntry(e)
	}

	if len(t.Unlisted) == 0 {
		return
	}
	p.line("")
	p.line("Of a kind that spreads an attack, and not in the timeline")
	p.line("")
	p.wrapped("  ", "  ", "These were done since the incident began and do not stand out: the account and the address are ones the log shows before, or the address is your own, or there was nothing earlier to compare with. They are not counted as suspicious. A build does such things every day, and malware on a build machine does them by the same account and from the same address: check that each one is known to you. Each says whether the log shows the same operation by the same account before the incident. One that it does not show is marked FIRST TIME: the account and the address are usual, and this is not what the account usually does.")
	day = ""
	for _, e := range unlistedEntries(t.Unlisted, aside) {
		if d := e.At.UTC().Format("2006-01-02"); d != day {
			day = d
			p.line("")
			p.line("%s, times in UTC", day)
			p.line("")
		}
		p.timelineEntry(e)
	}
}

// unlistedEntries makes entries of the actions that a timeline keeps
// apart, folded as its lines are. An entry says the kind of the action
// and why it is not a line, and then the note for it when notes are
// given. It is not marked as a line of that kind is: nothing says that
// it was a thief's.
func unlistedEntries(list []timeline.Unlisted, notes []string) []entry {
	lines, said := make([]timeline.Line, len(list)), make([]string, len(list))
	for i, u := range list {
		lines[i] = timeline.Line{At: u.At, Source: u.Source, Action: u.Action, Account: u.Account, IP: u.IP,
			Resource: u.Resource, NameLeftOut: u.NameLeftOut, Refused: u.Refused}
		said[i] = string(u.Spread)
		if u.Refused {
			said[i] = "tried, and refused: " + said[i]
		}
		switch u.NotListed {
		case timeline.LikeBeforeByAccount:
			said[i] += "; as before, by its account only: the log gives no address"
		case timeline.NothingEarlier:
			said[i] += "; not compared: nothing earlier to compare with"
		default:
			said[i] += "; as before"
		}
		// The words are about the account when the log names one.
		switch by := map[bool]string{true: " by this account", false: ""}[u.Account != ""]; u.Operation {
		case timeline.FirstTime:
			said[i] += "\nFIRST TIME: the log does not show this operation" + by + " before the incident"
		case timeline.DoneBefore:
			said[i] += "\nthe log shows this operation" + by + " before the incident too"
		}
		if notes != nil && notes[i] != "" {
			said[i] += "\n" + notes[i]
		}
	}
	return entries(lines, said)
}

// unlistedSummary says how many actions of a kind that carries an attack
// further are kept apart from the timeline, and of which kinds. It says
// nothing when there is none.
func unlistedSummary(list []timeline.Unlisted) string {
	if len(list) == 0 {
		return ""
	}
	kinds := map[timeline.Spread]int{}
	var refused, asBefore, notCompared, first int
	for _, u := range list {
		kinds[u.Spread]++
		if u.FirstOfItsAccount() {
			first++
		}
		if u.Refused {
			refused++
		}
		if u.NotListed == timeline.NothingEarlier {
			notCompared++
		} else {
			asBefore++
		}
	}
	n, named := spreadCounts(kinds)
	why := plural(n, "was", "were") + " done as before"
	switch {
	case asBefore == 0:
		why = "could not be compared"
	case notCompared > 0:
		why += " or could not be compared"
	}
	text := fmt.Sprintf("Apart from the timeline: %s of a kind that spreads an attack %s, and %s listed at the end: %s.", count(n, "action"), why, plural(n, "is", "are"), named)
	switch {
	case refused == n && n == 1:
		text += " It was refused."
	case refused == n:
		text += " All of them were refused."
	case refused > 0:
		text += fmt.Sprintf(" %d of them %s refused.", refused, plural(refused, "was", "were"))
	}
	// "As before" is said of the account and the address. What the
	// account did there for the first time is said apart.
	const unseen = "the log does not show by the same account before the incident"
	switch {
	case first == n && n == 1:
		text += " It is an operation that " + unseen + ", and is marked FIRST TIME."
	case first == n:
		text += fmt.Sprintf(" All %d are operations that %s, and are marked FIRST TIME.", n, unseen)
	case first == 1:
		text += " 1 of them is an operation that " + unseen + ", and is marked FIRST TIME."
	case first > 0:
		text += fmt.Sprintf(" %d of them are operations that %s, and are marked FIRST TIME.", first, unseen)
	}
	return text
}

// spreadSummary says how many of the actions listed are of a kind that
// carries an attack further, and of which kinds: those that went through
// first, and then how many were refused. It says nothing when there is
// none: the kinds are told from a list of operations, and an operation
// that is not on it may spread an attack all the same.
func spreadSummary(lines []timeline.Line) string {
	through, tried := map[timeline.Spread]int{}, map[timeline.Spread]int{}
	for _, line := range lines {
		switch {
		case line.MayHaveSpread():
			through[line.Spread]++
		case line.Spread != "":
			tried[line.Spread]++
		}
	}
	spread, kinds := spreadCounts(through)
	refused, refusedKinds := spreadCounts(tried)
	switch {
	case spread > 0:
		text := fmt.Sprintf("%d of the actions listed may have spread the attack: %s. What such an action made or changed is still there when the stolen keys have been replaced.", spread, kinds)
		if refused > 0 {
			text += fmt.Sprintf(" %d more of such a kind %s refused: %s.", refused, plural(refused, "was", "were"), refusedKinds)
		}
		return text
	case refused > 0:
		return fmt.Sprintf("%s of a kind that spreads an attack %s tried, and refused: %s.", count(refused, "action"), plural(refused, "was", "were"), refusedKinds)
	}
	return ""
}

// spreadCounts says "1 new key, 2 code pushes and 1 package release".
func spreadCounts(of map[timeline.Spread]int) (total int, text string) {
	var parts []string
	for _, kind := range timeline.Spreads {
		n := of[kind]
		if n == 0 {
			continue
		}
		total += n
		many := string(kind) + "s"
		if kind == timeline.CodePushed {
			many = string(kind) + "es"
		}
		parts = append(parts, countVerb(n, string(kind), many))
	}
	return total, andList(strings.Join(parts, ", "))
}

// sourceColumn is as wide as the longest state and the longest source,
// with the spaces after them.
const sourceColumn = "                    "

func (p *printer) timelineSource(s timeline.Source) {
	var text string
	compared := ""
	if s.Before.Events > 0 {
		compared = fmt.Sprintf(" Compared with %s before the incident, from %s on.", count(s.Before.Events, "action"), s.Before.First.UTC().Format("2006-01-02"))
	}
	switch s.State {
	case timeline.Suspicious:
		text = fmt.Sprintf("%d of %s out", s.Suspicious, countVerb(s.Judged, "action stands", "actions stand"))
		if s.Refused > 0 {
			text += fmt.Sprintf(", %d refused", s.Refused)
		}
		if listed := s.NotCompared; listed > 0 && s.Before.Events > 0 {
			text += fmt.Sprintf("; %d more could not be compared", listed)
		}
		text += "." + compared
		if s.Before.Events == 0 {
			text += " Nothing earlier to compare with: only what came from an address that used a trap key is listed."
		}
	case timeline.Unknown:
		text = strings.ToUpper(s.Why[:1]) + s.Why[1:] + "."
		if s.Judged > 0 {
			text += fmt.Sprintf(" Nothing stands out in the %s that %s read.", count(s.Judged, "action"), plural(s.Judged, "was", "were"))
		}
		text += compared
	case timeline.AsBefore:
		switch {
		case s.Judged == 0:
			text = "Nothing was done there from the start of the incident to its end."
		case s.Judged == 1:
			text = "1 action, by an account and from an address that the log shows before."
		default:
			text = fmt.Sprintf("%d actions, all by an account and from an address that the log shows before.", s.Judged)
		}
		if s.ByAccountOnly > 0 {
			text += fmt.Sprintf(" %s no address, and %s what the same account did without one before.", countVerb(s.ByAccountOnly, "of them gives", "of them give"), plural(s.ByAccountOnly, "is", "are"))
		}
		text += compared
	}
	p.wrapped(fmt.Sprintf("%-12s%-8s", s.State, s.Source), sourceColumn, text)
	if len(s.Missing) > 0 {
		p.wrapped(sourceColumn, sourceColumn+"  ", "No log covers: "+notCovered(s.Missing)+". What was done then would not show.")
	}
	if s.Unread > 0 {
		p.wrapped(sourceColumn, sourceColumn+"  ", fmt.Sprintf("%s of its log could not be read and may be an action of that time.", countVerb(s.Unread, "entry", "entries")))
	}
}

// notCovered says the stretches of time that no log covers.
func notCovered(missing []keyuse.Period) string {
	var parts []string
	for _, m := range missing {
		parts = append(parts, fmt.Sprintf("from %s to %s", m.From.UTC().Format(buildTime), m.To.UTC().Format(buildTime)))
	}
	return strings.Join(parts, "; ")
}

// timelineColumn is as wide as a time of day and the longest source, with
// the spaces after them.
const timelineColumn = "                    "

func (p *printer) timelineEntry(e entry) {
	head := fmt.Sprintf("  %s  %-8s", e.At.UTC().Format(clock), e.Source)
	what := e.Action
	on := e.where()
	switch {
	case e.Source == activity.Trap && on != "":
		what = "the trap key of " + on + " was used"
	case e.Source == activity.Trap:
		what = "a trap key was used"
	case on != "":
		what += " on " + on
	}
	var notes []string
	if e.times > 1 {
		notes = append(notes, fmt.Sprintf("%d times, until %s", e.times, e.last.UTC().Format(clock)))
	}
	if e.Refused {
		notes = append(notes, "REFUSED")
	}
	if e.Early {
		notes = append(notes, "before the time given for the incident")
	}
	if len(notes) > 0 {
		what += " (" + strings.Join(notes, "; ") + ")"
	}
	p.wrapped(head, timelineColumn+"  ", what)

	var by []string
	if e.Account != "" {
		by = append(by, "by "+e.Account)
	}
	if e.IP != "" {
		by = append(by, "from "+e.IP)
	}
	if len(by) > 0 {
		p.wrapped(timelineColumn, timelineColumn+"  ", strings.Join(by, " "))
	}

	var why []string
	for _, reason := range e.Why {
		switch reason {
		case timeline.TrapKey:
			// The first line says it.
		case timeline.TrapAddress:
			why = append(why, "this address used a trap key")
		case timeline.NewAddress:
			if e.Account == "" || hasReason(e.Why, timeline.NewAccount) {
				why = append(why, "new address")
			} else {
				why = append(why, "new address for this account")
			}
		case timeline.NewAccount:
			why = append(why, "new account")
		case timeline.NoAddress:
			why = append(why, "not compared: no address, and this account did nothing like it before")
		}
	}
	if len(why) > 0 {
		p.wrapped(timelineColumn, timelineColumn+"  ", strings.Join(why, "; "))
	}
	switch {
	case e.MayHaveSpread():
		p.wrapped(timelineColumn, timelineColumn+"  ", "MAY HAVE SPREAD: "+string(e.Spread))
	case e.Spread != "":
		p.wrapped(timelineColumn, timelineColumn+"  ", "tried, and refused: "+string(e.Spread))
	}
	if e.note != "" {
		for _, note := range strings.Split(e.note, "\n") {
			p.wrapped(timelineColumn, timelineColumn+"  ", note)
		}
	}
}

func hasReason(why []timeline.Reason, reason timeline.Reason) bool {
	for _, r := range why {
		if r == reason {
			return true
		}
	}
	return false
}

// where says what an entry was done to. The name of a secret or a key is
// not in the timeline; the words say that one was there.
func (e entry) where() string {
	var named []string
	for _, r := range e.resources {
		if r != "" {
			named = append(named, r)
		}
	}
	more := ""
	if len(named) > shown {
		more = fmt.Sprintf(" and %d more", len(named)-shown)
		named = named[:shown]
	}
	text := strings.Join(named, ", ") + more
	switch {
	case !e.NameLeftOut:
		return text
	case e.Source == activity.Trap:
		return text
	case text == "":
		return "a secret or key (name left out)"
	}
	return "a secret or key of " + text + " (name left out)"
}
