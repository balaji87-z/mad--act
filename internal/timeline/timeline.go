// Package timeline puts what stands out in a record of activity (see
// package activity) in the order it happened: the actions, after an
// incident began, by an account or from an address that the logs do not
// show before it, and whatever was done from an address that used a trap
// key.
//
// It goes by what an event says about the action and by nothing else: the
// time, the log it is from, what was done, by which account, from which
// address, to what, and whether it was refused. It takes nothing from
// which key an action was done with, the program that did it or the
// log's name for the entry, and it is not told which keys were exposed.
//
// Nothing secret gets into it. An event that holds something shaped like
// a secret or an access token, in any of its fields, is refused as the
// record refuses it, and no timeline is made. Of the texts a record does
// keep, the timeline leaves out the name of a key or a secret and what a
// word says is one: where an action was done to a secret, it keeps where
// that secret is. So a timeline can be shown to people who should not
// learn the names of the team's secrets, and nothing in it helps to find
// a key.
//
// Of each action it lists, it says whether it is of a kind that carries
// an attack further: a new key, a new member, a code push, a package
// release (see Spread). That is told from the name of the operation, and
// changes nothing about which actions are listed or why. The actions of
// such a kind that it does not list, because they were done as before or
// could not be compared, are kept apart from the lines (see Unlisted),
// and each says whether its account did the same operation before the
// incident began (see Earlier).
//
// A new key and a new member matter by what was done with them. Where a
// log names the account that such an action added or made a key for, the
// timeline says what the record shows that account doing from then on
// (see Followed). That is a finding of its own too, and decides nothing.
//
// Like the key-use check, it says that nothing stands out only when the
// logs that were read cover the whole time from the start of the incident
// to its end. It asks no service for anything.
package timeline

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
)

// Reason is why an action is in the timeline.
type Reason string

const (
	// TrapKey: the action is the use of a trap key. Nobody but a thief
	// has a reason to use one.
	TrapKey Reason = "trap key used"
	// TrapAddress: it was done from an address that used a trap key.
	TrapAddress Reason = "address used a trap key"
	// NewAddress: before the incident began, the log shows nothing done
	// by this account from this address. For an account that the log
	// does not show before, and for an action that names no account: it
	// shows nothing done by anyone from this address.
	NewAddress Reason = "new address"
	// NewAccount: the log shows nothing done by this account before the
	// incident began.
	NewAccount Reason = "new account"
	// NoAddress: the log gives no address for the action, and before the
	// incident began the account did nothing like it. It could not be
	// compared: it is listed, and is not said to be suspicious.
	NoAddress Reason = "no address"
)

// Line is one action of the timeline.
type Line struct {
	At     time.Time `json:"at"`
	Source string    `json:"source"`
	Action string    `json:"action"`
	// Account and IP are who did it and from where, as the log says.
	// Either can be empty.
	Account string `json:"account"`
	IP      string `json:"ip"`
	// Resource is what it was done to. When that is a secret or a key,
	// Resource is where it is kept (the project, the account, the vault)
	// or empty, and NameLeftOut is set.
	Resource    string `json:"resource"`
	NameLeftOut bool   `json:"secret_or_key_name_left_out,omitempty"`
	Refused     bool   `json:"refused,omitempty"`
	// Early is set for an action from before the time given for the
	// incident. It is here because it is the use of a trap key, or came
	// from an address after that address used one: the theft began
	// earlier than the time given.
	Early bool     `json:"before_the_incident,omitempty"`
	Why   []Reason `json:"why"`
	// Spread is set when the action is of a kind that carries an attack
	// further, and says which. A refused action of such a kind was tried
	// and made nothing: see MayHaveSpread.
	Spread Spread `json:"could_spread,omitempty"`
}

// MayHaveSpread reports whether the action may have carried the attack
// further: it is of a kind that does, and it was not refused.
func (l Line) MayHaveSpread() bool { return l.Spread != "" && !l.Refused }

// Compared reports whether the action could be compared with what was
// done before, and stands out from it. The other lines are those with no
// address to compare.
func (l Line) Compared() bool { return len(l.Why) != 1 || l.Why[0] != NoAddress }

// State is what the timeline says about one source. Lower needs attention
// sooner.
type State int

const (
	// Suspicious: the timeline holds an action of this source that
	// stands out from what was done before.
	Suspicious State = iota
	// Unknown: it holds none, and that does not show that there was
	// none. Why says what is missing.
	Unknown
	// AsBefore: the logs cover the whole time from the start of the
	// incident to its end, and everything in them was done by an account
	// and from an address that the logs show before.
	AsBefore
)

func (s State) String() string { return [...]string{"SUSPICIOUS", "UNKNOWN", "AS BEFORE"}[s] }

func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Why a state is Unknown.
const (
	NoLog         = "no log of this source that covers any of the time from the start of the incident to its end was read"
	PartLog       = "the logs of this source that were read do not cover the whole time from the start of the incident to its end: what was done in the rest would not show"
	UnreadEntries = "some entries of the log of this source could not be read, and one of them may be an action that belongs in the timeline"
	NoBefore      = "the record shows nothing done at this source before the incident began, so there is nothing to compare with: read logs that start earlier"
	NotCompared   = "the log gives no address for some actions, and their accounts did nothing like them before: they are in the timeline, and could not be compared"
	NoAddresses   = "the log of this source gives no addresses, so what was done could only be compared by account and action"
	NothingRead   = "no log was read"
)

// Span is a stretch of events.
type Span struct {
	Events int       `json:"events"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
}

func (s *Span) add(at time.Time) {
	if s.Events == 0 || at.Before(s.First) {
		s.First = at
	}
	if s.Events == 0 || at.After(s.Last) {
		s.Last = at
	}
	s.Events++
}

// Source is what the timeline says about the log of one source.
type Source struct {
	Source string `json:"source"`
	State  State  `json:"state"`
	// Why says what is missing when the state is Unknown.
	Why string `json:"why,omitempty"`
	// Before is what the later actions are compared with: what was done
	// before the incident began and went through.
	Before Span `json:"before"`
	// Judged is how many actions were compared: those at or after the
	// time the incident began, and earlier ones from an address that had
	// used a trap key.
	Judged int `json:"judged"`
	// Suspicious is how many of them stand out and are in the timeline,
	// and Refused how many of those the source turned down.
	Suspicious int `json:"suspicious"`
	Refused    int `json:"refused,omitempty"`
	// AsBefore is how many were done by an account and from an address
	// that did the same before, or from the team's own addresses.
	// ByAccountOnly is how many of those give no address, and were taken
	// as usual because the same account did the same without an address
	// before.
	AsBefore      int `json:"as_before"`
	ByAccountOnly int `json:"as_before_by_account_only,omitempty"`
	// NotCompared is how many could not be compared: there is nothing
	// earlier, or the log gives no address and the account did nothing
	// like it before. The second kind is in the timeline.
	NotCompared int `json:"not_compared,omitempty"`
	// Missing are the parts of the time from the start of the incident
	// to its end that no log of the source covers, and Unread is how
	// many entries of its logs gave no event and may fall in that time.
	Missing []keyuse.Period `json:"not_covered,omitempty"`
	Unread  int             `json:"log_entries_not_read,omitempty"`
}

// Report is the timeline of a record.
type Report struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	// State is the state that needs attention soonest. A trap key that
	// was used is Suspicious whatever the logs say; without any log, the
	// state is Unknown.
	State State  `json:"state"`
	Why   string `json:"why,omitempty"`
	// TrapUses is how many times a trap key was used.
	TrapUses int `json:"trap_key_uses"`
	// Lines are the actions, the earliest first.
	Lines []Line `json:"timeline"`
	// Unlisted are the actions that are not lines and are of a kind that
	// carries an attack further, the earliest first. They are a finding
	// of their own: nothing above or below is told from them.
	Unlisted []Unlisted `json:"could_spread_not_listed"`
	// Followed are the accounts that an action of the lines or of
	// Unlisted added or made a key for, each with what the record shows
	// it doing afterwards, in the order they were added or given a key.
	// Nothing above or below is told from them either.
	Followed []Followed `json:"new_keys_and_members"`
	// Sources are the logs the record was read from, in the order of
	// activity.Sources.
	Sources []Source `json:"sources"`
}

// seen is all that the timeline takes from an event, with the place of
// the event in the record it came in.
type seen struct {
	event    int
	at       time.Time
	source   string
	action   string
	account  string
	ip       string
	resource string
	leftOut  bool
	refused  bool
	// self is who acted, and names is whom the action added or made a key
	// for, both in the form the two are compared in (see party). shown is
	// how the log writes the second. They are never printed as they are.
	self  party
	names party
	shown string
}

// take reads the seven things an event says about an action, and nothing
// else of it.
//
// Before that the event goes through the record's own check, which looks
// at every text of an event for the shape of a secret or an access token
// and never repeats what it refuses. An event that a record would not
// keep is not put in a timeline either. What the record does keep and
// the timeline must not (the name of a key or a secret, and what a word
// says is one) is then left out of each text: see guard.go.
func take(e activity.Event) (seen, error) {
	if err := e.Check(); err != nil {
		return seen{}, err
	}
	s := seen{at: e.At.UTC(), source: e.Source, action: operation(e.Action), account: identity(e.Account), refused: e.Refused}
	if addr, err := netip.ParseAddr(e.IP); err == nil {
		s.ip = addr.Unmap().WithZone("").String()
	}
	s.resource, s.leftOut = place(e.Resource)
	s.self = acting(e.Source, e.Account)
	if makes(spread(e.Source, s.action)) {
		s.names, s.shown = newcomer(e.Source, e.Resource, e.Account)
	}
	return s, nil
}

// who puts an account in the form it is compared in. GitHub logins and
// email addresses are the same in capitals and small letters. A role of
// AWS that was taken on is named with the session it was taken on for,
// which differs from one build to the next; the role is who acts.
func who(source, account string) string {
	account = strings.ToLower(strings.TrimSpace(account))
	const role = ":assumed-role/"
	if at := strings.Index(account, role); source == activity.AWS && at >= 0 {
		if session := strings.Index(account[at+len(role):], "/"); session >= 0 {
			account = account[:at+len(role)+session]
		}
	}
	return account
}

// usual is what was done at one source before the incident began and went
// through: what the later actions are compared with.
type usual struct {
	Span
	// from holds, for each account, the addresses it acted from.
	from map[string]map[string]bool
	// addresses are the addresses anyone acted from.
	addresses map[string]bool
	// quiet are the actions an account did without an address.
	quiet map[[2]string]bool
	// did are the operations each account did, from any address or from
	// none, and done the operations anyone did.
	did  map[[2]string]bool
	done map[string]bool
}

// plain is the name of an operation in the form it is compared in: what
// a line keeps of an action, without the mark of what was removed after
// it, in small letters, as one log writes an operation both ways.
func plain(action string) string {
	return strings.ToLower(strings.TrimSuffix(action, " "+removed))
}

// showed says whether the account of an action did its operation before
// the incident began. An action that names no account is compared with
// what anyone did, as its address is.
func (u *usual) showed(e seen) Earlier {
	id, name := who(e.source, e.account), plain(e.action)
	switch {
	case u.Events == 0:
		return NoEarlier
	case u.did[[2]string{id, name}], e.account == "" && u.done[name]:
		return DoneBefore
	}
	return FirstTime
}

func (u *usual) add(e seen) {
	if u.from == nil {
		u.from, u.addresses, u.quiet = map[string]map[string]bool{}, map[string]bool{}, map[[2]string]bool{}
		u.did, u.done = map[[2]string]bool{}, map[string]bool{}
	}
	u.Span.add(e.at)
	id := who(e.source, e.account)
	u.did[[2]string{id, plain(e.action)}] = true
	u.done[plain(e.action)] = true
	if u.from[id] == nil {
		u.from[id] = map[string]bool{}
	}
	if e.ip == "" {
		u.quiet[[2]string{id, e.action}] = true
		return
	}
	u.from[id][e.ip] = true
	u.addresses[e.ip] = true
}

// Of makes the timeline of a record. The events can be in any order and
// are not changed; an event that is in the record twice, as when two
// exports of a log overlap, is in the timeline twice, so the record should
// be made of each event once (activity.Unique). The options are those of
// the key-use check: when the incident began, the end of the time to
// check, the logs that were read and the team's own addresses.
func Of(events []activity.Event, opts keyuse.Options) (Report, error) {
	report, _, err := Traced(events, opts)
	return report, err
}

// Traced makes the timeline of a record as Of does, and says which event
// each line was made of: from[i] is the place in events of the event
// that is line i. The timeline itself is the same. With it, a report
// that is told more about the events than a timeline reads, such as
// which exposed key an action was done with, can say so beside the line
// it belongs to, and the timeline still reads nothing of it.
func Traced(events []activity.Event, opts keyuse.Options) (report Report, from []int, err error) {
	report, from, _, err = TracedWhole(events, opts)
	return report, from, err
}

// TracedWhole makes the timeline of a record as Traced does, and says
// the same of the actions that are kept apart from it: aside[i] is the
// place in events of the event that is report.Unlisted[i].
func TracedWhole(events []activity.Event, opts keyuse.Options) (report Report, from, aside []int, err error) {
	report, places, err := Placed(events, opts)
	return report, places.Lines, places.Unlisted, err
}

// Places says which event of a record each action of its timeline was
// made of, by the place of the event in the record: Lines[i] is the
// event that is line i, Unlisted[i] the event that is kept apart as
// Unlisted[i], and Followed[i][j] the event that is action j of
// Followed[i].
type Places struct {
	Lines    []int
	Unlisted []int
	Followed [][]int
}

// Placed makes the timeline of a record as Of does, and says which event
// each action in it was made of.
func Placed(events []activity.Event, opts keyuse.Options) (report Report, places Places, err error) {
	if err := opts.Valid(); err != nil {
		return Report{}, Places{}, err
	}
	all := make([]seen, 0, len(events))
	for i, e := range events {
		s, err := take(e)
		if err != nil {
			return Report{}, Places{}, fmt.Errorf("event %d cannot be put in a timeline: %w", i+1, err)
		}
		s.event = i
		all = append(all, s)
	}
	sort.SliceStable(all, func(i, j int) bool { return earlier(all[i], all[j]) })

	since := opts.Since.UTC()
	report = Report{Since: since, Until: opts.Until.UTC(), Lines: []Line{}, Unlisted: []Unlisted{}}
	places = Places{Lines: []int{}, Unlisted: []int{}}
	// told says of each action where the report holds it.
	told := make([]standing, len(all))
	list := func(line Line, i int) {
		report.Lines = append(report.Lines, line)
		places.Lines = append(places.Lines, all[i].event)
		told[i] = isLine
	}
	// pass is told of each action that was judged and is not listed.
	// before is filled by then.
	before := map[string]*usual{}
	pass := func(line Line, i int, why Passed) {
		e := all[i]
		if kept, ok := apart(line, why, before[e.source].showed(e)); ok {
			report.Unlisted = append(report.Unlisted, kept)
			places.Unlisted = append(places.Unlisted, e.event)
			told[i] = isApart
		}
	}

	// trapped are the addresses that used a trap key, with the first time
	// each did.
	trapped := map[string]time.Time{}
	for _, e := range all {
		if _, already := trapped[e.ip]; e.trapUse() && e.ip != "" && !already {
			trapped[e.ip] = e.at
		}
	}
	// An action from an address that had used a trap key is judged also
	// when it came before the time given for the incident. What the
	// address did before it used the trap key is what was usual.
	judged := func(e seen) bool {
		first, trap := trapped[e.ip]
		return !e.at.Before(since) || (trap && !e.at.Before(first))
	}

	sources := map[string]*Source{}
	for _, log := range opts.Logs {
		sources[log.Source] = &Source{Source: log.Source}
	}
	for _, e := range all {
		if e.source == activity.Trap {
			continue
		}
		if sources[e.source] == nil {
			sources[e.source] = &Source{Source: e.source}
		}
		if before[e.source] == nil {
			before[e.source] = &usual{}
		}
		// A refused action is not what is usually done: an address that
		// was only ever turned away has not become familiar.
		if !judged(e) && !e.refused {
			before[e.source].add(e)
		}
	}

	for i, e := range all {
		line := Line{At: e.at, Source: e.source, Action: e.action, Account: e.account, IP: e.ip,
			Resource: e.resource, NameLeftOut: e.leftOut, Refused: e.refused, Early: e.at.Before(since),
			Spread: spread(e.source, e.action)}
		if e.source == activity.Trap {
			if e.trapUse() {
				line.Why = []Reason{TrapKey}
				list(line, i)
				report.TrapUses++
			}
			continue
		}
		if !judged(e) {
			continue
		}
		source, usual := sources[e.source], before[e.source]
		source.Judged++
		compared := usual.Events > 0
		ours := own(e.ip, opts.Own)
		id := who(e.source, e.account)

		if _, trap := trapped[e.ip]; trap {
			line.Why = append(line.Why, TrapAddress)
		}
		if compared {
			from, acted := usual.from[id]
			newAccount := e.account != "" && !acted
			if newAccount || e.account == "" {
				from = usual.addresses
			}
			if e.ip != "" && !from[e.ip] && !ours {
				line.Why = append(line.Why, NewAddress)
			}
			if newAccount {
				line.Why = append(line.Why, NewAccount)
			}
		}
		switch {
		case len(line.Why) > 0:
			source.Suspicious++
			if e.refused {
				source.Refused++
			}
			list(line, i)
		case ours || (compared && e.ip != ""):
			source.AsBefore++
			pass(line, i, LikeBefore)
		case !compared:
			source.NotCompared++
			pass(line, i, NothingEarlier)
		case usual.quiet[[2]string{id, e.action}]:
			source.AsBefore++
			source.ByAccountOnly++
			pass(line, i, LikeBeforeByAccount)
		default:
			source.NotCompared++
			line.Why = []Reason{NoAddress}
			list(line, i)
		}
	}

	report.State, report.Why = Unknown, NothingRead
	if report.TrapUses > 0 {
		report.State, report.Why = Suspicious, ""
	}
	for _, name := range activity.Sources {
		source := sources[name]
		if source == nil {
			continue
		}
		usual := before[name]
		if usual == nil {
			usual = &usual0
		}
		source.Before = usual.Span
		source.Missing, source.Unread = opts.Unproven(name)
		whole := len(source.Missing) == 1 && source.Missing[0].From.Equal(report.Since) && source.Missing[0].To.Equal(report.Until)
		// What was found stands whatever the logs lack. That nothing
		// stands out is said of the whole time, so the logs must prove
		// the whole time.
		switch {
		case source.Suspicious > 0:
			source.State = Suspicious
		case whole:
			source.State, source.Why = Unknown, NoLog
		case len(source.Missing) > 0:
			source.State, source.Why = Unknown, PartLog
		case source.Unread > 0:
			source.State, source.Why = Unknown, UnreadEntries
		case source.NotCompared > 0 && usual.Events == 0:
			source.State, source.Why = Unknown, NoBefore
		case source.NotCompared > 0:
			source.State, source.Why = Unknown, NotCompared
		case source.ByAccountOnly > 0 && len(usual.addresses) == 0:
			source.State, source.Why = Unknown, NoAddresses
		default:
			source.State = AsBefore
		}
		if len(report.Sources) == 0 && report.TrapUses == 0 || source.State < report.State {
			report.State, report.Why = source.State, ""
		}
		report.Sources = append(report.Sources, *source)
	}
	report.Followed, places.Followed = follow(all, told)
	return report, places, nil
}

// usual0 stands for a source of which a log was read and no event.
var usual0 usual

func (e seen) trapUse() bool { return e.source == activity.Trap && e.action == activity.TrapKeyUsed }

// earlier puts actions in the order they happened. Actions of one moment
// keep one order whatever order they came in.
func earlier(a, b seen) bool {
	if !a.at.Equal(b.at) {
		return a.at.Before(b.at)
	}
	for _, pair := range [][2]string{{a.source, b.source}, {a.action, b.action}, {a.account, b.account}, {a.ip, b.ip}, {a.resource, b.resource}} {
		if pair[0] != pair[1] {
			return pair[0] < pair[1]
		}
	}
	return !a.refused && b.refused
}

// own reports whether an address is one the team says is its own.
func own(ip string, ranges []netip.Prefix) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, r := range ranges {
		if r.Contains(addr) {
			return true
		}
	}
	return false
}
