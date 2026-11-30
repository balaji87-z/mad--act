// Package keyuse tells whether a key that an attack exposed was used by
// someone else afterwards. It reads a record of activity (see package
// activity) and compares what each exposed key did after the incident
// began with what it did before: a use from an address or by an account
// that the key was never used from before is flagged.
//
// Events can show that a key was used. They cannot show that it was not:
// for that, the logs that were read must cover the whole time from the
// start of the incident to its end, with no entry left unread that could
// fall in that time. Check is told which logs were read (Log), and says
// that a key was not used, or used only as before, when they prove it and
// not otherwise.
//
// It asks no service for anything and knows no key. A key is named the
// way the logs name it: by its ID, by the SHA-256 of a token, or by the
// account it signs in as.
package keyuse

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
)

// Key is an exposed key: a secret that a robbed build held, as the logs
// of the service it opens name it.
type Key struct {
	// Name is what the team calls it, such as the name of the secret in
	// the build: AWS_DEPLOY_KEY.
	Name string `json:"name"`
	// Source is the log that shows its use: one of activity.Sources,
	// other than the trap-key listener.
	Source string `json:"source"`
	// KeyID is the name of the key in the form an event has it: the ID
	// of an AWS access key, the name of a Google service account key, or
	// "sha256:" and the SHA-256 of a token. Never the key.
	KeyID string `json:"key_id,omitempty"`
	// Account is the account the key signs in as, for a log that does
	// not name the key itself, as Azure's does not. With a KeyID as
	// well, it finds the events in which the log names the account and
	// no key.
	Account string `json:"account,omitempty"`
}

// Options say what to compare with what.
type Options struct {
	// Since is when the incident began: a use at or after it is judged,
	// and the uses before it are what the key usually does.
	Since time.Time
	// Until is the end of the time that has to be checked: when the keys
	// were replaced, or when the logs were exported. The logs must cover
	// the time from Since to Until before a key is said not to have been
	// used.
	Until time.Time
	// Logs are the logs that the events were read from, with the time
	// each covers. Without a log of a key's source, nothing shows that
	// the key was not used.
	Logs []Log
	// Own are addresses the team says are its own, such as its office
	// and the machines that run its builds. A use from one of them is as
	// usual, also when the logs show none before the incident.
	Own []netip.Prefix
}

// Log is one log that was read, and what it can prove.
type Log struct {
	// Source is the log's source: one of activity.Sources, other than
	// the trap-key listener.
	Source string `json:"source"`
	// From and To are the time the log covers: every action of that
	// time is in it. For an export that was asked for by time, they are
	// the times asked for. A log without them covers no time.
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Unread holds one time for each entry of the log that gave no event
	// and may have been something done with an account or a key: the
	// time the entry gives, or the zero time when it gives none that
	// could be read. Such an entry may be a use of any key.
	Unread []time.Time `json:"-"`
}

// LogOf says what a log that was read proves by itself: that it covers
// the time from its first event to its last. An export covers more than
// that when it was asked for by time and the last hours were quiet; From
// and To can then be set to the times asked for. Several files of one
// export should be read as one log, or their times set: read apart, each
// proves only its own stretch, and the time between two files is a gap.
func LogOf(source string, batch activity.Batch) Log {
	log := Log{Source: source}
	for i, e := range batch.Events {
		if i == 0 || e.At.Before(log.From) {
			log.From = e.At
		}
		if i == 0 || e.At.After(log.To) {
			log.To = e.At
		}
	}
	for _, entry := range batch.Unread {
		if !entry.NotAudit {
			log.Unread = append(log.Unread, entry.At)
		}
	}
	return log
}

// Period is a stretch of time.
type Period struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// State is what the record says about one exposed key. Lower needs
// attention sooner.
type State int

const (
	// Unfamiliar: after the incident began, the key did something that
	// went through, from an address or by an account it was never used
	// from before, or from an address that also used a trap key.
	Unfamiliar State = iota
	// Tried: the same, and every such action was refused. Whoever tried
	// holds the key; what it opens kept them out, or they asked for
	// more than the key may do.
	Tried
	// Unknown: the record cannot say. The logs of the key's source do
	// not cover the whole time from the start of the incident to its
	// end, or hold an entry that was not read and may be a use of the
	// key; or the key was used and there is nothing earlier to compare
	// with; or the log gives no address.
	Unknown
	// Familiar: the key was used, and only as before, and the logs
	// cover the whole time, so nothing else was done with it.
	Familiar
	// NotUsed: the logs cover the whole time and show no use of the key.
	NotUsed
)

func (s State) String() string {
	return [...]string{"UNFAMILIAR", "TRIED", "UNKNOWN", "FAMILIAR", "NOT USED"}[s]
}

func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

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

// Usual is what a key did before the incident began: what its later uses
// are compared with. A refused action is not part of it, and neither is
// what an address did from the moment it used a trap key.
type Usual struct {
	Span
	Addresses []string `json:"addresses,omitempty"`
	Accounts  []string `json:"accounts,omitempty"`
}

// Place is one address and account a key was used from, with what was
// done from there.
type Place struct {
	IP      string `json:"ip"`
	Account string `json:"account"`
	// NewIP is set when the key was used from other addresses before
	// the incident and never from this one. NewAccount is the same for
	// the account.
	NewIP      bool `json:"new_ip,omitempty"`
	NewAccount bool `json:"new_account,omitempty"`
	// Trap is set when the same address used a trap key: nobody but a
	// thief has a reason to.
	Trap bool `json:"used_trap_key,omitempty"`
	Span
	// Refused is how many of the events the source turned down. Early
	// is how many came before the time given for the incident; they are
	// here because the address used a trap key.
	Refused int `json:"refused,omitempty"`
	Early   int `json:"before_the_incident,omitempty"`
	// Actions and Resources are what was done and to what, each named
	// once, in the order they first came. Agents are the programs that
	// did it, as they named themselves.
	Actions   []string `json:"actions,omitempty"`
	Resources []string `json:"resources,omitempty"`
	Agents    []string `json:"user_agents,omitempty"`
}

// Through is how many of the actions from a place were not refused.
func (p Place) Through() int { return p.Events - p.Refused }

// Finding is what the record says about one exposed key.
type Finding struct {
	Key   Key   `json:"key"`
	State State `json:"state"`
	// Why says what is missing when the state is Unknown.
	Why string `json:"why,omitempty"`
	// Before is what the key did before the incident began.
	Before Usual `json:"before"`
	// Uses is how many events of the key are judged: those at or after
	// the incident began, and earlier ones from an address that used a
	// trap key.
	Uses int `json:"uses"`
	// Unfamiliar are the places that set the key apart from what it
	// did before, the earliest first.
	Unfamiliar []Place `json:"unfamiliar,omitempty"`
	// Uncompared are the places that could not be compared: nothing
	// earlier to compare with, or an event without an address.
	Uncompared []Place `json:"not_compared,omitempty"`
	// AsBefore is how many of the uses came from an address and an
	// account the key was used from before, or from the team's own
	// addresses.
	AsBefore int `json:"as_before"`
	// Missing are the parts of the time from the start of the incident
	// to its end that no log of the key's source covers. A use of the
	// key in one of them would not show.
	Missing []Period `json:"not_covered,omitempty"`
	// Unread is how many entries of the logs of the key's source gave
	// no event and may be a use of the key in that time: their time is
	// in it, or not known.
	Unread int `json:"log_entries_not_read,omitempty"`
}

// Complete reports whether the logs prove that the findings hold every
// use of the key from the start of the incident to its end.
func (f Finding) Complete() bool { return len(f.Missing) == 0 && f.Unread == 0 }

// Report is what a record says about the exposed keys.
type Report struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	// Findings are in the order of their states, the one that needs
	// attention soonest first, and by name within a state.
	Findings []Finding `json:"keys"`
	// Read says, for each source, how many events the record holds and
	// from when to when.
	Read map[string]Span `json:"read"`
}

// Worst is the state that needs attention soonest, or NotUsed for a
// report without keys.
func (r Report) Worst() State {
	worst := NotUsed
	for _, f := range r.Findings {
		if f.State < worst {
			worst = f.State
		}
	}
	return worst
}

// Why a state is Unknown.
const (
	NoLog         = "no log of this source that covers any of the time from the start of the incident to its end was read"
	PartLog       = "the logs of this source that were read do not cover the whole time from the start of the incident to its end: a use of this key in the rest would not show"
	UnreadEntries = "some entries of the log of this source could not be read, and one of them may be a use of this key"
	NoBefore      = "the record shows no use of this key before the incident began, so there is nothing to compare its later uses with: read logs that start earlier"
	NoAddresses   = "the log gives no address for some uses of this key, and the account is one it was used by before: they cannot be told from its usual use"
)

var label = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_. /-]{0,99}$`)

// check reports why a key cannot be looked for, or nil. It never repeats
// a text it refuses: what was given as the name of a key may be the key.
func (k Key) check() error {
	if err := k.unnamed(); err != nil {
		return err
	}
	if why := k.unfound(); why != "" {
		return fmt.Errorf("%s: %s", k.Name, why)
	}
	return nil
}

// unnamed reports why the name of a key is not one to call it by, or nil.
func (k Key) unnamed() error {
	if !label.MatchString(k.Name) || activity.Clean(k.Name) != k.Name {
		return errors.New("its name is not a plain name of at most 100 letters, digits, spaces and . _ / -, or is shaped like a secret")
	}
	return nil
}

// unfound says why a key cannot be found in a record, or "". It holds
// nothing of the key, not its name either.
func (k Key) unfound() string {
	switch {
	case k.Source == activity.Trap:
		return "a trap key is not an exposed key; its use is in the record already"
	case !known(k.Source):
		return "its source is not one of " + strings.Join(sources(), ", ")
	case k.KeyID == "" && k.Account == "":
		return "it has neither a key_id nor an account to find it by"
	case k.KeyID != "" && activity.KeyName(k.KeyID) != k.KeyID:
		return "its key_id is not the name of a key in a form the record knows: the ID of an AWS access key, the name of a Google service account key, or sha256: and the SHA-256 of a token. The key itself must not be given"
	case activity.Clean(k.Account) != k.Account:
		return "its account is not plain text, or holds something shaped like a secret"
	}
	return ""
}

func sources() []string {
	var out []string
	for _, s := range activity.Sources {
		if s != activity.Trap {
			out = append(out, s)
		}
	}
	return out
}

func known(source string) bool {
	for _, s := range sources() {
		if s == source {
			return true
		}
	}
	return false
}

// Valid reports why the options cannot be worked with, or nil: the time
// to check has to have a beginning and a later end, and each log a source
// that keeps one and the two times it covers in their order.
func (opts Options) Valid() error {
	switch {
	case opts.Since.IsZero():
		return errors.New("no time was given for when the incident began")
	case opts.Until.IsZero():
		return errors.New("no time was given for the end of the time to check: when the keys were replaced, or when the logs were exported")
	case !opts.Until.After(opts.Since):
		return errors.New("the end of the time to check is not after the time the incident began")
	}
	for i, log := range opts.Logs {
		switch {
		case !known(log.Source):
			return fmt.Errorf("log %d: its source is not one of %s", i+1, strings.Join(sources(), ", "))
		case log.From.IsZero() != log.To.IsZero():
			return fmt.Errorf("log %d: it has only one of the two times it covers", i+1)
		case log.To.Before(log.From):
			return fmt.Errorf("log %d: the time it covers ends before it begins", i+1)
		}
	}
	return nil
}

// Check compares, for each exposed key, its uses after the incident began
// with its uses before. The events are a record of activity, in any order;
// they are not changed.
func Check(events []activity.Event, keys []Key, opts Options) (Report, error) {
	if err := opts.Valid(); err != nil {
		return Report{}, err
	}
	for i, key := range keys {
		if err := key.check(); err != nil {
			return Report{}, fmt.Errorf("exposed key %d cannot be looked for: %w", i+1, err)
		}
	}
	events = append([]activity.Event(nil), events...)
	activity.Sort(events)

	report := Report{Since: opts.Since.UTC(), Until: opts.Until.UTC(), Read: map[string]Span{}}
	// trapped are the addresses that used a trap key, with the first
	// time each did.
	trapped := map[string]time.Time{}
	for _, e := range events {
		span := report.Read[e.Source]
		span.add(e.At)
		report.Read[e.Source] = span
		if _, already := trapped[e.IP]; e.Source == activity.Trap && e.Action == activity.TrapKeyUsed && e.IP != "" && !already {
			trapped[e.IP] = e.At
		}
	}

	for _, key := range keys {
		finding := judge(key, events, opts, trapped)
		finding.Missing, finding.Unread = opts.Unproven(key.Source)
		// That a key was not used, or used only as before, is said of
		// the whole time, so the logs must prove the whole time. What
		// was found stands whatever the logs lack.
		if (finding.State == NotUsed || finding.State == Familiar) && !finding.Complete() {
			finding.State = Unknown
			switch {
			case len(finding.Missing) == 1 && finding.Missing[0].From.Equal(report.Since) && finding.Missing[0].To.Equal(report.Until):
				finding.Why = NoLog
			case len(finding.Missing) > 0:
				finding.Why = PartLog
			default:
				finding.Why = UnreadEntries
			}
		}
		report.Findings = append(report.Findings, finding)
	}
	sort.SliceStable(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.State != b.State {
			return a.State < b.State
		}
		return a.Key.Name < b.Key.Name
	})
	return report, nil
}

// Unproven says what the logs of a source leave open: the parts of the
// time from the start of the incident to its end that none of them
// covers, and how many of their entries were not read and may fall in
// that time. With nothing left open, the logs hold everything that was
// done at that source in that time.
func (opts Options) Unproven(source string) (missing []Period, unread int) {
	since, until := opts.Since.UTC(), opts.Until.UTC()
	var covered []Period
	for _, log := range opts.Logs {
		if log.Source != source {
			continue
		}
		for _, at := range log.Unread {
			if at.IsZero() || (!at.Before(since) && !at.After(until)) {
				unread++
			}
		}
		if !log.From.IsZero() && !log.From.After(until) && !log.To.Before(since) {
			covered = append(covered, Period{log.From.UTC(), log.To.UTC()})
		}
	}
	sort.Slice(covered, func(i, j int) bool { return covered[i].From.Before(covered[j].From) })
	// reached is how far the logs cover the time without a gap.
	reached := since
	for _, period := range covered {
		if period.From.After(reached) {
			missing = append(missing, Period{reached, period.From})
		}
		if period.To.After(reached) {
			reached = period.To
		}
	}
	if reached.Before(until) {
		missing = append(missing, Period{reached, until})
	}
	return missing, unread
}

// judge compares the uses of one key. The events are in the order they
// happened.
func judge(key Key, events []activity.Event, opts Options, trapped map[string]time.Time) Finding {
	finding := Finding{Key: key}
	var uses []activity.Event
	addresses, accounts := map[string]bool{}, map[string]bool{}
	for _, e := range events {
		if !key.Did(e) {
			continue
		}
		// A use from an address that had used a trap key is judged also
		// when it came before the time given for the incident: it says
		// the theft began earlier. What the address did before it used
		// the trap key is what the key usually did.
		if first, trap := trapped[e.IP]; !e.At.Before(opts.Since) || (trap && !e.At.Before(first)) {
			uses = append(uses, e)
			continue
		}
		// A refused action is not what a key usually does: an address
		// that was only ever turned away has not become familiar.
		if e.Refused {
			continue
		}
		finding.Before.add(e.At)
		if e.IP != "" && !addresses[e.IP] {
			addresses[e.IP] = true
			finding.Before.Addresses = append(finding.Before.Addresses, e.IP)
		}
		if who := fold(e.Account); who != "" && !accounts[who] {
			accounts[who] = true
			finding.Before.Accounts = append(finding.Before.Accounts, e.Account)
		}
	}
	finding.Uses = len(uses)

	compared := finding.Before.Events > 0
	unfamiliar, uncompared := &places{}, &places{}
	for _, e := range uses {
		_, trap := trapped[e.IP]
		place := Place{IP: e.IP, Account: e.Account, Trap: trap}
		ours := own(e.IP, opts.Own)
		if compared {
			place.NewIP = e.IP != "" && !addresses[e.IP] && !ours
			place.NewAccount = e.Account != "" && !accounts[fold(e.Account)]
		}
		switch {
		case place.Trap || place.NewIP || place.NewAccount:
			unfamiliar.add(place, e, opts.Since)
		case ours || (compared && e.IP != ""):
			finding.AsBefore++
		default:
			// Nothing earlier to compare with, or no address to compare.
			uncompared.add(place, e, opts.Since)
		}
	}
	finding.Unfamiliar, finding.Uncompared = unfamiliar.list, uncompared.list

	through := 0
	for _, place := range finding.Unfamiliar {
		through += place.Through()
	}
	switch {
	case through > 0:
		finding.State = Unfamiliar
	case len(finding.Unfamiliar) > 0:
		finding.State = Tried
	case len(finding.Uncompared) > 0 && !compared:
		finding.State, finding.Why = Unknown, NoBefore
	case len(finding.Uncompared) > 0:
		finding.State, finding.Why = Unknown, NoAddresses
	case finding.AsBefore > 0:
		finding.State = Familiar
	default:
		finding.State = NotUsed
	}
	return finding
}

// Did reports whether an event is a use of the key. An event that names
// a key is a use of that key and of no other, whoever the account is; an
// event that names none is found by its account.
func (k Key) Did(e activity.Event) bool {
	switch {
	case e.Source != k.Source:
		return false
	case e.KeyID != "":
		return k.KeyID != "" && sameKey(k.KeyID, e.KeyID)
	}
	return k.Account != "" && fold(k.Account) == fold(e.Account)
}

// fold puts an account in the form it is compared in. GitHub logins and
// email addresses are the same in capitals and small letters.
func fold(account string) string { return strings.ToLower(strings.TrimSpace(account)) }

// sameKey reports whether two key names name one key. The SHA-256 of a
// token is written in hexadecimal by one log and in base64 by another,
// with or without the = at the end.
func sameKey(a, b string) bool { return a == b || (digest(a) != "" && digest(a) == digest(b)) }

// digest returns the SHA-256 in a key name in hexadecimal, or "".
func digest(name string) string {
	sum, ok := strings.CutPrefix(name, "sha256:")
	if !ok {
		return ""
	}
	if len(sum) == 64 {
		return sum
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(sum, "="))
	if err != nil || len(raw) != 32 {
		return ""
	}
	return hex.EncodeToString(raw)
}

// own reports whether an address is one the team says is its own.
func own(ip string, ranges []netip.Prefix) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, r := range ranges {
		if r.Contains(addr) {
			return true
		}
	}
	return false
}

// places gathers events by the address and account they came from, in the
// order each place first shows.
type places struct {
	list  []Place
	index map[[2]string]int
	named map[named]bool
}

// named is one action, resource or program that a place already lists.
type named struct {
	place int
	kind  byte
	text  string
}

func (ps *places) add(place Place, e activity.Event, since time.Time) {
	at := [2]string{place.IP, fold(place.Account)}
	i, ok := ps.index[at]
	if !ok {
		if ps.index == nil {
			ps.index, ps.named = map[[2]string]int{}, map[named]bool{}
		}
		i = len(ps.list)
		ps.index[at] = i
		ps.list = append(ps.list, place)
	}
	p := &ps.list[i]
	p.Span.add(e.At)
	if e.Refused {
		p.Refused++
	}
	if e.At.Before(since) {
		p.Early++
	}
	ps.once(i, 'a', &p.Actions, e.Action)
	ps.once(i, 'r', &p.Resources, e.Resource)
	ps.once(i, 'p', &p.Agents, e.Agent)
}

// once adds a text to a list of a place that does not hold it yet.
func (ps *places) once(place int, kind byte, list *[]string, text string) {
	key := named{place, kind, text}
	if text == "" || ps.named[key] {
		return
	}
	ps.named[key] = true
	*list = append(*list, text)
}
