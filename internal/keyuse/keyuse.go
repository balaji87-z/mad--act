// Package keyuse tells whether a key that an attack exposed was used by
// someone else afterwards. It reads a record of activity (see package
// activity) and compares what each exposed key did after the incident
// began with what it did before: a use from an address or by an account
// that the key was never used from before is flagged.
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
	// Own are addresses the team says are its own, such as its office
	// and the machines that run its builds. A use from one of them is as
	// usual, also when the logs show none before the incident.
	Own []netip.Prefix
	// Unread says, for a source, how many entries of its log gave no
	// event (activity.Batch.Unread). It is passed on to the findings: an
	// entry that was not read may be the one that mattered.
	Unread map[string]int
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
	// Unknown: the record cannot say. No log of the key's source covers
	// the time after the incident began; or the key was used and there
	// is nothing earlier to compare with; or the log gives no address.
	Unknown
	// Familiar: the key was used, and only as before.
	Familiar
	// NotUsed: the logs cover the time and show no use of the key.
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
	// Unread is how many entries of the log of the key's source gave no
	// event.
	Unread int `json:"log_entries_not_read,omitempty"`
}

// Report is what a record says about the exposed keys.
type Report struct {
	Since time.Time `json:"since"`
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
	NoLog       = "the record holds nothing from this source at or after the time the incident began: a log that covers that time was not read"
	NoBefore    = "the record shows no use of this key before the incident began, so there is nothing to compare its later uses with: read logs that start earlier"
	NoAddresses = "the log gives no address for some uses of this key, and the account is one it was used by before: they cannot be told from its usual use"
)

var label = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_. /-]{0,99}$`)

// check reports why a key cannot be looked for, or nil. It never repeats
// a text it refuses: what was given as the name of a key may be the key.
func (k Key) check() error {
	switch {
	case !label.MatchString(k.Name) || activity.Clean(k.Name) != k.Name:
		return errors.New("its name is not a plain name of at most 100 letters, digits, spaces and . _ / -, or is shaped like a secret")
	case k.Source == activity.Trap:
		return fmt.Errorf("%s: a trap key is not an exposed key; its use is in the record already", k.Name)
	case !known(k.Source):
		return fmt.Errorf("%s: its source is not one of %s", k.Name, strings.Join(sources(), ", "))
	case k.KeyID == "" && k.Account == "":
		return fmt.Errorf("%s: it has neither a key_id nor an account to find it by", k.Name)
	case k.KeyID != "" && activity.KeyName(k.KeyID) != k.KeyID:
		return fmt.Errorf("%s: its key_id is not the name of a key in a form the record knows: the ID of an AWS access key, the name of a Google service account key, or sha256: and the SHA-256 of a token. The key itself must not be given", k.Name)
	case activity.Clean(k.Account) != k.Account:
		return fmt.Errorf("%s: its account is not plain text, or holds something shaped like a secret", k.Name)
	}
	return nil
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

// Check compares, for each exposed key, its uses after the incident began
// with its uses before. The events are a record of activity, in any order;
// they are not changed.
func Check(events []activity.Event, keys []Key, opts Options) (Report, error) {
	if opts.Since.IsZero() {
		return Report{}, errors.New("no time was given for when the incident began")
	}
	for i, key := range keys {
		if err := key.check(); err != nil {
			return Report{}, fmt.Errorf("exposed key %d cannot be looked for: %w", i+1, err)
		}
	}
	events = append([]activity.Event(nil), events...)
	activity.Sort(events)

	report := Report{Since: opts.Since.UTC(), Read: map[string]Span{}}
	// covered are the sources with an event at or after the incident
	// began: only for those can the record say that a key was not used.
	covered := map[string]bool{}
	// trapped are the addresses that used a trap key, with the first
	// time each did.
	trapped := map[string]time.Time{}
	for _, e := range events {
		span := report.Read[e.Source]
		span.add(e.At)
		report.Read[e.Source] = span
		switch {
		case e.Source == activity.Trap:
			if _, already := trapped[e.IP]; e.Action == activity.TrapKeyUsed && e.IP != "" && !already {
				trapped[e.IP] = e.At
			}
		case !e.At.Before(opts.Since):
			covered[e.Source] = true
		}
	}

	for _, key := range keys {
		finding := judge(key, events, opts, trapped)
		finding.Unread = opts.Unread[key.Source]
		if finding.Uses == 0 && !covered[key.Source] {
			finding.State, finding.Why = Unknown, NoLog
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

// judge compares the uses of one key. The events are in the order they
// happened.
func judge(key Key, events []activity.Event, opts Options, trapped map[string]time.Time) Finding {
	finding := Finding{Key: key}
	var uses []activity.Event
	addresses, accounts := map[string]bool{}, map[string]bool{}
	for _, e := range events {
		if !key.did(e) {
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

// did reports whether an event is a use of the key. An event that names
// a key is a use of that key and of no other, whoever the account is; an
// event that names none is found by its account.
func (k Key) did(e activity.Event) bool {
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
