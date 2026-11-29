// Package timeline puts what stands out in a record of activity (see
// package activity) in the order it happened: the actions, after an
// incident began, by an account or from an address that the logs do not
// show before it, and whatever was done from an address that used a trap
// key.
//
// It goes by what an event says about the action and by nothing else: the
// time, the log it is from, what was done, by which account, from which
// address, to what, and whether it was refused. It does not read which
// key an action was done with, the program that did it or the log's name
// for the entry, and it is not told which keys were exposed. Where the
// record says that an action was done to a secret or a key, the timeline
// keeps where that secret or key is and leaves its name out. So a
// timeline can be shown to people who should not learn the names of the
// team's secrets, and nothing in it helps to find a key.
//
// Like the key-use check, it says that nothing stands out only when the
// logs that were read cover the whole time from the start of the incident
// to its end. It asks no service for anything.
package timeline

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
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
}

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
	// Sources are the logs the record was read from, in the order of
	// activity.Sources.
	Sources []Source `json:"sources"`
}

// seen is all that the timeline takes from an event.
type seen struct {
	at       time.Time
	source   string
	action   string
	account  string
	ip       string
	resource string
	leftOut  bool
	refused  bool
}

// take reads the seven things an event says about an action, and nothing
// else of it. Each text is cleaned as the record cleans its texts, since
// the events may not come from a record.
func take(e activity.Event) (seen, error) {
	s := seen{at: e.At.UTC(), source: e.Source, action: noKeyNames(activity.Clean(e.Action)), account: noKeyNames(activity.Clean(e.Account)), refused: e.Refused}
	switch {
	case s.at.IsZero():
		return s, errors.New("it has no time")
	case !known(s.source):
		return s, fmt.Errorf("its source is not one of %s", strings.Join(activity.Sources, ", "))
	case s.action == "":
		return s, errors.New("it has no action")
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(e.IP)); err == nil {
		s.ip = addr.Unmap().WithZone("").String()
	}
	s.resource, s.leftOut = Where(activity.Clean(e.Resource))
	return s, nil
}

func known(source string) bool {
	for _, s := range activity.Sources {
		if s == source {
			return true
		}
	}
	return false
}

// naming are the words after which a resource gives the name of a secret
// or a key: "secret prod/payments-db", ".../secrets/db-password",
// "...:key/1234abcd", ".../accessKeys/...". A word that ends in one of
// them counts too, so that "accessKeys" and "deploy-token" are caught;
// that also takes "monkey" for a key, and the name after it is left out
// without need. Parameters are here because that is where AWS keeps
// secrets that are not in its secrets manager.
var naming = []string{"secret", "key", "token", "password", "passwd", "passphrase", "credential", "parameter"}

// keyName is the ID of an AWS access key or the SHA-256 of a token: the
// names the record gives a key, in a text that is not a key_id.
var keyName = regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{12,}|sha256:[A-Za-z0-9+/=]{43,}`)

// noKeyNames takes the name of a key out of a text that is kept whole.
func noKeyNames(s string) string { return keyName.ReplaceAllString(s, "[removed]") }

// Where returns what a resource says about the place of a thing, without
// the name of a secret or a key: the text up to the first word that says
// a secret or a key is named next. leftOut reports whether something was
// left out. "acme/checkout-api, secret DEPLOY_WEBHOOK_URL" gives
// "acme/checkout-api", and "secret prod/payments-db" gives "".
func Where(resource string) (where string, leftOut bool) {
	cut := len(resource)
	if at := keyName.FindStringIndex(resource); at != nil {
		cut = at[0]
	}
	// The parts of a resource are what stands between the signs that
	// ARNs, paths and the record's own words are put together with.
	start := 0
	for i := 0; i <= len(resource) && start < cut; i++ {
		if i < len(resource) && !strings.ContainsRune("/:, ", rune(resource[i])) {
			continue
		}
		if names(resource[start:i]) {
			cut = start
		}
		start = i + 1
	}
	if cut == len(resource) {
		return resource, false
	}
	return strings.TrimRight(resource[:cut], "/:, "), true
}

// names reports whether a part of a resource says that the name of a
// secret or a key follows.
func names(part string) bool {
	for _, word := range strings.FieldsFunc(strings.ToLower(part), func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
		for _, n := range naming {
			if strings.HasSuffix(word, n) || strings.HasSuffix(word, n+"s") {
				return true
			}
		}
	}
	return false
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
}

func (u *usual) add(e seen) {
	if u.from == nil {
		u.from, u.addresses, u.quiet = map[string]map[string]bool{}, map[string]bool{}, map[[2]string]bool{}
	}
	u.Span.add(e.at)
	id := who(e.source, e.account)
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
	if err := opts.Valid(); err != nil {
		return Report{}, err
	}
	all := make([]seen, 0, len(events))
	for i, e := range events {
		s, err := take(e)
		if err != nil {
			return Report{}, fmt.Errorf("event %d cannot be put in a timeline: %w", i+1, err)
		}
		all = append(all, s)
	}
	sort.SliceStable(all, func(i, j int) bool { return earlier(all[i], all[j]) })

	since := opts.Since.UTC()
	report := Report{Since: since, Until: opts.Until.UTC(), Lines: []Line{}}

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

	before := map[string]*usual{}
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

	for _, e := range all {
		line := Line{At: e.at, Source: e.source, Action: e.action, Account: e.account, IP: e.ip,
			Resource: e.resource, NameLeftOut: e.leftOut, Refused: e.refused, Early: e.at.Before(since)}
		if e.source == activity.Trap {
			if e.trapUse() {
				line.Why = []Reason{TrapKey}
				report.Lines = append(report.Lines, line)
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
			report.Lines = append(report.Lines, line)
		case ours || (compared && e.ip != ""):
			source.AsBefore++
		case !compared:
			source.NotCompared++
		case usual.quiet[[2]string{id, e.action}]:
			source.AsBefore++
			source.ByAccountOnly++
		default:
			source.NotCompared++
			line.Why = []Reason{NoAddress}
			report.Lines = append(report.Lines, line)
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
	return report, nil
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
