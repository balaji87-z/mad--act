package timeline

import "time"

// Passed is why an action that was judged is not in the timeline.
type Passed string

const (
	// LikeBefore: it was done by an account and from an address that the
	// log shows before the incident began, or from an address the team
	// says is its own.
	LikeBefore Passed = "as before"
	// LikeBeforeByAccount: the log gives no address for it, and the same
	// account did the same without an address before the incident began.
	LikeBeforeByAccount Passed = "as before, by account only"
	// NothingEarlier: the log shows nothing done at its source before the
	// incident began, so there was nothing to compare it with.
	NothingEarlier Passed = "nothing earlier to compare with"
)

// Earlier is whether the log shows the operation of an action before the
// incident began.
type Earlier string

const (
	// DoneBefore: before the incident began, the same account did the
	// same operation, and it went through. For an action that names no
	// account: someone did.
	DoneBefore Earlier = "done before"
	// FirstTime: the log shows what was done at its source before the
	// incident began, and not this operation by this account. For an
	// action that names no account: by no one.
	FirstTime Earlier = "not done before"
	// NoEarlier: the log shows nothing done at its source before the
	// incident began, so it cannot say.
	NoEarlier Earlier = "nothing earlier to compare with"
)

// Unlisted is an action of a kind that carries an attack further (see
// Spread) and that is not a line of the timeline: it was done after the
// incident began, and does not stand out from what was done before, or
// could not be compared.
//
// A build makes a release and pushes code every day, so most of these
// are what they look like. Malware that works from a build machine acts
// by the build's account and from the build's address too, and what it
// makes this way is still there when the stolen keys have been replaced.
// The timeline cannot tell the two apart, and says so by keeping these
// actions apart: they are not said to be suspicious, are no part of the
// state of a source or of the report, and change nothing about which
// actions are lines.
//
// "As before" is said of the account and the address, and a build's
// account does many things from the build's address. So each of these
// actions also says whether its account did the same operation before
// the incident began (see Earlier): a build that pushes code every day
// and made its first key after the incident is not doing what it did
// before. That too is said of these actions alone, and decides nothing.
//
// It holds what a line holds of an action, kept as a line keeps it.
type Unlisted struct {
	At          time.Time `json:"at"`
	Source      string    `json:"source"`
	Action      string    `json:"action"`
	Account     string    `json:"account"`
	IP          string    `json:"ip"`
	Resource    string    `json:"resource"`
	NameLeftOut bool      `json:"secret_or_key_name_left_out,omitempty"`
	Refused     bool      `json:"refused,omitempty"`
	// Spread is the kind of the action. It is never empty.
	Spread Spread `json:"could_spread"`
	// NotListed is why the action is not a line of the timeline.
	NotListed Passed `json:"not_listed"`
	// Operation is whether the log shows the same operation by the same
	// account before the incident began. It is never empty.
	Operation Earlier `json:"operation_before_the_incident"`
}

// FirstOfItsAccount reports whether the log shows what was done before
// the incident began, and not this operation by this account.
func (u Unlisted) FirstOfItsAccount() bool { return u.Operation == FirstTime }

// MayHaveSpread reports whether the action may have carried an attack
// further, if it was a thief's: it was not refused.
func (u Unlisted) MayHaveSpread() bool { return !u.Refused }

// apart takes an action that was judged and is not listed: it is kept
// when it is of a kind that carries an attack further, and dropped as
// before when it is of none.
func apart(line Line, why Passed, operation Earlier) (Unlisted, bool) {
	if line.Spread == "" {
		return Unlisted{}, false
	}
	return Unlisted{At: line.At, Source: line.Source, Action: line.Action, Account: line.Account, IP: line.IP,
		Resource: line.Resource, NameLeftOut: line.NameLeftOut, Refused: line.Refused, Spread: line.Spread, NotListed: why, Operation: operation}, true
}
