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
}

// MayHaveSpread reports whether the action may have carried an attack
// further, if it was a thief's: it was not refused.
func (u Unlisted) MayHaveSpread() bool { return !u.Refused }

// apart takes an action that was judged and is not listed: it is kept
// when it is of a kind that carries an attack further, and dropped as
// before when it is of none.
func apart(line Line, why Passed) (Unlisted, bool) {
	if line.Spread == "" {
		return Unlisted{}, false
	}
	return Unlisted{At: line.At, Source: line.Source, Action: line.Action, Account: line.Account, IP: line.IP,
		Resource: line.Resource, NameLeftOut: line.NameLeftOut, Refused: line.Refused, Spread: line.Spread, NotListed: why}, true
}
