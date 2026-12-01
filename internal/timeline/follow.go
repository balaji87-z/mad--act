package timeline

import (
	"regexp"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
)

// Trail is what a record shows of an account after an action added it or
// made a key for it.
type Trail string

const (
	// Acted: the record shows actions by the account from then on.
	Acted Trail = "acted afterwards"
	// Silent: the record shows nothing done by the account from then on.
	// That is said of the logs that were read, as far as they go.
	Silent Trail = "nothing afterwards in the record"
	// Unnamed: the log does not name the account, in a form the timeline
	// can compare with who acted later, so nothing can be followed.
	Unnamed Trail = "account not named"
)

// Making is an action that added a member or made a key: a line of the
// timeline or an action that is kept apart from it (see Unlisted), that
// went through. It holds what a line holds of the action.
type Making struct {
	At          time.Time `json:"at"`
	Action      string    `json:"action"`
	Account     string    `json:"account"`
	IP          string    `json:"ip"`
	Resource    string    `json:"resource"`
	NameLeftOut bool      `json:"secret_or_key_name_left_out,omitempty"`
	// Spread is KeyMade or MemberAdded.
	Spread Spread `json:"could_spread"`
	// Listed says whether the action is a line of the timeline. The
	// others are kept apart from it.
	Listed bool `json:"in_timeline"`
}

// Following is an action by an account after it was added or given a
// key, kept as a line keeps an action. It is here whether it stands out
// or not.
type Following struct {
	At          time.Time `json:"at"`
	Action      string    `json:"action"`
	Account     string    `json:"account"`
	IP          string    `json:"ip"`
	Resource    string    `json:"resource"`
	NameLeftOut bool      `json:"secret_or_key_name_left_out,omitempty"`
	Refused     bool      `json:"refused,omitempty"`
	Spread      Spread    `json:"could_spread,omitempty"`
	// Listed says whether the action is a line of the timeline.
	Listed bool `json:"in_timeline"`
}

// Followed is an account that was added or given a key since the
// incident began, with what the record shows it doing from then on. A
// new key and a new member are still there when the stolen keys have
// been replaced, and what they are worth to a thief shows in what is
// done with them.
//
// It follows the account, and not the key: the timeline does not read
// which key an action was done with, and no log says in a form the
// record keeps which key was made. So for an account that was there
// before, what follows is everything it did from then on, with the new
// key or with an old one, and Before says that there was such a time.
//
// Whom an action added or made a key for is read from what the action
// was done to, where the log names an account there: GitHub names the
// person, AWS the user or the role, Google Cloud the service account
// when it gives its address. Where it does not, the trail is Unnamed and
// the entry stands for that one action.
//
// Nothing is told from it: which actions are lines, what is said of a
// source and the state of the report are as they are without it.
type Followed struct {
	Source string `json:"source"`
	// Account is the account as the log of the first making action names
	// it, kept as a line keeps an account. Empty when the trail is
	// Unnamed.
	Account string `json:"account"`
	// By are the actions that added the account or made a key for it,
	// the earliest first. There is at least one.
	By []Making `json:"made_by"`
	// Before is how many actions the record shows by the account before
	// the first of By: none for an account that is new to the record.
	Before int   `json:"actions_before"`
	Trail  Trail `json:"afterwards"`
	// Actions are what the account did from the first of By on, the
	// earliest first, refused or not.
	Actions []Following `json:"actions"`
}

// makes reports whether an action of a kind leaves behind something that
// can act: a key or a member.
func makes(kind Spread) bool { return kind == KeyMade || kind == MemberAdded }

// party is an account in the form two mentions of it are compared in:
// the one a log gives as who acted, and the one an action names as what
// it was done to. The zero party is no account.
type party struct {
	// kind tells a user of AWS from a role. It is empty elsewhere.
	kind string
	// name is in small letters: logins, the names AWS gives and email
	// addresses are the same in capitals and small letters.
	name string
	// home is the AWS account the user or the role is in, or "" when the
	// text does not say.
	home string
}

// same reports whether two mentions are of one account. Roles of one
// name in two AWS accounts are two roles.
func (p party) same(q party) bool {
	return p.name != "" && p.kind == q.kind && p.name == q.name && (p.home == "" || q.home == "" || p.home == q.home)
}

// The forms an account is named in. A name of AWS is in the letters,
// digits and signs that IAM allows, and a path may stand before it.
var (
	githubUser = regexp.MustCompile(`(?:^|, )user ([A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?(?:\[bot\])?)$`)
	iamWord    = regexp.MustCompile(`^(user|role) ([A-Za-z0-9+=,.@_-]{1,128})$`)
	iamARN     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):(user|role)/(?:[!-~]*/)?([A-Za-z0-9+=,.@_-]{1,128})$`)
	stsARN     = regexp.MustCompile(`^arn:aws[a-z-]*:sts::([0-9]{12}):assumed-role/([A-Za-z0-9+=,.@_-]{1,128})/[!-~]+$`)
	anyARN     = regexp.MustCompile(`^arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:([0-9]{12}):`)
	gcpAccount = regexp.MustCompile(`(?:^|/)serviceAccounts/([^/\s@]+@[^/\s@]+)(?:/|$)`)
)

// acting returns the account that an event gives as who acted. The
// session a role of AWS was taken on for is no part of it, as in who.
func acting(source, account string) party {
	account = strings.ToLower(strings.TrimSpace(account))
	switch source {
	case activity.GitHub:
		return party{name: account}
	case activity.AWS:
		if m := iamARN.FindStringSubmatch(account); m != nil && m[2] == "user" {
			return party{kind: "user", name: m[3], home: m[1]}
		}
		if m := stsARN.FindStringSubmatch(account); m != nil {
			return party{kind: "role", name: m[2], home: m[1]}
		}
	case activity.GCP:
		if strings.Contains(account, "@") {
			return party{name: account}
		}
	}
	return party{}
}

// newcomer returns the account that an action added or made a key for,
// read from what the action was done to, and how the log writes it. by
// is who did the action: the user or the role it made is in the same AWS
// account. The second result is what a line would keep of the name; a
// name that has the form of a key's name is no name of an account, and
// gives no party.
//
// The activity log of Azure names what was made by a path, and whoever
// acts later by an ID that is not in it: nothing of Azure is followed.
func newcomer(source, resource, by string) (party, string) {
	resource = strings.TrimSpace(resource)
	var who party
	var shown string
	switch source {
	case activity.GitHub:
		if m := githubUser.FindStringSubmatch(resource); m != nil {
			who, shown = party{name: strings.ToLower(m[1])}, m[1]
		}
	case activity.AWS:
		small := strings.ToLower(resource)
		if m := iamARN.FindStringSubmatch(small); m != nil {
			who, shown = party{kind: m[2], name: m[3], home: m[1]}, resource
		} else if m := iamWord.FindStringSubmatch(small); m != nil {
			who, shown = party{kind: m[1], name: m[2]}, resource
			if home := anyARN.FindStringSubmatch(strings.ToLower(strings.TrimSpace(by))); home != nil {
				who.home = home[1]
			}
		}
	case activity.GCP:
		if m := gcpAccount.FindStringSubmatch(resource); m != nil {
			who, shown = party{name: strings.ToLower(m[1])}, m[1]
		}
	}
	if who.name == "" || NamesKey(shown) {
		return party{}, ""
	}
	return who, identity(shown)
}

// standing is where a report holds an action.
type standing byte

const (
	nowhere standing = iota
	isLine
	isApart
)

// follow finds the actions that added a member or made a key among the
// lines and the actions kept apart, and for each account they name what
// the record shows it doing from the first of them on. all are the
// actions of the record in the order they happened, and told says where
// the report holds each. events[i][j] is the place in the record of the
// event that is action j of the result's entry i.
func follow(all []seen, told []standing) (followed []Followed, events [][]int) {
	type mention struct{ source, kind, name string }
	by := map[mention][]int{}
	for i, e := range all {
		if e.self.name != "" {
			n := mention{e.source, e.self.kind, e.self.name}
			by[n] = append(by[n], i)
		}
	}

	type whom struct {
		source string
		who    party
	}
	at := map[whom]int{}
	followed = []Followed{}
	// first holds the first making action of each entry, or -1 where the
	// log names no account.
	var first []int
	for i, e := range all {
		kind := spread(e.source, e.action)
		// A refused action made nothing.
		if told[i] == nowhere || e.refused || !makes(kind) {
			continue
		}
		making := Making{At: e.at, Action: e.action, Account: e.account, IP: e.ip, Resource: e.resource,
			NameLeftOut: e.leftOut, Spread: kind, Listed: told[i] == isLine}
		if e.names.name == "" {
			followed = append(followed, Followed{Source: e.source, By: []Making{making}, Trail: Unnamed, Actions: []Following{}})
			first = append(first, -1)
			continue
		}
		n, known := at[whom{e.source, e.names}]
		if !known {
			n = len(followed)
			at[whom{e.source, e.names}] = n
			followed = append(followed, Followed{Source: e.source, Account: e.shown, Trail: Silent, Actions: []Following{}})
			first = append(first, i)
		}
		followed[n].By = append(followed[n].By, making)
	}

	events = make([][]int, len(followed))
	for n := range followed {
		events[n] = []int{}
		if first[n] < 0 {
			continue
		}
		began := all[first[n]]
		for _, i := range by[mention{began.source, began.names.kind, began.names.name}] {
			e := all[i]
			switch {
			case i == first[n] || !began.names.same(e.self):
			case e.at.Before(began.at):
				followed[n].Before++
			default:
				followed[n].Actions = append(followed[n].Actions, Following{At: e.at, Action: e.action, Account: e.account, IP: e.ip,
					Resource: e.resource, NameLeftOut: e.leftOut, Refused: e.refused, Spread: spread(e.source, e.action), Listed: told[i] == isLine})
				events[n] = append(events[n], e.event)
				followed[n].Trail = Acted
			}
		}
	}
	return followed, events
}
