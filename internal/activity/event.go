// Package activity holds one common record of what was done with an
// account or a key: who did what, when, from where and to what. The audit
// logs of GitHub and of the clouds each say this in their own words; an
// Event says it in one form, so that one check can read them all.
//
// The record never holds a secret or an access token. The entries of a log
// are not copied: a reader takes the few fields named in its file, each of
// which the log uses for a name, a time or an address, and everything else
// in the entry is left behind. What it takes is then passed through scrub,
// which removes what is shaped like a secret all the same. A key is known
// by its name only: the ID a cloud gives it, or the SHA-256 of a token.
//
// Nothing here asks a service for anything. The readers take a log that
// somebody exported to a file.
package activity

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// The sources an event can come from.
const (
	GitHub = "github"
	AWS    = "aws"
	GCP    = "gcp"
	Azure  = "azure"
	// Trap is the record of a trap-key listener.
	Trap = "trap"
)

// Sources lists the sources, in the order they are named to people.
var Sources = []string{GitHub, AWS, GCP, Azure, Trap}

// Event is one thing a log says was done.
type Event struct {
	// At is when it was done, in UTC.
	At time.Time `json:"at"`
	// Source is the log it comes from: one of Sources.
	Source string `json:"source"`
	// Action is what was done, in the words of the source, such as
	// "git.push" or "sts:GetCallerIdentity", so that it can be looked up
	// there.
	Action string `json:"action"`
	// Account is who did it, as the source names them: a login, an ARN,
	// an email address. Empty when the log does not say.
	Account string `json:"account"`
	// IP is the address it was done from. Empty when the log gives none,
	// or gives the name of a service in its place.
	IP string `json:"ip"`
	// Resource is what it was done to: a repository, a bucket, a role.
	Resource string `json:"resource"`

	// ID is the source's own name for the entry, for finding the whole
	// entry there and for telling a repeated entry from a second one.
	ID string `json:"id,omitempty"`
	// KeyID names the key the action was done with, and is never the key:
	// the ID AWS gives an access key, the name Google gives a service
	// account key, or "sha256:" and the SHA-256 of a token.
	KeyID string `json:"key_id,omitempty"`
	// Agent is the program that did it, as it named itself.
	Agent string `json:"user_agent,omitempty"`
	// Refused is set when the source says the action was turned down or
	// failed. A refused action still shows that the key was tried.
	Refused bool `json:"refused,omitempty"`
}

// longest is how much of one text of an event is kept.
const longest = 300

// tidy puts an event in the form the record keeps: the time in UTC, texts
// without anything shaped like a secret, an address that is an address and
// a key name that is one. A text that cannot be kept is cut or emptied,
// never passed on.
func (e Event) tidy() Event {
	e.At = e.At.UTC()
	e.Action = clean(e.Action)
	e.Account = clean(e.Account)
	e.IP = address(e.IP)
	e.Resource = clean(e.Resource)
	e.ID = cleanName(e.ID)
	e.KeyID = keyName(e.KeyID)
	e.Agent = clean(e.Agent)
	return e
}

// clean removes from a text what is shaped like a secret, keeps its
// printable ASCII, and cuts it to the length the record keeps. The record
// is printed on terminals, and a log holds texts that strangers sent.
func clean(s string) string { return cleaned(s, scrub) }

// cleanName is clean for the name of an entry: see scrubName.
func cleanName(s string) string { return cleaned(s, scrubName) }

func cleaned(s string, scrub func(string) string) string {
	// Cutting a text can leave an end that reads differently from the
	// whole, so the steps are repeated until they change nothing. Each
	// round shortens the text or leaves it, so few rounds are needed.
	for round := 0; round < 8; round++ {
		was := s
		s = scrub(s)
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if c := s[i]; c >= 0x20 && c < 0x7f {
				b.WriteByte(c)
			} else {
				b.WriteByte('?')
			}
		}
		s = strings.TrimSpace(b.String())
		if len(s) > longest {
			s = strings.TrimSpace(s[:longest-3]) + "..."
		}
		if s == was {
			return s
		}
	}
	// A text that does not settle is not one to keep.
	return ""
}

// address returns an IP address in its usual form, or "" for a text that
// is not one. Logs put the name of a service or a word such as "private"
// where an address belongs.
func address(s string) string {
	s = strings.TrimSpace(s)
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().WithZone("").String()
	}
	if at, err := netip.ParseAddrPort(s); err == nil {
		return at.Addr().Unmap().WithZone("").String()
	}
	return ""
}

// Check reports why an event cannot be part of a record, or nil. It never
// repeats the text it refuses.
func (e Event) Check() error {
	switch {
	case e.At.IsZero():
		return errors.New("it has no time")
	case !known(e.Source):
		return fmt.Errorf("its source is not one of %s", strings.Join(Sources, ", "))
	case e.Action == "":
		return errors.New("it has no action")
	}
	tidy := e.tidy()
	switch {
	case e.IP != tidy.IP:
		return errors.New("its ip is not an IP address in its usual form")
	case e.KeyID != tidy.KeyID:
		return errors.New("its key_id is not the name of a key in a form the record knows: the ID of an AWS access key, the name of a Google service account key, or sha256: and the SHA-256 of a token. A key itself is never kept")
	}
	for _, text := range []struct {
		name, is, kept string
		scrub          func(string) string
	}{
		{"action", e.Action, tidy.Action, scrub},
		{"account", e.Account, tidy.Account, scrub},
		{"resource", e.Resource, tidy.Resource, scrub},
		{"id", e.ID, tidy.ID, scrubName},
		{"user_agent", e.Agent, tidy.Agent, scrub},
	} {
		switch {
		case text.is == text.kept:
		case text.scrub(text.is) != text.is:
			return fmt.Errorf("its %s holds something shaped like a secret or an access token", text.name)
		default:
			return fmt.Errorf("its %s is not plain text of at most %d characters", text.name, longest)
		}
	}
	return nil
}

func known(source string) bool {
	for _, s := range Sources {
		if s == source {
			return true
		}
	}
	return false
}

// Write writes a record, one event a line. An event that cannot be part
// of a record stops the writing: a record with a secret in it is worse
// than no record.
func Write(w io.Writer, events []Event) error {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	for i, e := range events {
		if err := e.Check(); err != nil {
			return fmt.Errorf("event %d cannot be written down: %w", i+1, err)
		}
		e.At = e.At.UTC()
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	_, err := w.Write(out.Bytes())
	return err
}

// Read reads a record, one event a line. A line that is not an event of a
// record, or that holds more than an event does, is an error: a record
// that cannot be trusted must not read as "nothing was done".
func Read(r io.Reader) ([]Event, error) {
	var events []Event
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; lines.Scan(); n++ {
		text := bytes.TrimSpace(lines.Bytes())
		if len(text) == 0 {
			continue
		}
		var e Event
		dec := json.NewDecoder(bytes.NewReader(text))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("line %d is not an event of an activity record: %w", n, quiet(err))
		}
		if dec.More() {
			return nil, fmt.Errorf("line %d is not an event of an activity record: it holds more than one", n)
		}
		if err := e.Check(); err != nil {
			return nil, fmt.Errorf("line %d is not an event of an activity record: %w", n, err)
		}
		e.At = e.At.UTC()
		events = append(events, e)
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

// quiet turns a mistake found while reading JSON into one that says where
// and what kind, and holds nothing of what was read.
func quiet(err error) error {
	var syntax *json.SyntaxError
	var kind *json.UnmarshalTypeError
	var moment *time.ParseError
	switch {
	case errors.As(err, &moment):
		return errors.New("its time is not a time")
	case errors.As(err, &syntax):
		return fmt.Errorf("it is not JSON (at character %d)", syntax.Offset)
	case errors.As(err, &kind):
		return fmt.Errorf("%q is not the kind of value an event has there", kind.Field)
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return errors.New("it breaks off")
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return errors.New("it has a field an event does not have")
	}
	return errors.New("it is not JSON the tool can read")
}

// Sort puts events in the order they happened. Events of one moment keep
// one order whatever order they came in.
func Sort(events []Event) {
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i], events[j]
		switch {
		case !a.At.Equal(b.At):
			return a.At.Before(b.At)
		case a.Source != b.Source:
			return a.Source < b.Source
		case a.ID != b.ID:
			return a.ID < b.ID
		}
		return a.Action < b.Action
	})
}

// Unique drops the events that are there twice, which happens when two
// exports of one log overlap. Two events of one source with the same ID
// are one event; without an ID, two events are one when nothing in them
// differs. An ID that something was removed from no longer tells two
// entries apart, and counts as none.
func Unique(events []Event) []Event {
	seen := map[Event]bool{}
	var out []Event
	for _, e := range events {
		key := e
		key.At = e.At.UTC().Round(0)
		if e.ID != "" && !strings.Contains(e.ID, removed) {
			key = Event{Source: e.Source, ID: e.ID}
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}
