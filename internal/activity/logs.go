package activity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Batch is what one exported log gave.
type Batch struct {
	Events []Event
	// Entries is how many entries the log holds.
	Entries int
	// Starts is how many entries only say that an operation was begun
	// and gave no event of their own, because the log also holds the
	// entry that says how the operation ended. Only Azure writes an
	// operation in more than one entry.
	Starts int
	// Unread are the entries that could not be turned into an event. A
	// check that reads a log must say so: an entry that was not read may
	// be the one that mattered.
	Unread []Unread
}

// Unread is an entry of a log that gave no event.
type Unread struct {
	// Entry is its place in the log, counting from 1.
	Entry int
	// Why never repeats what the entry holds.
	Why string
	// At is when the entry says it happened, when it says so in a form
	// the tool can read: an entry that could not be read and whose time
	// is known can only hide something that was done at that time.
	At time.Time
	// NotAudit is set for an entry that is not part of an audit log at
	// all, such as a line of a program's own log in the same file. It
	// was not something done with an account or a key, and hides nothing.
	NotAudit bool
}

// notAudit is why an entry of another log gives no event.
const notAudit = "is not an entry of an audit log"

// From reads an exported log of one of the sources that keep one: GitHub,
// AWS, GCP or Azure.
func From(source string, r io.Reader) (Batch, error) {
	switch source {
	case GitHub:
		return FromGitHub(r)
	case AWS:
		return FromAWS(r)
	case GCP:
		return FromGCP(r)
	case Azure:
		return FromAzure(r)
	}
	return Batch{}, fmt.Errorf("no log of the source %q can be read: the sources with a log are %s", clean(source), strings.Join([]string{GitHub, AWS, GCP, Azure}, ", "))
}

// read goes through the entries of a log and hands each to one, which
// returns the event of the entry or why it has none. A log is written in
// one of three ways, and read takes all three: a list of entries, an
// object that holds the list under one of the names in lists, or entries
// one after another, one a line.
func read(r io.Reader, source string, lists []string, one func(raw json.RawMessage) (Event, string)) (Batch, error) {
	var batch Batch
	take := func(raw json.RawMessage) {
		batch.Entries++
		event, why := Event{}, "is not an entry with fields"
		if raw = bytes.TrimSpace(raw); len(raw) > 0 && raw[0] == '{' {
			event, why = one(raw)
		}
		if why == "" {
			event.Source = source
			event = event.tidy()
			switch {
			case event.At.IsZero():
				why = "has no time the tool can read"
			case event.Action == "":
				why = "does not say what was done"
			}
		}
		if why != "" {
			batch.Unread = append(batch.Unread, Unread{Entry: batch.Entries, Why: why, At: event.At, NotAudit: why == notAudit})
			return
		}
		batch.Events = append(batch.Events, event)
	}

	dec := json.NewDecoder(r)
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); errors.Is(err, io.EOF) {
			return batch, nil
		} else if err != nil {
			return Batch{}, fmt.Errorf("the log is not JSON the tool can read: %w", quiet(err))
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) > 0 && raw[0] == '[' {
			var list []json.RawMessage
			if err := json.Unmarshal(raw, &list); err != nil {
				return Batch{}, fmt.Errorf("the log is not JSON the tool can read: %w", quiet(err))
			}
			for _, entry := range list {
				take(entry)
			}
			continue
		}
		if list, ok := held(raw, lists); ok {
			for _, entry := range list {
				take(entry)
			}
			continue
		}
		take(raw)
	}
}

// held returns the list of entries an object holds under one of the names.
func held(raw json.RawMessage, names []string) ([]json.RawMessage, bool) {
	if len(names) == 0 || len(raw) == 0 || raw[0] != '{' {
		return nil, false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil, false
	}
	for _, name := range names {
		var list []json.RawMessage
		if inner, ok := object[name]; ok && json.Unmarshal(inner, &list) == nil {
			return list, true
		}
	}
	return nil, false
}

// fields reads the named fields of an entry into the struct for its
// source. A field of another kind than expected is left empty and the
// rest is read.
func fields(raw json.RawMessage, into any) bool {
	err := json.Unmarshal(raw, into)
	var kind *json.UnmarshalTypeError
	return err == nil || errors.As(err, &kind)
}

// text is a field of a log that holds a text. Logs are loose about it: a
// time is a number in one and a text in another, a name is sometimes a
// list of one, and Azure wraps some texts in an object with a "value".
// text takes each of these, and stays empty for anything else.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	switch b[0] {
	case '"':
		var s string
		if json.Unmarshal(b, &s) == nil {
			*t = text(s)
		}
	case '[':
		var list []text
		if json.Unmarshal(b, &list) == nil && len(list) > 0 {
			*t = list[0]
		}
	case '{':
		var wrapped struct {
			Value text `json:"value"`
		}
		if json.Unmarshal(b, &wrapped) == nil {
			*t = wrapped.Value
		}
	case 't', 'f', 'n':
		// true, false and null are no text.
	default:
		*t = text(b)
	}
	return nil
}

// first returns the first of the texts that is not empty.
func first(texts ...text) string {
	for _, t := range texts {
		if s := strings.TrimSpace(string(t)); s != "" {
			return s
		}
	}
	return ""
}

// when reads the time of an entry: a date and time as text, or the
// seconds or thousandths of a second since 1970 as a number.
func when(texts ...text) time.Time {
	for _, t := range texts {
		s := strings.TrimSpace(string(t))
		if s == "" {
			continue
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			switch {
			case n <= 0 || n > 1e14:
				continue
			case n < 1e11:
				return time.UnixMilli(int64(n * 1000)).UTC()
			}
			return time.UnixMilli(int64(n)).UTC()
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999"} {
			if at, err := time.Parse(layout, s); err == nil {
				return at.UTC()
			}
		}
	}
	return time.Time{}
}
