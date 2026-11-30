package keyuse

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// mostKeys is the most of a list of exposed keys that is read.
const mostKeys = 1 << 20

// ReadKeys reads a list of exposed keys that somebody wrote to a file:
// JSON, a list with one entry for each key, such as
//
//	[{"name": "AWS_DEPLOY_KEY", "source": "aws", "key_id": "AKIAIOSFODNN7EXAMPLE"},
//	 {"name": "AZURE_CREDENTIALS", "source": "azure", "account": "3f2a1b0c-0000-4000-8000-0000000000aa"}]
//
// An entry holds what a Key holds and nothing else: the name the team
// calls the key by, the log that shows its use, and what that log names
// it by. The key itself has no place in the list. An entry with any
// other field is refused, and so is one whose key_id is not the name of
// a key, or whose name or account is shaped like a secret: what stands
// where a name belongs may be the key.
//
// A list that is refused gives no keys. The message names an entry by
// its place in the list and repeats nothing the list holds, not the
// name of a key either.
func ReadKeys(r io.Reader) ([]Key, error) {
	data, err := io.ReadAll(io.LimitReader(r, mostKeys+1))
	if err != nil {
		return nil, errors.New("the list of exposed keys could not be read to its end")
	}
	if len(data) > mostKeys {
		return nil, errors.New("the list of exposed keys is longer than 1 MB: it is a list of names, and holds no log and no key")
	}
	data = bytes.TrimSpace(data)
	const form = `it is written [{"name": ..., "source": ..., "key_id": ...}, ...], one entry for each key`
	if len(data) == 0 || data[0] != '[' {
		return nil, errors.New("the list of exposed keys is not a list: " + form)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) && syntax.Offset > 0 {
			return nil, fmt.Errorf("the list of exposed keys is not JSON (at character %d): %s", syntax.Offset, form)
		}
		return nil, errors.New("the list of exposed keys is not JSON the tool can read: " + form)
	}

	keys := make([]Key, 0, len(entries))
	for i, entry := range entries {
		var key Key
		dec := json.NewDecoder(bytes.NewReader(entry))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&key); err != nil {
			return nil, fmt.Errorf("exposed key %d of the list is not an entry for a key: %w", i+1, plain(err))
		}
		if err := key.unnamed(); err != nil {
			return nil, fmt.Errorf("exposed key %d of the list cannot be looked for: %w", i+1, err)
		}
		if why := key.unfound(); why != "" {
			return nil, fmt.Errorf("exposed key %d of the list cannot be looked for: %s", i+1, why)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// plain turns a mistake found while reading one entry into one that says
// what kind it is and holds nothing of the entry.
func plain(err error) error {
	var kind *json.UnmarshalTypeError
	switch {
	case errors.As(err, &kind) && fieldOfKey(kind.Field):
		return fmt.Errorf("its %s is not a text", kind.Field)
	case errors.As(err, &kind):
		return errors.New(`it is not written {"name": ..., "source": ..., "key_id": ...}`)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return errors.New("it has a field a key does not have. An entry has a name, a source, and a key_id or an account or both; the key itself, a password or a token is never given")
	}
	return errors.New("it is not JSON the tool can read")
}

// fieldOfKey reports whether a name is one of the fields an entry has, so
// that a message names a field of ours and never a text of the list.
func fieldOfKey(name string) bool {
	switch name {
	case "name", "source", "key_id", "account":
		return true
	}
	return false
}
