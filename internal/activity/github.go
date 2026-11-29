package activity

import (
	"encoding/json"
	"io"
)

// githubEntry holds the fields that are read from an entry of GitHub's
// audit log. Nothing else of the entry is kept: an entry about a webhook,
// for one, carries the webhook's address, which can be a password.
type githubEntry struct {
	Timestamp  text `json:"@timestamp"`
	Created    text `json:"created_at"`
	Action     text `json:"action"`
	Actor      text `json:"actor"`
	ActorIP    text `json:"actor_ip"`
	User       text `json:"user"`
	Repo       text `json:"repo"`
	Repository text `json:"repository"`
	Team       text `json:"team"`
	Org        text `json:"org"`
	Business   text `json:"business"`
	Document   text `json:"_document_id"`
	Agent      text `json:"user_agent"`
	// HashedToken is the SHA-256 of the token an action was done with.
	// GitHub puts it in the log so that the actions of one token can be
	// found; the token is not in the log.
	HashedToken text `json:"hashed_token"`
}

// FromGitHub reads the audit log of a GitHub organisation or enterprise,
// as its page exports it or as its API returns it, with or without the
// Git events. GitHub gives the address of an action only where the
// organisation has switched that on.
func FromGitHub(r io.Reader) (Batch, error) {
	return read(r, GitHub, nil, func(raw json.RawMessage) (Event, string) {
		var in githubEntry
		if !fields(raw, &in) {
			return Event{}, "is not an entry with fields"
		}
		actor := first(in.Actor)
		user := first(in.User)
		event := Event{
			At:      when(in.Timestamp, in.Created),
			Action:  first(in.Action),
			Account: first(in.Actor, in.User),
			IP:      first(in.ActorIP),
			ID:      first(in.Document),
			KeyID:   hashed(first(in.HashedToken)),
			Agent:   first(in.Agent),
		}
		switch org := first(in.Org, in.Business); {
		case first(in.Repo, in.Repository) != "":
			event.Resource = first(in.Repo, in.Repository)
		case first(in.Team) != "":
			event.Resource = "team " + first(in.Team)
		case org != "" && user != "" && user != actor:
			// An action on a person, such as adding a member.
			event.Resource = org + ", user " + user
		case org != "":
			event.Resource = org
		case user != "" && user != actor:
			event.Resource = "user " + user
		}
		return event, ""
	})
}
