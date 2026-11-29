package activity

import (
	"encoding/json"
	"io"
	"strings"
)

// awsEntry holds the fields that are read from an entry of AWS
// CloudTrail. The answer AWS gave (responseElements) is never read: for
// some actions it holds a session token. Of what was asked for
// (requestParameters) only the names in awsNames are taken.
type awsEntry struct {
	Time     text `json:"eventTime"`
	Service  text `json:"eventSource"`
	Name     text `json:"eventName"`
	IP       text `json:"sourceIPAddress"`
	Agent    text `json:"userAgent"`
	Error    text `json:"errorCode"`
	ErrorSay text `json:"errorMessage"`
	EventID  text `json:"eventID"`
	Account  text `json:"recipientAccountId"`
	Identity struct {
		Type      text `json:"type"`
		ARN       text `json:"arn"`
		UserName  text `json:"userName"`
		Principal text `json:"principalId"`
		Account   text `json:"accountId"`
		// KeyID is the ID of the access key, which names the key. The
		// secret half of the key is not in the log.
		KeyID     text `json:"accessKeyId"`
		InvokedBy text `json:"invokedBy"`
	} `json:"userIdentity"`
	Resources []struct {
		ARN text `json:"ARN"`
	} `json:"resources"`
	Asked map[string]json.RawMessage `json:"requestParameters"`
}

// awsNames are the parts of a request that name what it was about, with
// the word each is given in the record. The first one a request has is
// taken, so the more telling names come first.
var awsNames = []struct{ field, word string }{
	{"roleArn", ""},
	{"policyArn", ""},
	{"secretId", "secret "},
	{"bucketName", "bucket "},
	{"functionName", "function "},
	{"repositoryName", "repository "},
	{"tableName", "table "},
	{"instanceId", "instance "},
	{"keyId", "key "},
	{"roleName", "role "},
	{"groupName", "group "},
	{"userName", "user "},
}

// FromAWS reads AWS CloudTrail events, as CloudTrail writes its log files
// or as "aws cloudtrail lookup-events" returns them.
func FromAWS(r io.Reader) (Batch, error) {
	return read(r, AWS, []string{"Records", "Events"}, func(raw json.RawMessage) (Event, string) {
		var in awsEntry
		if !fields(raw, &in) {
			return Event{}, "is not an entry with fields"
		}
		// "lookup-events" wraps each event: the event itself is a text
		// inside the entry, and that text is what is read.
		var wrapped struct {
			Event string `json:"CloudTrailEvent"`
		}
		if json.Unmarshal(raw, &wrapped) == nil && wrapped.Event != "" {
			in = awsEntry{}
			if !fields(json.RawMessage(wrapped.Event), &in) {
				return Event{}, "is not an entry with fields"
			}
		}
		event := Event{
			At:      when(in.Time),
			Action:  first(in.Name),
			Account: first(in.Identity.ARN, in.Identity.UserName, in.Identity.Principal),
			IP:      first(in.IP),
			ID:      first(in.EventID),
			KeyID:   first(in.Identity.KeyID),
			Agent:   first(in.Agent),
			Refused: first(in.Error, in.ErrorSay) != "",
		}
		if service := strings.TrimSuffix(first(in.Service), ".amazonaws.com"); service != "" && event.Action != "" {
			event.Action = service + ":" + event.Action
		}
		if event.Account == "" {
			switch {
			case first(in.Identity.InvokedBy) != "":
				event.Account = "AWS service " + first(in.Identity.InvokedBy)
			case first(in.Identity.Type) != "":
				event.Account = first(in.Identity.Type)
			}
		}
		event.Resource = awsResource(in)
		return event, ""
	})
}

// awsResource says what an event was about: the first resource AWS lists
// for it, else the first telling name in the request, else the account.
func awsResource(in awsEntry) string {
	for _, resource := range in.Resources {
		if arn := first(resource.ARN); arn != "" {
			return arn
		}
	}
	for _, name := range awsNames {
		var value string
		if json.Unmarshal(in.Asked[name.field], &value) != nil || strings.TrimSpace(value) == "" {
			continue
		}
		if name.field == "bucketName" {
			var object string
			if json.Unmarshal(in.Asked["key"], &object) == nil && object != "" {
				value += "/" + object
			}
		}
		return name.word + strings.TrimSpace(value)
	}
	if account := first(in.Account, in.Identity.Account); account != "" {
		return "account " + account
	}
	return ""
}
