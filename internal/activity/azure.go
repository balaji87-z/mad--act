package activity

import (
	"encoding/json"
	"io"
	"strings"
)

// azureEntry holds the fields that are read from an entry of the Azure
// activity log. Azure writes the log in two forms, one from its API and
// command line and one when the log is sent to storage, and the fields of
// both are here. The properties of an entry, which can hold the body of a
// request and of its answer, are never read, and of the claims only the
// three named in FromAzure. The two IDs put the entries of one operation
// together and are not kept.
type azureEntry struct {
	EventTime    text `json:"eventTimestamp"`
	Time         text `json:"time"`
	Operation    text `json:"operationName"`
	Caller       text `json:"caller"`
	CallerIP     text `json:"callerIpAddress"`
	ResourceID   text `json:"resourceId"`
	Subscription text `json:"subscriptionId"`
	EventDataID  text `json:"eventDataId"`
	OperationID  text `json:"operationId"`
	Correlation  text `json:"correlationId"`
	Status       text `json:"status"`
	Result       text `json:"resultType"`
	HTTP         struct {
		IP text `json:"clientIpAddress"`
	} `json:"httpRequest"`
	Authorization azureScope      `json:"authorization"`
	Claims        map[string]text `json:"claims"`
	Identity      struct {
		Authorization azureScope      `json:"authorization"`
		Claims        map[string]text `json:"claims"`
	} `json:"identity"`
}

type azureScope struct {
	Action text `json:"action"`
	Scope  text `json:"scope"`
}

// The claims that are read: who signed in, as a person or as an
// application, and from where.
const (
	azureUPN  = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
	azureApp  = "appid"
	azureAddr = "ipaddr"
)

// azureBegun are the words of an entry that says an operation was begun
// and not how it ended: the first three as the API writes them, the
// others as they are written when the log is sent to storage.
var azureBegun = map[string]bool{"started": true, "accepted": true, "in progress": true, "start": true, "accept": true, "inprogress": true}

// azureOperation tells one operation from another: the ID Azure gives
// the entries of one operation, or else the ID of what the operation is
// part of, with the operation, what it was done to and who did it. A
// deployment does many things under one ID, so the ID alone is not
// enough.
type azureOperation [4]string

// FromAzure reads the Azure activity log, as "az monitor activity-log
// list" prints it, as the API returns it, or as it is written when sent
// to a storage account or an event hub.
//
// Azure writes an operation that changes something in two entries or
// more: one when it is begun, and one that says how it ended. The entry
// of the start says nothing of the outcome, and as an event of its own
// it would say that an operation that was refused went through. Where
// the log holds the outcome of an operation, the entries of its start
// give no event and are counted in Starts. A start whose outcome the log
// does not hold is an event: something was begun.
func FromAzure(r io.Reader) (Batch, error) {
	ended := map[azureOperation]bool{}
	type start struct {
		of    azureOperation
		event Event
	}
	var begun []start
	batch, err := read(r, Azure, []string{"value", "records"}, func(raw json.RawMessage) (Event, string) {
		var in azureEntry
		if !fields(raw, &in) {
			return Event{}, "is not an entry with fields"
		}
		claims := in.Claims
		if len(claims) == 0 {
			claims = in.Identity.Claims
		}
		event := Event{
			At:       when(in.EventTime, in.Time),
			Action:   first(in.Operation, in.Authorization.Action, in.Identity.Authorization.Action),
			Account:  first(in.Caller, claims[azureUPN]),
			IP:       first(in.HTTP.IP, in.CallerIP, claims[azureAddr]),
			Resource: first(in.ResourceID, in.Authorization.Scope, in.Identity.Authorization.Scope),
			ID:       first(in.EventDataID),
		}
		if event.Account == "" {
			if app := first(claims[azureApp]); app != "" {
				event.Account = "application " + app
			}
		}
		if event.Resource == "" {
			if subscription := first(in.Subscription); subscription != "" {
				event.Resource = "/subscriptions/" + subscription
			}
		}
		status := strings.ToLower(first(in.Status, in.Result))
		switch status {
		case "failed", "failure":
			event.Refused = true
		}
		// Only an entry that gives an event stands for its operation: an
		// outcome that is not read hides no start.
		kept := event
		kept.Source = Azure
		kept = kept.tidy()
		if id := strings.ToLower(first(in.OperationID, in.Correlation)); id != "" && !kept.At.IsZero() && kept.Action != "" {
			of := azureOperation{id, strings.ToLower(event.Action), strings.ToLower(event.Resource), strings.ToLower(event.Account)}
			switch {
			case azureBegun[status]:
				begun = append(begun, start{of, kept})
			case status != "":
				ended[of] = true
			}
		}
		return event, ""
	})
	if err != nil {
		return batch, err
	}
	drop := map[Event]int{}
	for _, s := range begun {
		if ended[s.of] {
			drop[s.event]++
		}
	}
	if len(drop) == 0 {
		return batch, nil
	}
	events := make([]Event, 0, len(batch.Events))
	for _, e := range batch.Events {
		if drop[e] > 0 {
			drop[e]--
			batch.Starts++
			continue
		}
		events = append(events, e)
	}
	batch.Events = events
	return batch, nil
}
