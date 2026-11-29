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
// three named in FromAzure.
type azureEntry struct {
	EventTime    text `json:"eventTimestamp"`
	Time         text `json:"time"`
	Operation    text `json:"operationName"`
	Caller       text `json:"caller"`
	CallerIP     text `json:"callerIpAddress"`
	ResourceID   text `json:"resourceId"`
	Subscription text `json:"subscriptionId"`
	EventDataID  text `json:"eventDataId"`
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

// FromAzure reads the Azure activity log, as "az monitor activity-log
// list" prints it, as the API returns it, or as it is written when sent
// to a storage account or an event hub.
func FromAzure(r io.Reader) (Batch, error) {
	return read(r, Azure, []string{"value", "records"}, func(raw json.RawMessage) (Event, string) {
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
		switch strings.ToLower(first(in.Status, in.Result)) {
		case "failed", "failure":
			event.Refused = true
		}
		return event, ""
	})
}
