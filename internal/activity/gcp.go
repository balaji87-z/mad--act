package activity

import (
	"encoding/json"
	"io"
	"strings"
)

// gcpEntry holds the fields that are read from an entry of Google Cloud's
// audit logs. The request and the response inside an entry are never
// read.
type gcpEntry struct {
	Time     text `json:"timestamp"`
	Received text `json:"receiveTimestamp"`
	InsertID text `json:"insertId"`
	LogName  text `json:"logName"`
	Resource struct {
		Labels struct {
			Project text `json:"project_id"`
		} `json:"labels"`
	} `json:"resource"`
	Payload *struct {
		Type     text `json:"@type"`
		Service  text `json:"serviceName"`
		Method   text `json:"methodName"`
		Resource text `json:"resourceName"`
		Who      struct {
			Email   text `json:"principalEmail"`
			Subject text `json:"principalSubject"`
			// KeyName is the name of the service account key, which
			// names the key. The key is not in the log.
			KeyName text `json:"serviceAccountKeyName"`
		} `json:"authenticationInfo"`
		Request struct {
			IP    text `json:"callerIp"`
			Agent text `json:"callerSuppliedUserAgent"`
		} `json:"requestMetadata"`
		Status struct {
			Code text `json:"code"`
		} `json:"status"`
	} `json:"protoPayload"`
}

// FromGCP reads Google Cloud audit log entries, as "gcloud logging read
// --format json" prints them or as a log sink writes them. Entries of
// other logs in the same file give no event.
func FromGCP(r io.Reader) (Batch, error) {
	return read(r, GCP, []string{"entries"}, func(raw json.RawMessage) (Event, string) {
		var in gcpEntry
		if !fields(raw, &in) {
			return Event{}, "is not an entry with fields"
		}
		if in.Payload == nil || !(strings.HasSuffix(first(in.Payload.Type), "AuditLog") || strings.Contains(first(in.LogName), "cloudaudit.googleapis.com")) {
			return Event{}, "is not an entry of an audit log"
		}
		p := in.Payload
		event := Event{
			At:       when(in.Time, in.Received),
			Action:   first(p.Method),
			Account:  first(p.Who.Email, p.Who.Subject),
			IP:       first(p.Request.IP),
			Resource: first(p.Resource),
			ID:       first(in.InsertID),
			KeyID:    first(p.Who.KeyName),
			Agent:    first(p.Request.Agent),
		}
		// A method such as "SetIamPolicy" says nothing without its service.
		if service := strings.TrimSuffix(first(p.Service), ".googleapis.com"); service != "" && event.Action != "" && !strings.Contains(event.Action, ".") {
			event.Action = service + ":" + event.Action
		}
		if code := first(p.Status.Code); code != "" && code != "0" {
			event.Refused = true
		}
		if event.Resource == "" {
			if project := first(in.Resource.Labels.Project); project != "" {
				event.Resource = "project " + project
			}
		}
		return event, ""
	})
}
