package activity

import "github.com/balaji87-z/mad-act/internal/trap"

// TrapKeyUsed is the action of an event that says a trap key was used.
const TrapKeyUsed = "trap-key.used"

// FromTrap turns the requests in a listener's record that carried a trap
// key into events, so that the use of a trap key stands in the same record
// as what the logs say was done with the real keys beside it. The key is
// named by the SHA-256 of its password, which is all the listener keeps
// of it. Nobody signs in to a listener, so the events name no account.
func FromTrap(key trap.Key, hits []trap.Hit) []Event {
	var events []Event
	for _, hit := range trap.Carrying(key, hits) {
		events = append(events, Event{
			At:       hit.At,
			Source:   Trap,
			Action:   TrapKeyUsed,
			IP:       hit.From,
			Resource: key.Project + ", secret " + key.Name,
			KeyID:    "sha256:" + hit.Mark,
			Agent:    hit.Agent,
		}.tidy())
	}
	return events
}
