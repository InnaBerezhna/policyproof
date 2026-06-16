// Package trusted holds the authoritative state the gateway recomputes from.
// The model never writes here; only authorized, gated actions do (ADR-0001).
// The agent's proposal carries no facts, so everything the gateway needs to
// authorize an action is read from State.
package trusted

// State is the authoritative system of record for one run: the facts the
// gateway is allowed to gate on. Keyed by the same field names a Policy Pack
// clause declares in RequiresFields.
type State struct {
	Facts map[string]any
}

// Get returns an authoritative fact, or false if it is not in the record.
func (s State) Get(field string) (any, bool) {
	v, ok := s.Facts[field]
	return v, ok
}
