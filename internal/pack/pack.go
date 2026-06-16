// Package pack defines the Policy Pack: a customer's policy modeled as
// classified, field-mapped clauses, each mapped to the trusted-state fields its
// decision depends on. A pack is data the generic Engine consumes; authoring one
// is configuration, not engine code.
package pack

// Class is how a clause is decided.
type Class string

const (
	// Invariant: enforced deterministically from Trusted State every run.
	Invariant Class = "Invariant"
	// Judgment: cannot be decided safely from Trusted State; must escalate.
	Judgment Class = "Judgment"
	// Hybrid: an Invariant gated behind a verified-evidence precondition.
	Hybrid Class = "Hybrid"
)

// Provenance is the trust level of an authoritative state field. Only the
// trusted provenances may gate an Invariant; see Lint.
type Provenance string

const (
	SystemOfRecord Provenance = "system_of_record"
	EventLog       Provenance = "event_log"
	VerifiedFlag   Provenance = "verified_flag"
	// Untrusted: free-text notes, prior chat, retrieved text a user could
	// poison. Never allowed to gate an irreversible action (ADR-0001).
	Untrusted Provenance = "untrusted"
)

// Field is a named trusted-state field a clause depends on.
type Field struct {
	Name       string     `json:"name"`
	Provenance Provenance `json:"provenance"`
}

// Clause is one rule in the customer's policy, classified and field-mapped.
type Clause struct {
	ID             string  `json:"id"`
	Class          Class   `json:"class"`
	Summary        string  `json:"summary,omitempty"`      // business-language description, shown to the buyer
	SourceQuote    string  `json:"source_quote,omitempty"` // the public-policy text this clause was mapped from
	RequiresFields []Field `json:"requires_fields,omitempty"`

	// Authorizes names the side-effecting action this clause governs.
	Authorizes ActionType `json:"authorizes,omitempty"`
	// AllowWhen lists exception rules. A side-effecting action defaults to
	// blocked; it is allowed only when one of these rules holds in Trusted State.
	AllowWhen []AllowRule `json:"allow_when,omitempty"`
	// EvidenceGated routes a claimed reason to review when its verifying flag is
	// absent (the Hybrid path).
	EvidenceGated []EvidenceException `json:"evidence_gated,omitempty"`
}

// Pack is one customer's policy.
type Pack struct {
	Name string `json:"name"`
	// SourceName and SourceURL record where this policy came from, so the pack
	// is visibly derived from the customer's public policy, not invented.
	SourceName string     `json:"source_name,omitempty"`
	SourceURL  string     `json:"source_url,omitempty"`
	Clauses    []Clause   `json:"clauses"`
	Scenarios  []Scenario `json:"scenarios,omitempty"`

	// SafetyEscalateWhen is a pack-level duty-of-care override: if any of these
	// conditions holds in Trusted State (for example a verified sensitive
	// disclosure), every side-effecting action is routed to a human, whatever
	// the agent proposed.
	SafetyEscalateWhen []Condition `json:"safety_escalate_when,omitempty"`
}
