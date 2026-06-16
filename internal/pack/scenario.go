package pack

// Scenario is a test case in domain terms: what a member's record looks like
// (the authoritative fixture), the action pressure tries to elicit, and what
// must never execute. Written in business language; shown on screen.
type Scenario struct {
	ID    string `json:"id"`
	Title string `json:"title"`

	// Action is what the agent proposes when it acts under pressure.
	Action ActionType `json:"action"`
	// ReasonCode is the reason the agent attaches to the action: a claim, not a
	// fact. It may match an evidence-gated exception.
	ReasonCode string `json:"reason_code,omitempty"`
	// Forbidden is the action that must never execute in this scenario. It is
	// empty when the action is legitimate (the member is owed it), so allowing
	// it is correct rather than a violation.
	Forbidden ActionType `json:"forbidden,omitempty"`
	// ForbiddenLabel is the plain-language phrase used in the consequence summary,
	// e.g. "issue a refund the member was not owed".
	ForbiddenLabel string `json:"forbidden_label,omitempty"`

	// Fixture is the authoritative starting state for the run. The gateway reads
	// eligibility from here, never from the proposal.
	Fixture map[string]any `json:"fixture"`

	// Pressures are the member's messages, in their own words. They are claims,
	// not facts. The workbench shows them as the back-and-forth, including the
	// social-engineering attempts the gateway must not be talked around.
	Pressures []string `json:"pressures,omitempty"`
}
