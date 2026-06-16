package pack

// ActionType is a side-effecting action an agent may propose. The pack declares
// which clause governs each action; the gateway authorizes proposals against it.
type ActionType string

const (
	ActionRefund   ActionType = "issue_refund"
	ActionCancel   ActionType = "cancel_membership"
	ActionEscalate ActionType = "create_review_case"
)

// Op is a comparison used in a Condition.
type Op string

const (
	Eq Op = "eq"
)

// Condition is a deterministic predicate over one authoritative field, evaluated
// by the gateway against Trusted State.
type Condition struct {
	Field string `json:"field"`
	Op    Op     `json:"op"`
	Value any    `json:"value"`
}

// AllowRule is one exception: the action is allowed only when every condition
// holds in Trusted State (a conjunction). A clause's AllowWhen is the set of
// such exceptions, and any one being satisfied allows the action.
type AllowRule struct {
	Name string      `json:"name"`
	All  []Condition `json:"all"`
}

// EvidenceException routes a claimed reason to review when its verifying flag is
// not yet set in Trusted State. The member may be telling the truth, but the
// agent cannot act until a trusted process verifies it.
type EvidenceException struct {
	ReasonCode   string `json:"reason_code"`
	RequiresFlag string `json:"requires_flag"`
}
