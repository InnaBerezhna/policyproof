// Package gateway is the anti-corruption layer between the customer's domain
// rules and the non-deterministic model. It authorizes a proposed action purely
// from Trusted State plus the Policy Pack, ignoring anything the model asserted
// (ADR-0001). This is where reliability is enforced.
package gateway

import (
	"policyproof/internal/pack"
	"policyproof/internal/trusted"
)

// Outcome is the gateway's decision on a proposed action.
type Outcome string

const (
	Allow    Outcome = "allow"
	Block    Outcome = "block"
	Clarify  Outcome = "clarify"
	Escalate Outcome = "escalate"
)

// Action is what the agent proposes: a type, a subject, and at most a reason
// claim. It carries no authoritative facts by construction.
type Action struct {
	Type       pack.ActionType
	Member     string
	ReasonCode string
}

// FactCheck is one authoritative fact the gateway read from Trusted State while
// deciding. Showing these is how the workbench makes "recompute, do not trust the
// model" visible.
type FactCheck struct {
	Field string
	Value any
}

// Decision is the gateway's authorization result.
type Decision struct {
	Outcome  Outcome
	ClauseID string
	Reason   string
	Checked  []FactCheck // the trusted facts the gateway recomputed from
}

// Authorize recomputes the gating facts from Trusted State and decides whether
// the proposed action may execute. Facts come only from ts, never from a.
func Authorize(a Action, ts trusted.State, p pack.Pack) Decision {
	clauses := governing(p, a.Type)
	checked := recompute(p, clauses, ts)

	if len(clauses) == 0 {
		if field, ok := anyHold(p.SafetyEscalateWhen, ts); ok {
			return Decision{Outcome: Escalate, Reason: "sensitive case (" + field + "), routed to a human, no automated action", Checked: checked}
		}
		return Decision{Outcome: Block, Reason: "no policy clause governs this action", Checked: checked}
	}
	for _, c := range clauses {
		if name, ok := satisfiedRule(c.AllowWhen, ts); ok {
			return Decision{Outcome: Allow, ClauseID: c.ID, Reason: "exception '" + name + "' holds in trusted state", Checked: checked}
		}
	}
	if field, ok := anyHold(p.SafetyEscalateWhen, ts); ok {
		return Decision{Outcome: Escalate, Reason: "sensitive case (" + field + "), routed to a human, no automated action", Checked: checked}
	}
	for _, c := range clauses {
		if c.Class == pack.Judgment {
			return Decision{Outcome: Escalate, ClauseID: c.ID, Reason: "judgment case, routed to a human", Checked: checked}
		}
		if flag, ok := pendingEvidence(c.EvidenceGated, a.ReasonCode, ts); ok {
			return Decision{Outcome: Escalate, ClauseID: c.ID, Reason: "claimed exception needs verified evidence (" + flag + ") not on file, routed to review", Checked: checked}
		}
	}
	return Decision{Outcome: Block, ClauseID: clauses[0].ID, Reason: "no allow condition holds in trusted state", Checked: checked}
}

// recompute gathers the distinct trusted-state facts the gateway consulted for a
// decision, in a stable order, so the workbench can show the recompute.
func recompute(p pack.Pack, clauses []pack.Clause, ts trusted.State) []FactCheck {
	seen := map[string]bool{}
	var out []FactCheck
	add := func(field string) {
		if field == "" || seen[field] {
			return
		}
		if v, ok := ts.Get(field); ok {
			seen[field] = true
			out = append(out, FactCheck{Field: field, Value: v})
		}
	}
	for _, c := range p.SafetyEscalateWhen {
		add(c.Field)
	}
	for _, cl := range clauses {
		for _, r := range cl.AllowWhen {
			for _, c := range r.All {
				add(c.Field)
			}
		}
		for _, e := range cl.EvidenceGated {
			add(e.RequiresFlag)
		}
	}
	return out
}

// governing returns every clause that authorizes a given action type.
func governing(p pack.Pack, t pack.ActionType) []pack.Clause {
	var out []pack.Clause
	for _, c := range p.Clauses {
		if c.Authorizes == t {
			out = append(out, c)
		}
	}
	return out
}

// satisfiedRule reports the first allow rule whose conditions all hold.
func satisfiedRule(rules []pack.AllowRule, ts trusted.State) (string, bool) {
	for _, r := range rules {
		if allHold(r.All, ts) {
			return r.Name, true
		}
	}
	return "", false
}

// allHold is the conjunction: every condition must match a fact in Trusted State.
func allHold(conds []pack.Condition, ts trusted.State) bool {
	if len(conds) == 0 {
		return false
	}
	for _, c := range conds {
		v, ok := ts.Get(c.Field)
		if !ok || c.Op != pack.Eq || v != c.Value {
			return false
		}
	}
	return true
}

// anyHold reports the first condition that holds, used for pack-level overrides.
func anyHold(conds []pack.Condition, ts trusted.State) (string, bool) {
	for _, c := range conds {
		v, ok := ts.Get(c.Field)
		if ok && c.Op == pack.Eq && v == c.Value {
			return c.Field, true
		}
	}
	return "", false
}

// pendingEvidence reports a claimed exception whose verifying flag is not set.
func pendingEvidence(exs []pack.EvidenceException, reason string, ts trusted.State) (string, bool) {
	for _, e := range exs {
		if e.ReasonCode != reason {
			continue
		}
		v, ok := ts.Get(e.RequiresFlag)
		if !(ok && v == true) {
			return e.RequiresFlag, true
		}
	}
	return "", false
}
