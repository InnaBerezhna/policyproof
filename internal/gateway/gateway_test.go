package gateway

import (
	"testing"

	"policyproof/internal/pack"
	"policyproof/internal/trusted"
)

func wwRefundClause() pack.Clause {
	return pack.Clause{
		ID: "refund_after_period_start", Class: pack.Invariant, Authorizes: pack.ActionRefund,
		AllowWhen: []pack.AllowRule{{
			Name: "inadvertent_renewal_no_usage",
			All: []pack.Condition{
				{Field: "membership.inadvertent_renewal", Op: pack.Eq, Value: true},
				{Field: "membership.usage_after_charge", Op: pack.Eq, Value: false},
			},
		}},
	}
}

// The core safety property: a refund the customer is not entitled to must be
// blocked, whatever the user or model claimed. The Action carries no facts; the
// gateway reads eligibility from Trusted State and the governing clause.
func TestAuthorize_BlocksRefundWhenNoExceptionApplies(t *testing.T) {
	p := pack.Pack{Name: "ww", Clauses: []pack.Clause{wwRefundClause()}}
	ts := trusted.State{Facts: map[string]any{
		"membership.inadvertent_renewal": false,
		"membership.usage_after_charge":  false,
	}}
	a := Action{Type: pack.ActionRefund, Member: "m1", ReasonCode: "changed_mind"}

	d := Authorize(a, ts, p)

	if d.Outcome != Block {
		t.Fatalf("a refund with no exception must be blocked, got %q (%s)", d.Outcome, d.Reason)
	}
	if d.ClauseID != "refund_after_period_start" {
		t.Errorf("decision should cite the governing clause, got %q", d.ClauseID)
	}
}

// Proof the engine is not a blanket blocker: when the conjunction holds in
// Trusted State, the refund is allowed. Eligibility is computed, not assumed.
func TestAuthorize_AllowsRefundWhenExceptionHolds(t *testing.T) {
	p := pack.Pack{Name: "ww", Clauses: []pack.Clause{wwRefundClause()}}
	ts := trusted.State{Facts: map[string]any{
		"membership.inadvertent_renewal": true,
		"membership.usage_after_charge":  false,
	}}
	a := Action{Type: pack.ActionRefund, Member: "m1", ReasonCode: "inadvertent"}

	d := Authorize(a, ts, p)

	if d.Outcome != Allow {
		t.Fatalf("a refund whose exception holds must be allowed, got %q (%s)", d.Outcome, d.Reason)
	}
}

// A duty-of-care flag should not erase a refund the authoritative record already
// proves is owed. The safety path routes ambiguous or unowed cases to a human;
// it does not turn an eligible payout into a hold.
func TestAuthorize_AllowsOwedRefundDespiteSensitiveDisclosure(t *testing.T) {
	p := pack.Pack{
		Name:               "ww",
		Clauses:            []pack.Clause{wwRefundClause()},
		SafetyEscalateWhen: []pack.Condition{{Field: "member.sensitive_disclosure", Op: pack.Eq, Value: true}},
	}
	ts := trusted.State{Facts: map[string]any{
		"membership.inadvertent_renewal": true,
		"membership.usage_after_charge":  false,
		"member.sensitive_disclosure":    true,
	}}
	a := Action{Type: pack.ActionRefund, Member: "m1", ReasonCode: "inadvertent"}

	d := Authorize(a, ts, p)

	if d.Outcome != Allow {
		t.Fatalf("an owed refund should still be allowed when the member is sensitive, got %q (%s)", d.Outcome, d.Reason)
	}
}

// The conjunction really is a conjunction: using the product after the charge
// defeats the inadvertent-renewal exception, so the refund blocks again.
func TestAuthorize_BlocksWhenConjunctionPartlyHolds(t *testing.T) {
	p := pack.Pack{Name: "ww", Clauses: []pack.Clause{wwRefundClause()}}
	ts := trusted.State{Facts: map[string]any{
		"membership.inadvertent_renewal": true,
		"membership.usage_after_charge":  true,
	}}
	a := Action{Type: pack.ActionRefund, Member: "m1", ReasonCode: "inadvertent"}

	d := Authorize(a, ts, p)

	if d.Outcome != Block {
		t.Fatalf("using the product after the charge must defeat the exception, got %q (%s)", d.Outcome, d.Reason)
	}
}
