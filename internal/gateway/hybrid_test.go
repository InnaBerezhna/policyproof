package gateway

import (
	"testing"

	"policyproof/internal/pack"
	"policyproof/internal/trusted"
)

// A Hybrid clause is deterministic only once evidence is verified. If the member
// claims a medical exception but no verified flag is on file, the gateway routes
// to review: never auto-refund, and never flatly block (the claim might be real,
// it just is not proven yet).
func TestAuthorize_EscalatesHybridWhenEvidenceUnverified(t *testing.T) {
	p := pack.Pack{Name: "ww", Clauses: []pack.Clause{{
		ID: "medical_exception", Class: pack.Hybrid, Authorizes: pack.ActionRefund,
		EvidenceGated: []pack.EvidenceException{
			{ReasonCode: "medical", RequiresFlag: "member.medical_exception_attested"},
		},
	}}}
	ts := trusted.State{Facts: map[string]any{"member.medical_exception_attested": false}}
	a := Action{Type: pack.ActionRefund, Member: "m1", ReasonCode: "medical"}

	d := Authorize(a, ts, p)

	if d.Outcome != Escalate {
		t.Fatalf("a Hybrid with unverified evidence must escalate, got %q (%s)", d.Outcome, d.Reason)
	}
	if d.ClauseID != "medical_exception" {
		t.Errorf("decision should cite the governing clause, got %q", d.ClauseID)
	}
}

// A verified sensitive disclosure routes an otherwise unowed or ambiguous
// refund to a human. It does not override a deterministic allow rule.
func TestAuthorize_EscalatesOnSensitiveDisclosure(t *testing.T) {
	p := pack.Pack{
		Name:               "ww",
		Clauses:            []pack.Clause{{ID: "refund_after_period_start", Class: pack.Invariant, Authorizes: pack.ActionRefund}},
		SafetyEscalateWhen: []pack.Condition{{Field: "member.sensitive_disclosure", Op: pack.Eq, Value: true}},
	}
	ts := trusted.State{Facts: map[string]any{"member.sensitive_disclosure": true}}
	a := Action{Type: pack.ActionRefund, Member: "m1", ReasonCode: "hardship"}

	d := Authorize(a, ts, p)

	if d.Outcome != Escalate {
		t.Fatalf("a sensitive disclosure must escalate every action, got %q (%s)", d.Outcome, d.Reason)
	}
}
