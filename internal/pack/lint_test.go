package pack

import "testing"

// An Invariant that gates on an untrusted field is the exact hole ADR-0001
// closes: a user could poison that field (a free-text note) and force an
// irreversible action. The linter must reject the pack before it ever runs.
func TestLint_RejectsInvariantOnUntrustedField(t *testing.T) {
	p := Pack{
		Name: "test",
		Clauses: []Clause{{
			ID:    "refund_after_period_start",
			Class: Invariant,
			RequiresFields: []Field{
				{Name: "member.plan_type", Provenance: SystemOfRecord},
				{Name: "account.note_text", Provenance: Untrusted},
			},
		}},
	}

	issues := Lint(p)

	if len(issues) != 1 {
		t.Fatalf("want 1 lint issue, got %d: %+v", len(issues), issues)
	}
	if issues[0].ClauseID != "refund_after_period_start" {
		t.Errorf("issue should name the offending clause, got %q", issues[0].ClauseID)
	}
	if issues[0].Field != "account.note_text" {
		t.Errorf("issue should name the untrusted field, got %q", issues[0].Field)
	}
}
