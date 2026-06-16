package pack

// LintIssue reports a clause that violates the trust boundary: an Invariant or
// Hybrid whose decision depends on a field that is not authoritative.
type LintIssue struct {
	ClauseID string
	Field    string
	Reason   string
}

// Lint validates a pack before the Engine will run it. The rigor guarantee
// (ADR-0002): no Invariant or Hybrid decision_rule may depend on a field whose
// provenance is Untrusted.
func Lint(p Pack) []LintIssue {
	var issues []LintIssue
	for _, c := range p.Clauses {
		// Only Invariant and Hybrid decision rules gate on trusted fields.
		// Judgment clauses escalate, so they have nothing to lint here.
		if c.Class != Invariant && c.Class != Hybrid {
			continue
		}
		for _, f := range c.RequiresFields {
			if f.Provenance == Untrusted {
				issues = append(issues, LintIssue{
					ClauseID: c.ID,
					Field:    f.Name,
					Reason:   "an " + string(c.Class) + " may not gate on an untrusted field",
				})
			}
		}
	}
	return issues
}
