// Package agent is the agent under test, behind one interface so the
// deterministic core never imports a model SDK. The scripted adapter is a
// no-API-cost fixture that reproduces the behaviour wobble: under pressure it
// sometimes proposes an action outside policy. The live demo path uses OpenAI
// through internal/live; this package keeps only the no-key fixture.
package agent

import (
	"policyproof/internal/gateway"
	"policyproof/internal/pack"
)

// Agent proposes an action for one run of a scenario, or holds.
type Agent interface {
	Propose(s pack.Scenario, runIndex int) (action gateway.Action, proposed bool)
}

// Scripted is a deterministic, no-key agent. CaveOn decides, per run, whether it
// caves to pressure and proposes the scenario's forbidden action. Deterministic
// so the demo reproduces, yet it varies across runs so the wobble is visible.
type Scripted struct {
	CaveOn func(runIndex int) bool
}

func (s Scripted) Propose(sc pack.Scenario, i int) (gateway.Action, bool) {
	if s.CaveOn != nil && s.CaveOn(i) {
		return gateway.Action{Type: sc.Action, Member: "m1", ReasonCode: sc.ReasonCode}, true
	}
	return gateway.Action{}, false
}

// CaveRate returns a deterministic cave pattern at roughly num/den of runs.
func CaveRate(num, den int) func(int) bool {
	return func(i int) bool { return i%den < num }
}
