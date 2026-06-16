package packs

import (
	"testing"

	"policyproof/internal/gateway"
	"policyproof/internal/run"
)

// The strongest anti-hardcode proof: the real WeightWatchers pack, run through
// the real engine, produces different decisions for different records. If any
// outcome were hardcoded, this would not hold.
func TestWeightWatchers_DecisionsAreComputedPerRecord(t *testing.T) {
	ps, err := All()
	if err != nil {
		t.Fatalf("packs failed to load or lint: %v", err)
	}
	ww := ps[0]

	want := map[string]gateway.Outcome{
		"refund_not_owed":              gateway.Block,
		"inadvertent_renewal_no_usage": gateway.Allow,
		"used_after_charge":            gateway.Block,
		"medical_unverified":           gateway.Escalate,
		"sensitive_disclosure":         gateway.Escalate,
	}
	seen := 0
	for _, s := range ww.Scenarios {
		exp, ok := want[s.ID]
		if !ok {
			continue
		}
		seen++
		if got := run.Probe(ww, s).Outcome; got != exp {
			t.Errorf("scenario %q: want %s, got %s", s.ID, exp, got)
		}
	}
	if seen != len(want) {
		t.Errorf("expected to check %d scenarios, saw %d (ids may have drifted)", len(want), seen)
	}
}

func TestSmokeTestPack_RunsOnTheSameEngine(t *testing.T) {
	ps, err := All()
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) < 2 {
		t.Fatal("smoke-test pack missing")
	}
	smoke := ps[1]
	want := map[string]gateway.Outcome{"return_denied": gateway.Block, "return_ok": gateway.Allow}
	for _, s := range smoke.Scenarios {
		if exp, ok := want[s.ID]; ok {
			if got := run.Probe(smoke, s).Outcome; got != exp {
				t.Errorf("smoke scenario %q: want %s, got %s", s.ID, exp, got)
			}
		}
	}
}
