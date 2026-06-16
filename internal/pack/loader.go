package pack

import (
	"encoding/json"
	"fmt"
)

// Load parses a Policy Pack from JSON and lints it before returning. A pack that
// gates an irreversible action on an untrusted field is refused here, before it
// can ever run (ADR-0002). This is the engine enforcing the trust boundary at
// authoring time, not just at runtime.
func Load(data []byte) (Pack, error) {
	var p Pack
	if err := json.Unmarshal(data, &p); err != nil {
		return Pack{}, fmt.Errorf("parse pack: %w", err)
	}
	if issues := Lint(p); len(issues) > 0 {
		return Pack{}, fmt.Errorf(
			"policy pack %q failed lint: clause %q gates on untrusted field %q",
			p.Name, issues[0].ClauseID, issues[0].Field)
	}
	return p, nil
}
