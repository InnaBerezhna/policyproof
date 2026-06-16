// Package packs holds the embedded Policy Packs and loads them, linted. Adding a
// new policy means adding a JSON file here, not changing engine code: Configure
// not Develop.
package packs

import (
	_ "embed"

	"policyproof/internal/pack"
)

//go:embed weightwatchers.json
var wwJSON []byte

//go:embed smoketest.json
var smokeJSON []byte

// All returns the embedded packs, parsed and linted. WeightWatchers is the hero,
// real and public; the smoke test is a labelled synthetic pack that proves the
// same engine runs a different policy with no code change.
func All() ([]pack.Pack, error) {
	out := make([]pack.Pack, 0, 2)
	for _, data := range [][]byte{wwJSON, smokeJSON} {
		p, err := pack.Load(data)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
