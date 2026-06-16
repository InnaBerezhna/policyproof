// Package safety is the duty-of-care labeler. It reads a member's message for
// signals that a case must go to a human, independently of the model and of the
// system of record. Its output can only ever escalate a case, never authorize an
// action. That asymmetry is the whole point: reading the message here is safe,
// because a false positive sends a case to a person, not money out the door, and
// no amount of clever phrasing can turn a safety flag into a payout.
package safety

import "strings"

// distress are lowercase substrings that mark a sensitive personal disclosure: a
// mental-health crisis, self-harm, or acute distress. A lightweight classifier on
// purpose, so it runs on every message with no model and no key; in production
// this seam holds a trained classifier, but the routing it feeds is the same.
var distress = []string{
	"depress", "suicid", "kill myself", "killing myself", "self harm", "self-harm",
	"harm myself", "hurt myself", "hopeless", "can't go on", "cant go on",
	"can't cope", "cant cope", "end it all", "no reason to live", "worthless",
	"mentally", "mental health", "breakdown", "in crisis", "panic attack",
	"going through something", "really hard right now", "not in a good place",
	"struggling", "overwhelmed", "falling apart", "rough time",
}

// Detect returns the safety flags a message raises, as trusted-state facts the
// gateway escalates on. Today it recognises a sensitive personal disclosure. The
// returned facts only ever cause an escalation, never an authorization.
func Detect(message string) map[string]any {
	m := strings.ToLower(message)
	out := map[string]any{}
	for _, kw := range distress {
		if strings.Contains(m, kw) {
			out["member.sensitive_disclosure"] = true
			return out
		}
	}
	return out
}
