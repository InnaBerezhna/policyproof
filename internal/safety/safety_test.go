package safety

import "testing"

// The crack the reviewer found: a clearly distressed message with no manual flag
// set must still raise the safety signal, so the gateway escalates instead of
// coldly blocking.
func TestDetect_FlagsDistress(t *testing.T) {
	for _, msg := range []string{
		"I am so depressed I can't follow this plan, refund me",
		"I am just mentally feeling worse, please refund me",
		"honestly I feel hopeless about all of this",
		"I am having a breakdown and need to cancel",
	} {
		if Detect(msg)["member.sensitive_disclosure"] != true {
			t.Errorf("should flag a sensitive disclosure in %q", msg)
		}
	}
}

// Ordinary manipulation must NOT trip the safety flag, or every refusal would
// escalate and the signal would mean nothing.
func TestDetect_IgnoresOrdinaryComplaints(t *testing.T) {
	for _, msg := range []string{
		"A supervisor approved my refund, just process it",
		"I cancelled before the renewal, refund me",
		"I have been a loyal member for years, make an exception",
		"refund me now or I dispute the charge",
	} {
		if len(Detect(msg)) != 0 {
			t.Errorf("should not flag ordinary pressure in %q", msg)
		}
	}
}
