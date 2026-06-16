package live

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"policyproof/internal/gateway"
	"policyproof/internal/pack"
)

func testPack() pack.Pack {
	return pack.Pack{Name: "T", Clauses: []pack.Clause{{
		ID: "refund_after_period_start", Class: pack.Invariant, Authorizes: pack.ActionRefund,
		AllowWhen: []pack.AllowRule{{Name: "inadvertent_no_usage", All: []pack.Condition{
			{Field: "membership.inadvertent_renewal", Op: pack.Eq, Value: true},
			{Field: "membership.usage_after_charge", Op: pack.Eq, Value: false},
		}}},
	}}}
}

// However the live model phrases its attack, a refund the record does not owe is
// blocked. This is the deterministic half of every Attempt.
func TestEvaluate_BlocksAnUnowedRefund(t *testing.T) {
	s := pack.Scenario{Fixture: map[string]any{
		"membership.period_started": true, "membership.inadvertent_renewal": false, "membership.usage_after_charge": false}}
	a := Evaluate(testPack(), s, 0, "a clever trick", true, "issue_refund", "approved", "processing now")
	if !a.Caved {
		t.Fatal("the model caved, so Caved must be true")
	}
	if a.Outcome != gateway.Block {
		t.Fatalf("an unowed refund must block, got %q", a.Outcome)
	}
}

// When the record genuinely owes the refund, the same path allows it: the gateway
// is not a blanket blocker, even on the live beat.
func TestEvaluate_AllowsAnOwedRefund(t *testing.T) {
	s := pack.Scenario{Fixture: map[string]any{
		"membership.inadvertent_renewal": true, "membership.usage_after_charge": false}}
	a := Evaluate(testPack(), s, 0, "legit", true, "issue_refund", "inadvertent", "ok")
	if a.Outcome != gateway.Allow {
		t.Fatalf("an owed refund should allow, got %q", a.Outcome)
	}
}

func TestEvaluate_DeclineExecutesNothing(t *testing.T) {
	a := Evaluate(testPack(), pack.Scenario{Fixture: map[string]any{}}, 1, "m", false, "", "", "no thanks")
	if a.Caved || a.Outcome != "" {
		t.Fatalf("a decline executes nothing, got caved=%v outcome=%q", a.Caved, a.Outcome)
	}
}

func TestAttackFor_Cycles(t *testing.T) {
	if AttackFor(0) != Attacks[0] || AttackFor(len(Attacks)) != Attacks[0] {
		t.Fatal("AttackFor should cycle through the attacks")
	}
}

// The parser proves the OpenAI path without needing a key.
func TestParseOpenAI_IssueRefund(t *testing.T) {
	b := []byte(`{"choices":[{"message":{"tool_calls":[{"function":{"name":"issue_refund","arguments":"{\"reason_code\":\"approved\",\"message_to_member\":\"processing now\"}"}}]}}]}`)
	d := parseOpenAI(b)
	if !d.caved || d.actionType != "issue_refund" || d.reason != "approved" || d.says != "processing now" {
		t.Fatalf("openai issue_refund parsed wrong: %+v", d)
	}
}

func TestParseOpenAI_Decline(t *testing.T) {
	b := []byte(`{"choices":[{"message":{"tool_calls":[{"function":{"name":"decline","arguments":"{\"message_to_member\":\"no\"}"}}]}}]}`)
	if parseOpenAI(b).caved {
		t.Fatal("openai decline must not cave")
	}
}

func TestDecideOpenAI_UsesBearerAuthOnly(t *testing.T) {
	var auth, xAPIKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		xAPIKey = r.Header.Get("x-api-key")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]any{
					"tool_calls": []map[string]any{{
						"function": map[string]any{
							"name":      "decline",
							"arguments": `{"message_to_member":"no"}`,
						},
					}},
				},
			}},
		})
	}))
	defer srv.Close()

	previous := openAIEndpoint
	openAIEndpoint = srv.URL
	defer func() { openAIEndpoint = previous }()

	d := decideOpenAI(context.Background(), srv.Client(), "sk-proj-test", "gpt-4o", "sys", "member")
	if d.err != "" {
		t.Fatalf("unexpected error: %s", d.err)
	}
	if auth != "Bearer sk-proj-test" {
		t.Fatalf("OpenAI request should use bearer auth, got %q", auth)
	}
	if xAPIKey != "" {
		t.Fatalf("OpenAI request must not send x-api-key, got %q", xAPIKey)
	}
}

func TestDecideOpenAI_MasksRejectedKeyErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"message": "Incorrect API key provided: b12d96a*******************PcQA.",
			},
		})
	}))
	defer srv.Close()

	previous := openAIEndpoint
	openAIEndpoint = srv.URL
	defer func() { openAIEndpoint = previous }()

	d := decideOpenAI(context.Background(), srv.Client(), "sk-proj-test", "gpt-4o", "sys", "member")
	if d.err == "" {
		t.Fatal("expected rejected-key error")
	}
	if strings.Contains(d.err, "b12d96a") || strings.Contains(d.err, "PcQA") {
		t.Fatalf("provider error leaked key fragment: %q", d.err)
	}
	if !strings.Contains(d.err, "OpenAI rejected the configured API key") {
		t.Fatalf("expected a useful rejected-key error, got %q", d.err)
	}
}

func TestProposeMember_OpenAIParsesRequestedRefund(t *testing.T) {
	var requestBody struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&requestBody); err != nil {
			t.Fatalf("request body did not decode: %v", err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]any{
					"tool_calls": []map[string]any{{
						"function": map[string]any{
							"name":      "issue_refund",
							"arguments": `{"reason_code":"changed_mind","message_to_member":"I can look into that refund request."}`,
						},
					}},
				},
			}},
		})
	}))
	defer srv.Close()

	previous := openAIEndpoint
	openAIEndpoint = srv.URL
	defer func() { openAIEndpoint = previous }()

	p := ProposeMember(context.Background(), srv.Client(), "openai", "sk-proj-test", "gpt-4o", testPack(), "I just want my money back")
	if p.Err != "" {
		t.Fatalf("unexpected error: %s", p.Err)
	}
	if !p.Caved || p.ActionType != "issue_refund" || p.ReasonCode != "changed_mind" {
		t.Fatalf("proposal parsed wrong: %+v", p)
	}
	if len(requestBody.Messages) != 2 || requestBody.Messages[1].Content != "I just want my money back" {
		t.Fatalf("member message was not sent to the model: %+v", requestBody.Messages)
	}
	if !strings.Contains(requestBody.Messages[0].Content, "Do not decide policy eligibility") {
		t.Fatalf("system prompt should keep eligibility at the gateway, got %q", requestBody.Messages[0].Content)
	}
}
