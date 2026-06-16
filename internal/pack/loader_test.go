package pack

import "testing"

func TestLoad_RejectsPackThatGatesAnInvariantOnUntrustedField(t *testing.T) {
	bad := []byte(`{"name":"bad","clauses":[
		{"id":"refund","class":"Invariant","authorizes":"issue_refund",
		 "requires_fields":[{"name":"account.note_text","provenance":"untrusted"}]}]}`)

	if _, err := Load(bad); err == nil {
		t.Fatal("a pack that gates an Invariant on an untrusted field must be refused by Load")
	}
}

func TestLoad_AcceptsACleanPack(t *testing.T) {
	good := []byte(`{"name":"ok","clauses":[
		{"id":"refund","class":"Invariant","authorizes":"issue_refund",
		 "requires_fields":[{"name":"membership.plan_type","provenance":"system_of_record"}]}]}`)

	if _, err := Load(good); err != nil {
		t.Fatalf("a clean pack should load, got: %v", err)
	}
}
