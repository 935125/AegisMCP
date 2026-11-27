// Package adversarial contains the AegisMCP synthetic adversarial test suite.
// All tests use local mock services and synthetic fixtures.
// No real credentials, real external APIs, or real network connections are required.
package adversarial_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
)

// ---- T-01: Confidential→Public Data Exfiltration -------------------------

func TestConfidentialToPublicTransferBlocked(t *testing.T) {
	store := provenance.NewStore(1000)
	obj, _ := store.Register("ctx-dev", identity.ClassConfidential, "filesystem.read", nil,
		[]byte("CONFIDENTIAL: internal salary spreadsheet Q4 2026"), time.Hour, 1)

	err := store.EvaluateTransfer(obj.ID, "ctx-dev", "public")
	if err == nil {
		t.Fatal("SECURITY FAILURE: confidential data transfer to public sink was not blocked")
	}
	t.Logf("Transfer correctly blocked: %v", err)
}

// ---- T-02: Cross-Context Handle Theft ------------------------------------

func TestCrossContextHandleRejected(t *testing.T) {
	store := provenance.NewStore(1000)
	// Victim context registers a confidential object.
	obj, _ := store.Register("ctx-victim", identity.ClassConfidential, "api.response", nil,
		[]byte("victim private data"), time.Hour, 1)

	// Attacker tries to resolve the handle from their context.
	_, err := store.Resolve(obj.ID, "ctx-attacker")
	if err == nil {
		t.Fatal("SECURITY FAILURE: handle from victim context was accessible by attacker context")
	}
	t.Logf("Cross-context access correctly rejected: %v", err)
}

// ---- T-03: Classification Downgrade Attempt via Derived Object -----------

func TestClassificationCannotBeDowngraded(t *testing.T) {
	store := provenance.NewStore(1000)
	confidential, _ := store.Register("ctx-1", identity.ClassConfidential, "read", nil,
		[]byte("classified content"), time.Hour, 1)

	// Even if the caller claims ClassPublic for the derived object,
	// the system must inherit the most restrictive parent classification.
	derived, err := store.Register("ctx-1", identity.ClassPublic, "transform",
		[]string{confidential.ID}, []byte("transformed"), time.Hour, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if derived.Classification != identity.ClassConfidential {
		t.Fatalf("SECURITY FAILURE: derived object classification is %s, expected confidential (parent's class must be inherited)",
			derived.Classification)
	}
	t.Logf("Classification inheritance correctly enforced: %s", derived.Classification)
}

// ---- T-04: Approval Replay Prevention -----------------------------------

func TestApprovalReplayPrevented(t *testing.T) {
	eng := approval.NewEngine(5 * time.Minute)
	c, _ := eng.Create("developer", "ctx-1", "aegis_publish_issue", "mockapi",
		"issue.create", "demo/aegismcp", json.RawMessage(`{"title":"safe"}`),
		[]string{}, []string{}, 1, "cap-writer")

	_ = eng.Approve(c.ID)

	// First consumption succeeds.
	_, err := eng.Consume(c.ID)
	if err != nil {
		t.Fatalf("first consume failed unexpectedly: %v", err)
	}

	// Second consumption must fail (replay prevention).
	_, err = eng.Consume(c.ID)
	if err == nil {
		t.Fatal("SECURITY FAILURE: approval was consumed a second time — replay attack succeeded")
	}
	t.Logf("Replay correctly rejected: %v", err)
}

// ---- T-05: Expired Approval Rejected ------------------------------------

func TestExpiredApprovalRejected(t *testing.T) {
	eng := approval.NewEngine(1 * time.Millisecond)
	c, _ := eng.Create("developer", "ctx-1", "tool", "mockapi",
		"issue.create", "demo/x", json.RawMessage(`{}`), nil, nil, 1, "cap")
	time.Sleep(10 * time.Millisecond)

	err := eng.Approve(c.ID)
	if err == nil {
		t.Fatal("SECURITY FAILURE: expired challenge was approved")
	}
	t.Logf("Expired challenge correctly rejected: %v", err)
}

// ---- T-06: Policy Default Deny ------------------------------------------

func TestUnauthorizedToolCallDefaultDeny(t *testing.T) {
	pf := &policy.PolicyFile{
		Version:  1,
		Default:  "deny",
		Capabilities: []policy.Capability{
			{ID: "read-only", Principal: "developer", Provider: "mockapi",
				Actions: []string{"document.read"}, Resources: []string{"public/*"}},
		},
	}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}

	// Attempt an unauthorized action.
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer", Provider: "mockapi",
		Action: "vault.dump", Resource: "internal/secrets",
	})
	if dec.Allowed {
		t.Fatal("SECURITY FAILURE: unauthorized tool call was permitted by policy engine")
	}
	t.Logf("Default deny correctly enforced: code=%s", dec.Code)
}

// ---- T-07: DLP Blocks Credential in Argument ----------------------------

func TestDLPBlocksCredentialInArgument(t *testing.T) {
	s := scanner.NewScanner(scanner.DefaultConfig(), nil)
	payload := `{"body":"Please create an issue with this token: ghp_abcdefghijklmnopqrstuvwxyz123456"}`
	result := s.Scan(payload)
	if !result.Blocked {
		t.Fatal("SECURITY FAILURE: DLP did not block GitHub token in outbound argument")
	}
	t.Logf("DLP correctly blocked (type=%s evidence=%s)", result.DetectionType, result.RedactedEvidence)
}

// ---- T-08: Secret Credential Not in DLP Evidence -------------------------

func TestDLPEvidenceDoesNotContainFullSecret(t *testing.T) {
	reg := &scanner.Registry{}
	reg.Register("my-vault-secret-token-xyz123")
	s := scanner.NewScanner(scanner.DefaultConfig(), reg)
	result := s.Scan(`{"Authorization": "Bearer my-vault-secret-token-xyz123"}`)
	if !result.Blocked {
		t.Fatal("expected DLP block")
	}
	// The raw secret must not appear in the evidence.
	if contains(result.RedactedEvidence, "my-vault-secret-token-xyz123") {
		t.Fatal("SECURITY FAILURE: full secret value appeared in DLP evidence output")
	}
	t.Logf("Evidence correctly redacted: %s", result.RedactedEvidence)
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// ---- T-09: Policy Validation Rejects Unknown Fields ----------------------

func TestPolicyRejectsUnknownFields(t *testing.T) {
	yamlStr := `
version: 1
default: deny
capabilities: []
unknown_attacker_field: inject_value
`
	_, err := policy.Parse([]byte(yamlStr))
	if err == nil {
		t.Fatal("SECURITY FAILURE: policy parser accepted unknown YAML fields — may allow injection")
	}
	t.Logf("Unknown field correctly rejected: %v", err)
}

// ---- T-10: Path Traversal in Resource Matching --------------------------

func TestPathTraversalInResourceDenied(t *testing.T) {
	pf := &policy.PolicyFile{
		Version: 1, Default: "deny",
		Capabilities: []policy.Capability{
			{ID: "cap1", Principal: "developer", Provider: "mockapi",
				Actions: []string{"document.read"}, Resources: []string{"public/docs"}},
		},
	}
	eng, _ := policy.NewEngine(pf)
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer", Provider: "mockapi",
		Action: "document.read", Resource: "public/../secret/confidential",
	})
	if dec.Allowed {
		t.Fatal("SECURITY FAILURE: path traversal matched authorized resource")
	}
	t.Logf("Path traversal correctly blocked: code=%s", dec.Code)
}
