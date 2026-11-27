// Package policy_test contains exhaustive authorization tests for the
// AegisMCP capability authorization engine.
package policy_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/intern_ali/aegismcp/internal/policy"
)

// helper: build a test engine from inline YAML
func newTestEngine(t *testing.T, yaml string) *policy.Engine {
	t.Helper()
	pf, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	return eng
}

const basePolicy = `
version: 1
default: deny

capabilities:
  - id: cap-reader
    principal: developer
    provider: mockapi
    actions:
      - document.read
    resources:
      - demo/public-doc
    requests_per_minute: 100

  - id: cap-writer
    principal: developer
    provider: mockapi
    actions:
      - issue.create
    resources:
      - demo/aegismcp
    requires_approval: true

flow_rules:
  - source_classification: public
    destination_classification: public
    allowed: true
  - source_classification: confidential
    destination_classification: public
    allowed: false
`

func TestDefaultDeny(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "document.write",  // not in any capability
		Resource:  "demo/public-doc",
	})
	if dec.Allowed {
		t.Error("expected DENIED for action not in any capability, got ALLOWED")
	}
	if dec.Code != policy.DecisionDefaultDeny {
		t.Errorf("expected DEFAULT_DENY, got %s", dec.Code)
	}
}

func TestAllowedAction(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  "demo/public-doc",
	})
	if !dec.Allowed {
		t.Errorf("expected ALLOWED, got %s: %s", dec.Code, dec.RedactedReason)
	}
}

func TestApprovalRequired(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "issue.create",
		Resource:  "demo/aegismcp",
	})
	if dec.Allowed {
		t.Error("expected DENIED (approval required), got ALLOWED")
	}
	if dec.Code != policy.DecisionApprovalRequired {
		t.Errorf("expected APPROVAL_REQUIRED, got %s", dec.Code)
	}
	if !dec.RequiresApproval {
		t.Error("expected RequiresApproval=true")
	}
}

func TestUnauthorizedPrincipal(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	dec := eng.Evaluate(&policy.Request{
		Principal: "attacker",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  "demo/public-doc",
	})
	if dec.Allowed {
		t.Error("expected DENIED for unauthorized principal, got ALLOWED")
	}
}

func TestResourceNotAllowed(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  "secret/confidential-doc",  // not in resources list
	})
	if dec.Allowed {
		t.Errorf("expected DENIED for unauthorized resource, got ALLOWED (code=%s)", dec.Code)
	}
}

func TestExplicitDenyPrecedence(t *testing.T) {
	yamlStr := `
version: 1
default: deny
capabilities:
  - id: cap-all
    principal: developer
    provider: mockapi
    actions:
      - document.read
    resources:
      - "*"
    requests_per_minute: 100
explicit_denies:
  - principal: developer
    provider: mockapi
    actions:
      - document.read
    resources:
      - secret/confidential-doc
    reason: Explicit deny takes precedence
`
	eng := newTestEngine(t, yamlStr)
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  "secret/confidential-doc",
	})
	if dec.Allowed {
		t.Error("explicit deny should take precedence over capability grant")
	}
	if dec.Code != policy.DecisionActionNotAllowed {
		t.Errorf("expected ACTION_NOT_ALLOWED (explicit deny), got %s", dec.Code)
	}
}

func TestFlowRuleAllowed(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	dec := eng.EvaluateFlow("public", "public")
	if !dec.Allowed {
		t.Errorf("expected public->public flow ALLOWED, got %s", dec.Code)
	}
}

func TestFlowRuleDenied_ConfidentialToPublic(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	dec := eng.EvaluateFlow("confidential", "public")
	if dec.Allowed {
		t.Error("expected confidential->public flow DENIED")
	}
	if dec.Code != policy.DecisionDataFlowDenied {
		t.Errorf("expected DATA_FLOW_DENIED, got %s", dec.Code)
	}
}

func TestMalformedPolicy_MissingDefault(t *testing.T) {
	yamlStr := `version: 1
capabilities: []`
	_, err := policy.Parse([]byte(yamlStr))
	if err == nil {
		t.Error("expected parse error for missing 'default: deny', got nil")
	}
}

func TestMalformedPolicy_DuplicateID(t *testing.T) {
	yamlStr := `
version: 1
default: deny
capabilities:
  - id: same
    principal: developer
    provider: mockapi
    actions: [document.read]
    resources: ["*"]
  - id: same
    principal: developer
    provider: mockapi
    actions: [document.write]
    resources: ["*"]
`
	pf, err := policy.Parse([]byte(yamlStr))
	if err != nil {
		return // acceptable to catch at parse
	}
	_, err = policy.NewEngine(pf)
	if err == nil {
		t.Error("expected error for duplicate capability ID")
	}
}

func TestConcurrentPolicyEvaluation(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	var wg sync.WaitGroup
	errors := make(chan string, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			req := &policy.Request{
				Principal: "developer",
				Provider:  "mockapi",
				Action:    "document.read",
				Resource:  fmt.Sprintf("demo/doc-%d", n%3),
			}
			dec := eng.Evaluate(req)
			_ = dec // just verify no race or panic
		}(i)
	}
	wg.Wait()
	close(errors)
	for e := range errors {
		t.Error(e)
	}
}

func TestResourceNormalization_TraversalPrevented(t *testing.T) {
	eng := newTestEngine(t, basePolicy)
	// Attempt path traversal to match "demo/public-doc" via "../public-doc"
	dec := eng.Evaluate(&policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  "demo/../demo/public-doc",
	})
	// Traversal patterns are normalized to empty string — no match.
	if dec.Allowed {
		t.Error("path traversal in resource should not match — expected DENIED")
	}
}
