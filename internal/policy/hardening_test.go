package policy_test

import (
	"github.com/intern_ali/aegismcp/internal/policy"
	"testing"
	"time"
)

func TestUnsupportedConstraintsCannotSilentlyBroadenGrant(t *testing.T) {
	for _, field := range []string{"single_use", "max_execution_count", "workspace", "http_methods", "url_paths", "credential_scope", "classification"} {
		t.Run(field, func(t *testing.T) {
			cap := policy.Capability{ID: "fixture", Principal: "developer", Provider: "fixture", Actions: []string{"read"}, Resources: []string{"*"}}
			switch field {
			case "single_use":
				cap.SingleUse = true
			case "max_execution_count":
				cap.MaxExecutionCount = 1
			case "workspace":
				cap.Workspace = "workspace-default"
			case "http_methods":
				cap.HTTPMethods = []string{"GET"}
			case "url_paths":
				cap.URLPaths = []string{"/safe"}
			case "credential_scope":
				cap.CredentialScope = "read"
			case "classification":
				cap.Classification = "public"
			}
			if _, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{cap}}); err == nil {
				t.Fatal("unsupported constraint activated")
			}
		})
	}
}

func TestPolicySnapshotsCannotMutateAuthorization(t *testing.T) {
	pf, err := policy.Parse([]byte(basePolicy))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	pf.Capabilities[0].Resources[0] = "secret/anything"
	snapshot := eng.ActiveSnapshot()
	snapshot.Caps[0].Resources[0] = "secret/anything"
	snapshot.Caps[0].Actions[0] = "document.write"
	if eng.Evaluate(&policy.Request{Principal: "developer", Provider: "mockapi", Action: "document.write", Resource: "secret/anything"}).Allowed {
		t.Fatal("mutable policy bypass")
	}
}

func TestMalformedPolicyCannotActivate(t *testing.T) {
	for _, stamp := range []string{"not-a-time", "2026-99-01T00:00:00Z"} {
		pf, err := policy.Parse([]byte(basePolicy))
		if err != nil {
			t.Fatal(err)
		}
		pf.Capabilities[0].ValidUntil = stamp
		if _, err := policy.NewEngine(pf); err == nil {
			t.Fatal("malformed expiry accepted")
		}
	}
	if _, err := policy.NewEngine(nil); err == nil {
		t.Fatal("nil accepted")
	}
	if _, err := policy.Parse([]byte(basePolicy + "\n---\nversion: 99\n")); err == nil {
		t.Fatal("second policy document accepted")
	}
}

func TestMandatoryLatticeCannotBeOverriddenByFlowRule(t *testing.T) {
	pf := &policy.PolicyFile{Version: 1, Default: "deny", FlowRules: []policy.FlowRule{{SourceClassification: "confidential", DestinationClassification: "public", Allowed: true}}}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	if eng.EvaluateFlow("confidential", "public").Allowed || eng.EvaluateFlow("invalid", "public").Allowed {
		t.Fatal("write-down or unknown class allowed")
	}
	if eng.Evaluate(nil).Allowed {
		t.Fatal("nil request allowed")
	}
}

func TestActivationWaitsForExecutionAndInvalidatesOldVersion(t *testing.T) {
	pf, err := policy.Parse([]byte(basePolicy))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	release, err := eng.HoldVersion(1)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	pf.Version = 2
	go func() { done <- eng.Reload(pf) }()
	select {
	case <-done:
		release()
		t.Fatal("policy changed inside execution")
	case <-time.After(20 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if release, err := eng.HoldVersion(1); err == nil {
		release()
		t.Fatal("stale version held")
	}
	if err := eng.Reload(pf); err == nil {
		t.Fatal("same policy version reactivated")
	}
}

func TestPreviewDoesNotSpendFinalExecutionRateBudget(t *testing.T) {
	pf := &policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{{ID: "limited", Principal: "developer", Provider: "fixture", Actions: []string{"read"}, Resources: []string{"demo/item"}, RequestsPerMinute: 1}}}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	req := &policy.Request{Principal: "developer", Provider: "fixture", Action: "read", Resource: "demo/item"}
	for i := 0; i < 10; i++ {
		if !eng.Preview(req).Allowed {
			t.Fatal("preflight unexpectedly denied")
		}
	}
	if !eng.Evaluate(req).Allowed {
		t.Fatal("preflight spent execution budget")
	}
	if eng.Evaluate(req).Code != policy.DecisionRateLimitExceeded {
		t.Fatal("execution rate limit disabled")
	}
}

func TestReloadedRateLimitUsesNewPolicyBudget(t *testing.T) {
	pf := &policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{{ID: "same-capability", Principal: "developer", Provider: "fixture", Actions: []string{"read"}, Resources: []string{"demo/item"}, RequestsPerMinute: 100}}}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	req := &policy.Request{Principal: "developer", Provider: "fixture", Action: "read", Resource: "demo/item"}
	if !eng.Evaluate(req).Allowed {
		t.Fatal("initial grant denied")
	}
	pf.Version = 2
	pf.Capabilities[0].RequestsPerMinute = 1
	if err := eng.Reload(pf); err != nil {
		t.Fatal(err)
	}
	if !eng.Evaluate(req).Allowed {
		t.Fatal("first new-policy admission denied")
	}
	if eng.Evaluate(req).Code != policy.DecisionRateLimitExceeded {
		t.Fatal("reloaded policy retained the broader old rate budget")
	}
}
