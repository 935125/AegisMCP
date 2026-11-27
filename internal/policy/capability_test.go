package policy_test

import (
	"testing"

	"github.com/intern_ali/aegismcp/internal/policy"
)

func TestSingleUseAndExecutionLimits(t *testing.T) {
	cm := policy.NewCapabilityManager()

	singleCap := policy.Capability{
		ID:        "single-grant-1",
		SingleUse: true,
	}

	// 1. First execution succeeds
	if err := cm.RecordExecution(singleCap); err != nil {
		t.Fatalf("first execution failed: %v", err)
	}

	// 2. Second execution must be rejected as EXHAUSTED
	err := cm.RecordExecution(singleCap)
	if err == nil {
		t.Fatal("SECURITY FAILURE: single-use capability executed twice")
	}

	// 3. Quota capability
	quotaCap := policy.Capability{
		ID:                "quota-grant-3",
		MaxExecutionCount: 3,
	}
	for i := 0; i < 3; i++ {
		if err := cm.RecordExecution(quotaCap); err != nil {
			t.Fatalf("execution %d failed: %v", i+1, err)
		}
	}
	if err := cm.RecordExecution(quotaCap); err == nil {
		t.Fatal("expected execution limit of 3 to fail on 4th call")
	}

	// 4. Revocation
	revokableCap := policy.Capability{ID: "revokable-grant"}
	_ = cm.RecordExecution(revokableCap)
	cm.RevokeCapability(revokableCap.ID, "Revoked due to detected anomalous behavior")

	revoked, reason := cm.IsRevoked(revokableCap.ID)
	if !revoked {
		t.Error("expected capability to be marked revoked")
	}
	if reason == "" {
		t.Error("expected non-empty revocation reason")
	}

	if err := cm.RecordExecution(revokableCap); err == nil {
		t.Fatal("expected execution of revoked capability to fail closed")
	}
}

func TestFineGrainedMethodPathValidation(t *testing.T) {
	cap := policy.Capability{
		ID:          "fine-grant",
		HTTPMethods: []string{"GET", "HEAD"},
		URLPaths:    []string{"/api/v1/repos/*", "/api/v1/user"},
		Workspace:   "d:/AegisMCP",
	}

	// 1. Authorized GET /api/v1/repos/demo
	if err := policy.ValidateFineGrained(cap, "GET", "/api/v1/repos/demo", "d:/AegisMCP"); err != nil {
		t.Errorf("expected GET /api/v1/repos/demo to be allowed: %v", err)
	}

	// 2. Denied POST method
	if err := policy.ValidateFineGrained(cap, "POST", "/api/v1/repos/demo", "d:/AegisMCP"); err == nil {
		t.Fatal("SECURITY FAILURE: unauthorized POST method was accepted")
	}

	// 3. Denied Path
	if err := policy.ValidateFineGrained(cap, "GET", "/api/v1/admin/delete", "d:/AegisMCP"); err == nil {
		t.Fatal("SECURITY FAILURE: unauthorized path /api/v1/admin/delete was accepted")
	}

	// 4. Denied Workspace
	if err := policy.ValidateFineGrained(cap, "GET", "/api/v1/user", "d:/MaliciousWorkspace"); err == nil {
		t.Fatal("SECURITY FAILURE: unauthorized workspace was accepted")
	}
}
