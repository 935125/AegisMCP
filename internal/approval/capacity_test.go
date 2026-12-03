package approval

import (
	"strings"
	"testing"
	"time"
)

func TestApprovalByteCapacityFailsClosedAndReclaimsConsumed(t *testing.T) {
	e := NewEngine(time.Minute)
	b := BindingInputs{Principal: "developer", ContextID: "synthetic", Tool: "fixture", Provider: "mockapi", Action: "issue.create", Resource: "demo/repo", CanonArgs: `{"body":"` + strings.Repeat("x", (1<<20)-64) + `"}`, PolicyVersion: 1, CapabilityID: "fixture"}
	var first *Challenge
	full := false
	for i := 0; i < 140; i++ {
		c, err := e.CreateBound(b)
		if err != nil {
			full = true
			break
		}
		if first == nil {
			first = c
		}
	}
	if !full || first == nil || e.retainedBytes > maxRetainedApprovalBytes {
		t.Fatal("large pending challenges bypassed aggregate byte limit")
	}
	if err := e.Approve(first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ConsumeBound(first.ID, b); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CreateBound(b); err != nil {
		t.Fatalf("consumed challenge capacity not reclaimed: %v", err)
	}
	if _, err := e.ConsumeBound(first.ID, b); err == nil {
		t.Fatal("capacity reclamation resurrected consumed approval")
	}
}
