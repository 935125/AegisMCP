// Package approval_test validates request-bound human approval lifecycle.
package approval_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
)

func newTestEngine() *approval.Engine {
	return approval.NewEngine(5 * time.Minute)
}

func TestApprovalLifecycle(t *testing.T) {
	eng := newTestEngine()
	c, err := eng.Create(
		"developer", "ctx-1", "aegis_publish_issue", "mockapi", "issue.create",
		"demo/aegismcp", json.RawMessage(`{"title":"test"}`),
		[]string{"data_abc"}, []string{"sha256-123"},
		1, "cap-writer",
	)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if c.Status != approval.StatusPending {
		t.Errorf("expected pending, got %s", c.Status)
	}

	// Approve it.
	if err := eng.Approve(c.ID); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// Consume it once — should succeed.
	consumed, err := eng.Consume(c.ID)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if consumed.Status != approval.StatusConsumed {
		t.Errorf("expected consumed, got %s", consumed.Status)
	}

	// Consume again — must be rejected (replay prevention).
	_, err = eng.Consume(c.ID)
	if err == nil {
		t.Error("expected error on replay consume, got nil — replay not prevented")
	}
}

func TestApprovalExpiry(t *testing.T) {
	eng := approval.NewEngine(1 * time.Millisecond) // very short TTL
	c, _ := eng.Create("developer", "ctx-2", "aegis_publish_issue", "mockapi",
		"issue.create", "demo/x", json.RawMessage(`{}`), nil, nil, 1, "cap-writer")
	time.Sleep(10 * time.Millisecond)
	if err := eng.Approve(c.ID); err == nil {
		t.Error("expected error approving expired challenge, got nil")
	}
}

func TestCannotConsumeWithoutApproval(t *testing.T) {
	eng := newTestEngine()
	c, _ := eng.Create("developer", "ctx-3", "tool", "mockapi",
		"issue.create", "demo/x", json.RawMessage(`{}`), nil, nil, 1, "cap")
	_, err := eng.Consume(c.ID)
	if err == nil {
		t.Error("expected error consuming un-approved challenge")
	}
}

func TestDeniedChallenge(t *testing.T) {
	eng := newTestEngine()
	c, _ := eng.Create("developer", "ctx-4", "tool", "mockapi",
		"issue.create", "demo/x", json.RawMessage(`{}`), nil, nil, 1, "cap")
	if err := eng.Deny(c.ID); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	_, err := eng.Consume(c.ID)
	if err == nil {
		t.Error("expected error consuming denied challenge")
	}
}
