package identity_test

import (
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

func TestSessionCreationAndLifecycle(t *testing.T) {
	sm := identity.NewSessionManager()

	ident := identity.RuntimeIdentity{
		AgentID:         "antigravity-worker-1",
		AgentInstanceID: "inst-abc-123",
		TransportID:     "stdio",
		Process:         identity.CurrentProcessIdentity(),
		WorkspaceID:     "d:/AegisMCP",
		PolicyVersion:   1,
	}

	// 1. Valid creation
	ac, err := sm.CreateSession(ident, "developer", "Alice", time.Hour)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if ac.ID == "" || len(ac.ID) < 10 {
		t.Errorf("unexpected session ID format: %q", ac.ID)
	}
	if sm.ActiveSessionCount() != 1 {
		t.Errorf("expected 1 active session, got %d", sm.ActiveSessionCount())
	}

	// 2. Retrieval
	retrievedAc, retrievedIdent, err := sm.GetSession(ac.ID)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if retrievedAc.ID != ac.ID {
		t.Errorf("ID mismatch: got %q, want %q", retrievedAc.ID, ac.ID)
	}
	if retrievedIdent.AgentID != "antigravity-worker-1" {
		t.Errorf("agent ID mismatch: got %q", retrievedIdent.AgentID)
	}

	// 3. Reconnect taint survival
	ac.ElevateTaint(identity.ClassConfidential)
	resumed, err := sm.ResumeSession(ac.ID, "developer", "d:/AegisMCP")
	if err != nil {
		t.Fatalf("ResumeSession failed: %v", err)
	}
	if resumed.GetTaintClassification() != identity.ClassConfidential {
		t.Errorf("expected taint to survive reconnect: got %v", resumed.GetTaintClassification())
	}

	// 4. Cross-principal substitution rejected
	_, err = sm.ResumeSession(ac.ID, "attacker", "d:/AegisMCP")
	if err == nil {
		t.Fatal("SECURITY FAILURE: resumed session under different principal")
	}

	// 5. Cross-workspace substitution rejected
	_, err = sm.ResumeSession(ac.ID, "developer", "d:/OtherWorkspace")
	if err == nil {
		t.Fatal("SECURITY FAILURE: resumed session under different workspace")
	}

	// 6. Revocation invalidates session
	if err := sm.Revoke(ac.ID, "Agent completed mission"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	_, _, err = sm.GetSession(ac.ID)
	if err == nil {
		t.Fatal("expected GetSession to fail on revoked session")
	}
	_, err = sm.ResumeSession(ac.ID, "developer", "d:/AegisMCP")
	if err == nil {
		t.Fatal("expected ResumeSession to fail on revoked session")
	}
	if sm.ActiveSessionCount() != 0 {
		t.Errorf("expected 0 active sessions after revocation, got %d", sm.ActiveSessionCount())
	}
}

func TestSessionExpiration(t *testing.T) {
	sm := identity.NewSessionManager()
	ident := identity.RuntimeIdentity{
		AgentID:     "temp-agent",
		TransportID: "http",
		WorkspaceID: "d:/AegisMCP",
	}

	ac, err := sm.CreateSession(ident, "developer", "Bob", 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(20 * time.Millisecond)
	_, _, err = sm.GetSession(ac.ID)
	if err == nil {
		t.Fatal("expected GetSession to reject expired session")
	}
}
