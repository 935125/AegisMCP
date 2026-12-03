package identity_test

import (
	"github.com/intern_ali/aegismcp/internal/identity"
	"sync"
	"testing"
	"time"
)

func TestSessionIdentitySnapshotCannotChangeResumptionBinding(t *testing.T) {
	sm := identity.NewSessionManager()
	ac, err := sm.CreateSession(identity.RuntimeIdentity{WorkspaceID: "owned-workspace"}, "developer", "synthetic", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, snapshot, err := sm.GetSession(ac.ID)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.WorkspaceID = "substituted-workspace"
	if _, err := sm.ResumeSession(ac.ID, "developer", "substituted-workspace"); err == nil {
		t.Fatal("returned identity pointer changed trusted session binding")
	}
}

func TestConcurrentSessionResumptionPreservesExposureAndRevocation(t *testing.T) {
	sm := identity.NewSessionManager()
	ac, err := sm.CreateSession(identity.RuntimeIdentity{WorkspaceID: "owned-workspace"}, "developer", "synthetic", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := sm.IssueResumptionTicket(ac.ID)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resumed, err := sm.ResumeSessionWithTicket(ac.ID, ticket, "developer", "owned-workspace")
			if err != nil || resumed != ac {
				t.Error("valid concurrent resumption failed")
				return
			}
			resumed.ElevateTaint(identity.ClassConfidential)
			_, snapshot, err := sm.GetSession(ac.ID)
			if err != nil {
				t.Error(err)
				return
			}
			snapshot.WorkspaceID = "local-copy"
		}()
	}
	wg.Wait()
	if ac.GetTaintClassification() != identity.ClassConfidential {
		t.Fatal("exposure lost across reconnect")
	}
	if err := sm.Revoke(ac.ID, "synthetic revocation"); err != nil {
		t.Fatal(err)
	}
	if _, err := sm.ResumeSessionWithTicket(ac.ID, ticket, "developer", "owned-workspace"); err == nil {
		t.Fatal("revoked session resumed")
	}
}
