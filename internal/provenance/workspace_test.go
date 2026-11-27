package provenance_test

import (
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/provenance"
)

func TestWorkspaceBoundaryIsolation(t *testing.T) {
	wm := provenance.NewWorkspaceManager()

	wsProd := &provenance.WorkspaceBoundary{
		ID:                  "workspace-finance",
		RootPath:            "d:/FinanceData",
		AllowedDestinations: []string{"internal-ledger.corp"},
		MaxClassification:   identity.ClassRestricted,
		AllowCrossWorkspace: false, // Strict boundary
	}
	wsDev := &provenance.WorkspaceBoundary{
		ID:                  "workspace-sandbox",
		RootPath:            "d:/DevSandbox",
		AllowedDestinations: []string{"*"},
		MaxClassification:   identity.ClassPublic,
		AllowCrossWorkspace: true,
	}

	_ = wm.RegisterWorkspace(wsProd)
	_ = wm.RegisterWorkspace(wsDev)

	// 1. Same-workspace transfer is allowed
	if err := wm.EvaluateWorkspaceFlow("workspace-finance", "workspace-finance"); err != nil {
		t.Errorf("expected same workspace flow to be allowed: %v", err)
	}

	// 2. Cross-workspace transfer from finance is BLOCKED
	err := wm.EvaluateWorkspaceFlow("workspace-finance", "workspace-sandbox")
	if err == nil {
		t.Fatal("SECURITY FAILURE: cross-workspace transfer allowed from isolated finance workspace")
	}

	// 3. Destination clearance check
	err = wm.EvaluateDestinationClearance("workspace-finance", "internal-ledger.corp", identity.ClassConfidential)
	if err != nil {
		t.Errorf("expected internal-ledger.corp to be cleared: %v", err)
	}

	err = wm.EvaluateDestinationClearance("workspace-finance", "public-pastebin.com", identity.ClassConfidential)
	if err == nil {
		t.Fatal("SECURITY FAILURE: public-pastebin.com was cleared for confidential finance data")
	}
}

func TestDeclassificationAuditLog(t *testing.T) {
	wm := provenance.NewWorkspaceManager()

	rec := provenance.DeclassificationRecord{
		ID:            "decl_101",
		ParentHandle:  "data_abcdef",
		NewHandle:     "data_123456",
		Principal:     "security-officer-alice",
		OriginalClass: identity.ClassConfidential,
		TargetClass:   identity.ClassPublic,
		Justification: "Public marketing report release approval ticket MKT-99",
		Timestamp:     time.Now().UTC(),
		PolicyVersion: 1,
	}

	wm.RecordDeclassification(rec)
	logs := wm.Declassifications()
	if len(logs) != 1 {
		t.Fatalf("expected 1 declassification log, got %d", len(logs))
	}
	if logs[0].Justification != rec.Justification {
		t.Errorf("justification mismatch: got %q, want %q", logs[0].Justification, rec.Justification)
	}
}
