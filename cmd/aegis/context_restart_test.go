package main

import (
	"testing"

	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
)

func TestCustomWorkspaceContextSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	r := identity.NewResolver(config.ModeBroker)
	first, err := durableWorkspaceContext(dir, r, "synthetic-custom-workspace")
	if err != nil {
		t.Fatal(err)
	}
	second, err := durableWorkspaceContext(dir, r, "synthetic-custom-workspace")
	if err != nil {
		t.Fatalf("custom workspace restart failed: %v", err)
	}
	if first.ID != second.ID || second.WorkspaceID != first.WorkspaceID || second.GetTaintClassification() != identity.ClassRestricted {
		t.Fatal("restart must preserve owner and conservative exposure")
	}
	if _, err := durableWorkspaceContext(dir, r, "another-workspace"); err == nil {
		t.Fatal("cross-workspace restart allowed")
	}
}
