package telemetry

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentVaultAuthorityInventoryUsesDurableReservations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r := Reservation{ExecutionID: "owned-reservation", Principal: "agent", ContextID: "context", WorkspaceID: "owned-workspace", Tool: "typed-tool", Provider: "mock", Action: "read", Resource: "owner/repo", Origin: "mock://fixture", ArgsDigest: strings.Repeat("a", 64), CredentialVersion: 7, PolicyVersion: 2, ExpiresAt: time.Now().Add(time.Minute)}
	if err := store.ReserveExecution(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	store.Close()
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	records, err := store.RecentExecutionAuthorities(context.Background(), "owned-workspace", 100)
	if err != nil || len(records) != 1 || records[0].ExecutionID != r.ExecutionID || records[0].RemainingUses != 0 || records[0].CredentialVersion != 7 {
		t.Fatal("durable authority view lost its immutable reservation")
	}
	if err := store.ReserveExecution(context.Background(), r); err == nil {
		t.Fatal("inventory made consumed authority reusable")
	}
	other, err := store.RecentExecutionAuthorities(context.Background(), "other-workspace", 100)
	if err != nil || len(other) != 0 {
		t.Fatal("workspace query exposed another workspace")
	}
	if _, err := store.RecentExecutionAuthorities(context.Background(), "owned-workspace", 101); err == nil {
		t.Fatal("unbounded authority query accepted")
	}
}
