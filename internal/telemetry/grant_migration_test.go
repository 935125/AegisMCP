package telemetry

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentVaultGrantMigrationPreservesUsageAndAudit(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r := Reservation{GrantID: "synthetic-grant", GrantMaxUses: 1, ExecutionID: "first", Principal: "agent", ContextID: "context", WorkspaceID: "workspace", ArgsDigest: strings.Repeat("a", 64), PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.ReserveExecution(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DROP INDEX idx_reservation_grant; DROP TABLE schema_migrations;"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.VerifyReservations(ctx); err != nil {
		t.Fatal(err)
	}
	var migrations int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version=1 AND name='agentvault_reservation_grant_index'").Scan(&migrations); err != nil || migrations != 1 {
		t.Fatal("idempotent grant migration missing")
	}
	used, err := s.GrantUsage(ctx, r.GrantID)
	if err != nil || used != 1 {
		t.Fatal("restart or migration reset consumed usage")
	}
	r.ExecutionID = "second"
	if err := s.ReserveExecution(ctx, r); err == nil {
		t.Fatal("recovered grant quota exceeded")
	}
	if ok, err := s.VerifyIntegrity(ctx); err != nil || !ok {
		t.Fatal("migration damaged audit chain")
	}
}
