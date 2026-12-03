package telemetry_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func TestClosedDatabaseBackupRestoresVerifiedAudit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "original.db")
	s, err := telemetry.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.Record(ctx, &telemetry.Event{EventType: telemetry.EventAuthDecision, Principal: "synthetic-owner", DecisionCode: "DEFAULT_DENY"}); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "restored.db")
	if err := os.WriteFile(backup, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path, backup} {
		restored, err := telemetry.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		events, err := restored.Query(ctx, 100, 0, "", "")
		if err != nil || len(events) != 1 || events[0].Principal != "synthetic-owner" {
			restored.Close()
			t.Fatal("backup changed audit evidence")
		}
		if ok, err := restored.VerifyIntegrity(ctx); err != nil || !ok {
			restored.Close()
			t.Fatal("restored audit integrity invalid")
		}
		if err := restored.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDatabaseDurabilitySettingsAndObservedQueryPlan(t *testing.T) {
	s, err := telemetry.Open(filepath.Join(t.TempDir(), "fixture.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var mode string
	var sync, foreignKeys, busy int
	if s.DB().QueryRow("PRAGMA journal_mode").Scan(&mode) != nil || mode != "wal" {
		t.Fatal("WAL unavailable")
	}
	if s.DB().QueryRow("PRAGMA synchronous").Scan(&sync) != nil || sync != 2 {
		t.Fatal("FULL durability unavailable")
	}
	if s.DB().QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys) != nil || foreignKeys != 1 {
		t.Fatal("foreign key enforcement unavailable")
	}
	if s.DB().QueryRow("PRAGMA busy_timeout").Scan(&busy) != nil || busy != 5000 {
		t.Fatal("busy timeout unavailable")
	}
	rows, err := s.DB().Query("EXPLAIN QUERY PLAN SELECT id FROM audit_events WHERE decision=? ORDER BY id DESC LIMIT 100", "DENIED")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, aux int
		var detail string
		if err := rows.Scan(&id, &parent, &aux, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(plan, "; ")
	t.Logf("observed SQLite plan: %s", joined)
	if !strings.Contains(joined, "idx_decision") {
		t.Fatal("expected existing decision index not used")
	}
}

func TestCorruptAndUnavailableDatabaseFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt.db")
	if err := os.WriteFile(path, []byte("SYNTHETIC INVALID SQLITE DATABASE"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := telemetry.Open(path); err == nil {
		s.Close()
		t.Fatal("corrupt database accepted")
	}
	if s, err := telemetry.Open(filepath.Join(dir, "missing-parent", "state.db")); err == nil {
		s.Close()
		t.Fatal("unavailable storage accepted")
	}
}
