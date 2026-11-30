package telemetry_test

import (
	"context"
	"database/sql"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"path/filepath"
	"sync"
	"testing"
)

func TestStartupDetectsPreviouslyUnhashedFieldTampering(t *testing.T) {
	for _, field := range []string{"policy_version", "redacted_reason", "approval_ref", "provenance_ref", "decision", "execution_mode", "latency_ms", "protection_boundary"} {
		t.Run(field, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.db")
			store, err := telemetry.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Record(context.Background(), &telemetry.Event{EventType: telemetry.EventAuthDecision, Principal: "fixture", PolicyVersion: 1}); err != nil {
				t.Fatal(err)
			}
			store.Close()
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec("UPDATE audit_events SET " + field + "='99'"); err != nil {
				db.Close()
				t.Fatal(err)
			}
			db.Close()
			reopened, err := telemetry.Open(path)
			if err == nil {
				reopened.Close()
				t.Fatal("tampered audit accepted at startup")
			}
		})
	}
}

func TestIntentAndAuditAppendRollBackTogether(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	store, err := telemetry.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(FAIL,'synthetic storage failure'); END;`); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordIntent(context.Background(), "fixture", "fixture", "write", "issue.create", "demo/repo"); err == nil {
		t.Fatal("audit failure ignored")
	}
	var n int
	if err = db.QueryRow(`SELECT COUNT(*) FROM execution_intents`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("intent escaped rollback: n=%d err=%v", n, err)
	}
}

func TestConcurrentAppendsAndSingleOutcome(t *testing.T) {
	store, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	var wg sync.WaitGroup
	fail := make(chan error, 30)
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.Record(ctx, &telemetry.Event{EventType: telemetry.EventAuthDecision, Principal: "synthetic"}); err != nil {
				fail <- err
			}
		}()
	}
	wg.Wait()
	close(fail)
	for err := range fail {
		t.Fatal(err)
	}
	if ok, err := store.VerifyIntegrity(ctx); err != nil || !ok {
		t.Fatalf("integrity=%v err=%v", ok, err)
	}
	if err := store.RecordIntent(ctx, "once", "synthetic", "write", "issue.create", "demo/repo"); err != nil {
		t.Fatal(err)
	}
	if err := store.ReconcileOutcome(ctx, "once", "COMPLETED", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.ReconcileOutcome(ctx, "once", "FAILED", ""); err == nil {
		t.Fatal("completed outcome overwritten")
	}
}
