package telemetry_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func TestIntentPreLoggingAndCrashRecovery(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "aegis-telemetry-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "telemetry_test.db")
	ctx := context.Background()

	// 1. Initial process: logs an intent, then simulates crash before outcome reconciliation
	store1, err := telemetry.Open(dbPath)
	if err != nil {
		t.Fatalf("Open store1: %v", err)
	}

	intentID := "intent_test_123"
	err = store1.RecordIntent(ctx, intentID, "developer", "aegis_publish_issue", "issue.create", "demo/repo")
	if err != nil {
		t.Fatalf("RecordIntent: %v", err)
	}

	// Close store1 simulating process termination / crash without reconcile
	store1.Close()

	// 2. Restart process: Open must automatically detect orphaned PENDING intent and mark INDETERMINATE
	store2, err := telemetry.Open(dbPath)
	if err != nil {
		t.Fatalf("Open store2 (restart): %v", err)
	}
	defer store2.Close()

	// Check integrity of hash chain
	intact, err := store2.VerifyIntegrity(ctx)
	if err != nil || !intact {
		t.Fatalf("Hash chain integrity check failed after crash recovery: intact=%v, err=%v", intact, err)
	}

	events, err := store2.Query(ctx, 10, 0, "", "")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}

	// Verify CRASH_RECOVERY event exists
	foundCrashEvent := false
	for _, ev := range events {
		if ev.EventType == telemetry.EventCrashRecovery {
			foundCrashEvent = true
			break
		}
	}
	if !foundCrashEvent {
		t.Error("expected EventCrashRecovery audit event after restart with pending intent")
	}
}
