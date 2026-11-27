package replay_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/replay"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func TestReplaySideEffectFree(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "aegis-replay-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "replay_test.db")
	store, err := telemetry.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()

	// Seed historical decisions into audit store
	_ = store.Record(ctx, &telemetry.Event{
		EventType:    telemetry.EventAuthDecision,
		Principal:    "developer",
		Tool:         "aegis_read_document",
		Action:       "document.read",
		Resource:     "demo/public-doc",
		Provider:     "mockapi",
		DecisionCode: "ALLOWED",
		Allowed:      true,
	})

	_ = store.Record(ctx, &telemetry.Event{
		EventType:    telemetry.EventAuthDecision,
		Principal:    "developer",
		Tool:         "aegis_publish_issue",
		Action:       "issue.create",
		Resource:     "restricted/repo",
		Provider:     "mockapi",
		DecisionCode: "DEFAULT_DENY",
		Allowed:      false,
	})

	repEngine := replay.New(store)

	// Candidate Policy 1: Same policy -> outcomes unchanged
	cand1 := &policy.PolicyFile{
		Version: 2,
		Default: "deny",
		Capabilities: []policy.Capability{
			{
				ID:        "reader",
				Principal: "developer",
				Provider:  "mockapi",
				Actions:   []string{"document.read"},
				Resources: []string{"demo/public-doc"},
			},
		},
	}

	report1, err := repEngine.Simulate(ctx, cand1)
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	if report1.TotalEvents != 2 {
		t.Errorf("expected 2 total events, got %d", report1.TotalEvents)
	}
	if report1.Unchanged != 2 {
		t.Errorf("expected 2 unchanged events, got %d", report1.Unchanged)
	}
	if len(report1.Diffs) != 0 {
		t.Errorf("expected 0 diffs, got %d", len(report1.Diffs))
	}

	// Candidate Policy 2: Expands permissions to include restricted/repo -> DENIED_TO_ALLOWED
	cand2 := &policy.PolicyFile{
		Version: 3,
		Default: "deny",
		Capabilities: []policy.Capability{
			{
				ID:        "reader",
				Principal: "developer",
				Provider:  "mockapi",
				Actions:   []string{"document.read"},
				Resources: []string{"demo/public-doc"},
			},
			{
				ID:        "writer",
				Principal: "developer",
				Provider:  "mockapi",
				Actions:   []string{"issue.create"},
				Resources: []string{"restricted/repo"},
			},
		},
	}

	report2, err := repEngine.Simulate(ctx, cand2)
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	if report2.DeniedToAllowed != 1 {
		t.Errorf("expected 1 DENIED_TO_ALLOWED, got %d", report2.DeniedToAllowed)
	}
	if len(report2.Diffs) != 1 || report2.Diffs[0].Classification != "DENIED_TO_ALLOWED" {
		t.Errorf("expected diff classification DENIED_TO_ALLOWED, got %v", report2.Diffs)
	}
}
