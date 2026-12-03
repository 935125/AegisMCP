package pipeline

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
	_ "modernc.org/sqlite"
)

func TestSecurityGraphRecordingAndIncidentReconstruction(t *testing.T) {
	graph := NewSecurityGraph(1000)

	// Construct an operation envelope representing a blocked leak attempt
	env := NewEnvelope(
		"op-leak-attempt-1", "corr-leak-1",
		"developer", "agent-analyst", "", "workspace-finance", "ctx-finance",
		identity.ClassConfidential,
		"aegis_publish_issue", "github", "issue.create", "demo/repo", "POST",
		json.RawMessage(`{"title":"leak"}`),
		time.Now().Add(10*time.Second),
	)
	env.SetDestination("https://api.github.com/repos/demo/repo/issues")
	env.DataObjectRefs = []string{"data_financial_records_2026"}
	env.SetPolicyDetails(1, "cap-github", identity.ClassConfidential)
	_ = env.Transition(StateDenied, "Information flow transfer prohibited: confidential data cannot be exported to public destination")

	// Record in SecurityGraph: credential accessed = false, transmitted = false
	graph.RecordOperation(env, "DATA_FLOW_DENIED", "Information flow transfer prohibited", false, false)

	// 1. Verify Nodes & Edges
	nodes, edges := graph.Query(50)
	if len(nodes) < 5 {
		t.Fatalf("expected at least 5 graph nodes (agent, ctx, tool, obj, dest, dec), got %d", len(nodes))
	}
	if len(edges) < 4 {
		t.Fatalf("expected at least 4 edges, got %d", len(edges))
	}

	// 2. Verify Incident Reconstruction
	incident, found := graph.GetIncident("op-leak-attempt-1")
	if !found {
		t.Fatalf("expected incident trace for operation op-leak-attempt-1")
	}

	if incident.OriginalDataSource != "data_financial_records_2026" {
		t.Errorf("expected original data source data_financial_records_2026, got %s", incident.OriginalDataSource)
	}
	if incident.Classification != identity.ClassConfidential {
		t.Errorf("expected classification %s, got %s", identity.ClassConfidential, incident.Classification)
	}
	if incident.RequestedDestination != "https://api.github.com/repos/demo/repo/issues" {
		t.Errorf("expected destination https://api.github.com/repos/demo/repo/issues, got %s", incident.RequestedDestination)
	}
	if incident.CredentialAccessed {
		t.Errorf("expected CredentialAccessed to be false (blocked before broker lease)")
	}
	if incident.RequestTransmitted {
		t.Errorf("expected RequestTransmitted to be false (blocked before dispatch)")
	}
}

func TestSecurityGraphSQLitePersistenceAndRestartRecovery(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_graph.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("failed to open sqlite: %v", err)
	}
	defer db.Close()

	graph1 := NewSecurityGraph(1000)
	if err := graph1.AttachStore(db); err != nil {
		t.Fatalf("AttachStore failed: %v", err)
	}

	env := NewEnvelope(
		"op-persist-1", "corr-p-1",
		"developer", "agent-persist", "", "workspace-persist", "ctx-persist",
		identity.ClassConfidential,
		"aegis_publish_issue", "github", "issue.create", "demo/repo", "POST",
		json.RawMessage(`{"title":"test-persist"}`),
		time.Now().Add(10*time.Second),
	)
	env.SetDestination("https://api.github.com/repos/demo/repo/issues")
	env.DataObjectRefs = []string{"data_vault_secret"}
	_ = env.Transition(StateDenied, "DLP blocked leak attempt")

	if err := graph1.RecordOperation(env, "DLP_VIOLATION", "DLP blocked leak attempt", false, false); err != nil {
		t.Fatal(err)
	}

	// Simulate daemon restart: create brand-new graph2 and attach the same db
	graph2 := NewSecurityGraph(1000)
	if err := graph2.AttachStore(db); err != nil {
		t.Fatalf("AttachStore graph2 failed: %v", err)
	}

	nodes, edges := graph2.Query(100)
	if len(nodes) < 5 {
		t.Fatalf("expected recovered nodes >= 5, got %d", len(nodes))
	}
	if len(edges) < 4 {
		t.Fatalf("expected recovered edges >= 4, got %d", len(edges))
	}

	incident, ok := graph2.GetIncident("op-persist-1")
	if !ok {
		t.Fatalf("expected incident op-persist-1 to be recovered from SQLite")
	}
	if incident.OriginalDataSource != "data_vault_secret" {
		t.Errorf("expected original data source data_vault_secret, got %s", incident.OriginalDataSource)
	}
	if incident.Explanation != "DLP blocked leak attempt" {
		t.Errorf("expected explanation 'DLP blocked leak attempt', got %s", incident.Explanation)
	}
	if incident.Classification != identity.ClassConfidential {
		t.Fatal("classification changed after graph recovery")
	}
}

func TestSecurityGraphWriteFailureDoesNotPublishPartialEvidence(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "graph.db"))
	if err != nil {
		t.Fatal(err)
	}
	g := NewSecurityGraph(100)
	if err := g.AttachStore(db); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	env := NewEnvelope("write-failure", "", "developer", "agent", "", "workspace", "ctx", identity.ClassPublic, "tool", "fixture", "read", "fixture", "CALL", json.RawMessage(`{}`), time.Now().Add(time.Minute))
	if err := g.RecordOperation(env, "DENIED", "fixture", false, false); err == nil {
		t.Fatal("closed graph database accepted durable evidence")
	}
	nodes, edges := g.Query(100)
	if len(nodes) != 0 || len(edges) != 0 {
		t.Fatal("failed transaction exposed partial graph evidence")
	}
}
