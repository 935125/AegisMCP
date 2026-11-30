package pipeline

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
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
