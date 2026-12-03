package pipeline

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

func TestGraphRetentionAndWorkspaceQueriesRemainBoundedAfterRestart(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "graph.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	g := NewSecurityGraph(12)
	if err := g.AttachStore(db); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		ws := "workspace-a"
		if i%2 == 0 {
			ws = "workspace-b"
		}
		env := NewEnvelope(fmt.Sprintf("op-%d", i), "", "developer", "agent", "", ws, "ctx-"+ws, identity.ClassPublic, "tool", "fixture", "read", "fixture", "CALL", json.RawMessage(`{}`), time.Now().Add(time.Minute))
		_ = env.Transition(StateDenied, "fixture denial")
		if err := g.RecordOperation(env, "DENIED", "fixture denial", false, false); err != nil {
			t.Fatal(err)
		}
	}
	var nodes, edges int
	if err := db.QueryRow(`SELECT COUNT(*) FROM causal_graph_nodes`).Scan(&nodes); err != nil || nodes > 12 {
		t.Fatal("persistent node retention exceeded")
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM causal_graph_edges`).Scan(&edges); err != nil || edges > 24 {
		t.Fatal("persistent edge retention exceeded")
	}
	recovered := NewSecurityGraph(12)
	if err := recovered.AttachStore(db); err != nil {
		t.Fatal(err)
	}
	for _, graph := range []*SecurityGraph{g, recovered} {
		ns, es := graph.QueryWorkspace("workspace-a", 100)
		selected := map[string]bool{}
		for _, node := range ns {
			if node.WorkspaceID != "workspace-a" {
				t.Fatal("cross-workspace graph node disclosed")
			}
			selected[node.ID] = true
		}
		for _, edge := range es {
			if !selected[edge.From] || !selected[edge.To] {
				t.Fatal("query returned dangling or cross-workspace edge")
			}
		}
	}
}
