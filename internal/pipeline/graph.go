package pipeline

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/identity"
)

// NodeType categorizes entities in the operation-level security graph.
type NodeType string

const (
	NodeAgent       NodeType = "AGENT"
	NodeContext     NodeType = "CONTEXT"
	NodeTool        NodeType = "TOOL"
	NodeDataObject  NodeType = "DATA_OBJECT"
	NodeTransform   NodeType = "TRANSFORMATION"
	NodeCredential  NodeType = "CREDENTIAL"
	NodeDestination NodeType = "DESTINATION"
	NodeApproval    NodeType = "APPROVAL"
	NodeDecision    NodeType = "DECISION"
)

// EdgeType distinguishes causal dependencies from inferred relationships.
type EdgeType string

const (
	EdgeCausal   EdgeType = "CAUSAL"   // Formally established by runtime tracking
	EdgeInferred EdgeType = "INFERRED" // Inferred from temporal or contextual correlation
)

// GraphNode is a single vertex in the security graph.
type GraphNode struct {
	WorkspaceID    string                  `json:"workspace_id"`
	ID             string                  `json:"id"`
	Type           NodeType                `json:"type"`
	Label          string                  `json:"label"`
	Classification identity.Classification `json:"classification,omitempty"`
	Timestamp      time.Time               `json:"timestamp"`
	Metadata       map[string]interface{}  `json:"metadata,omitempty"`
}

// GraphEdge is a directed edge connecting two entities.
type GraphEdge struct {
	From        string   `json:"from"`
	To          string   `json:"to"`
	Relation    string   `json:"relation"`
	Type        EdgeType `json:"type"`
	OperationID string   `json:"operation_id,omitempty"`
}

// IncidentTrace reconstructs the causal chain of an enforcement event or blocked transfer.
type IncidentTrace struct {
	WorkspaceID          string                  `json:"workspace_id"`
	OperationID          string                  `json:"operation_id"`
	OriginalDataSource   string                  `json:"original_data_source"`
	Classification       identity.Classification `json:"classification"`
	TransformationPath   []string                `json:"transformation_path"`
	RequestedDestination string                  `json:"requested_destination"`
	DestinationClearance string                  `json:"destination_clearance"`
	ViolatedPolicy       string                  `json:"violated_policy"`
	CredentialAccessed   bool                    `json:"credential_accessed"`
	RequestTransmitted   bool                    `json:"request_transmitted"`
	Explanation          string                  `json:"explanation"`
	Nodes                []GraphNode             `json:"nodes"`
	Edges                []GraphEdge             `json:"edges"`
}

// SecurityGraph maintains the operation-level causal security graph with persistent SQLite backing.
type SecurityGraph struct {
	mu        sync.RWMutex
	db        *sql.DB
	nodes     map[string]GraphNode
	edges     []GraphEdge
	incidents map[string]*IncidentTrace
	maxNodes  int
}

// NewSecurityGraph creates a bounded SecurityGraph instance.
func NewSecurityGraph(maxNodes int) *SecurityGraph {
	if maxNodes <= 0 {
		maxNodes = 5000
	}
	return &SecurityGraph{
		nodes:     make(map[string]GraphNode),
		incidents: make(map[string]*IncidentTrace),
		maxNodes:  maxNodes,
	}
}

// AttachStore connects the security graph to a persistent SQLite database and loads historical state.
func (g *SecurityGraph) AttachStore(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("security graph: cannot attach nil database")
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.db = db

	// Initialize tables
	schema := `
	CREATE TABLE IF NOT EXISTS causal_graph_nodes (
		id TEXT PRIMARY KEY,
		type TEXT NOT NULL,
		label TEXT NOT NULL,
		classification TEXT,
		timestamp TEXT NOT NULL,
		metadata_json TEXT
	);
	CREATE TABLE IF NOT EXISTS causal_graph_edges (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		from_node TEXT NOT NULL,
		to_node TEXT NOT NULL,
		relation TEXT NOT NULL,
		edge_type TEXT NOT NULL,
		operation_id TEXT,
		created_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS causal_incidents (
		operation_id TEXT PRIMARY KEY,
		original_data_source TEXT,
		classification TEXT,
		requested_destination TEXT,
		destination_clearance TEXT,
		violated_policy TEXT,
		credential_accessed INTEGER,
		request_transmitted INTEGER,
		explanation TEXT,
		nodes_json TEXT,
		edges_json TEXT,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_graph_edge_op ON causal_graph_edges(operation_id);
	CREATE INDEX IF NOT EXISTS idx_graph_edge_from ON causal_graph_edges(from_node);
	CREATE INDEX IF NOT EXISTS idx_graph_edge_to ON causal_graph_edges(to_node);
	`
	if _, err := g.db.Exec(schema); err != nil {
		return fmt.Errorf("security graph migration: %w", err)
	}

	// Load existing nodes into memory
	nodeRows, err := g.db.Query(`SELECT id, type, label, classification, timestamp, metadata_json FROM causal_graph_nodes ORDER BY timestamp DESC LIMIT ?`, g.maxNodes)
	if err == nil {
		defer nodeRows.Close()
		for nodeRows.Next() {
			var id, nodeType, label, classStr, tsStr string
			var metaJSON sql.NullString
			if err := nodeRows.Scan(&id, &nodeType, &label, &classStr, &tsStr, &metaJSON); err == nil {
				ts, err := time.Parse(time.RFC3339, tsStr)
				if err != nil {
					return fmt.Errorf("security graph: invalid node timestamp")
				}
				var meta map[string]interface{}
				if metaJSON.Valid && metaJSON.String != "" {
					if json.Unmarshal([]byte(metaJSON.String), &meta) != nil {
						return fmt.Errorf("security graph: invalid node metadata")
					}
				}
				c, err := parseStoredClassification(classStr)
				if err != nil {
					return fmt.Errorf("security graph: invalid node classification")
				}
				g.nodes[id] = GraphNode{
					WorkspaceID:    workspaceFromMetadata(meta),
					ID:             id,
					Type:           NodeType(nodeType),
					Label:          label,
					Classification: c,
					Timestamp:      ts,
					Metadata:       meta,
				}
			} else {
				return fmt.Errorf("security graph: invalid node record: %w", err)
			}
		}
		if err := nodeRows.Err(); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("security graph: node recovery failed: %w", err)
	}

	// Load existing edges into memory
	edgeRows, err := g.db.Query(`SELECT from_node, to_node, relation, edge_type, operation_id FROM causal_graph_edges ORDER BY id DESC LIMIT ?`, g.maxNodes*2)
	if err == nil {
		defer edgeRows.Close()
		for edgeRows.Next() {
			var fromNode, toNode, rel, edgeType string
			var opID sql.NullString
			if err := edgeRows.Scan(&fromNode, &toNode, &rel, &edgeType, &opID); err == nil {
				g.edges = append(g.edges, GraphEdge{
					From:        fromNode,
					To:          toNode,
					Relation:    rel,
					Type:        EdgeType(edgeType),
					OperationID: opID.String,
				})
			} else {
				return fmt.Errorf("security graph: invalid edge record: %w", err)
			}
		}
		if err := edgeRows.Err(); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("security graph: edge recovery failed: %w", err)
	}

	// Load existing incidents into memory
	incRows, err := g.db.Query(`SELECT operation_id, original_data_source, classification, requested_destination, destination_clearance, violated_policy, credential_accessed, request_transmitted, explanation, nodes_json, edges_json FROM causal_incidents ORDER BY created_at DESC LIMIT 500`)
	if err == nil {
		defer incRows.Close()
		for incRows.Next() {
			var opID, origSrc, classStr, reqDest, destClr, violPol, expl string
			var credAcc, reqTrans int
			var nodesJSON, edgesJSON sql.NullString
			if err := incRows.Scan(&opID, &origSrc, &classStr, &reqDest, &destClr, &violPol, &credAcc, &reqTrans, &expl, &nodesJSON, &edgesJSON); err == nil {
				var nodes []GraphNode
				var edges []GraphEdge
				if nodesJSON.Valid {
					if json.Unmarshal([]byte(nodesJSON.String), &nodes) != nil {
						return fmt.Errorf("security graph: invalid incident nodes")
					}
				}
				if edgesJSON.Valid {
					if json.Unmarshal([]byte(edgesJSON.String), &edges) != nil {
						return fmt.Errorf("security graph: invalid incident edges")
					}
				}
				incClass, err := parseStoredClassification(classStr)
				if err != nil {
					return fmt.Errorf("security graph: invalid incident classification")
				}
				g.incidents[opID] = &IncidentTrace{
					WorkspaceID: func() string {
						if len(nodes) > 0 && nodes[0].WorkspaceID != "" {
							return nodes[0].WorkspaceID
						}
						return "workspace-default"
					}(),
					OperationID:          opID,
					OriginalDataSource:   origSrc,
					Classification:       incClass,
					RequestedDestination: reqDest,
					DestinationClearance: destClr,
					ViolatedPolicy:       violPol,
					CredentialAccessed:   credAcc == 1,
					RequestTransmitted:   reqTrans == 1,
					Explanation:          expl,
					Nodes:                nodes,
					Edges:                edges,
				}
			} else {
				return fmt.Errorf("security graph: invalid incident record: %w", err)
			}
		}
		if err := incRows.Err(); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("security graph: incident recovery failed: %w", err)
	}

	return nil
}

// RecordOperation records all causal nodes and edges for an authorized or denied operation envelope.
func (g *SecurityGraph) RecordOperation(env *SecurityEnvelope, decisionCode, reason string, transmitted, credAccessed bool) error {
	return g.RecordOperationWithReceipt(env, decisionCode, reason, transmitted, credAccessed, nil)
}

func (g *SecurityGraph) RecordOperationWithReceipt(env *SecurityEnvelope, decisionCode, reason string, transmitted, credAccessed bool, receipt *broker.ExecutionReceipt) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	newNodes := make([]GraphNode, 0, 6)
	newEdges := make([]GraphEdge, 0, 6)
	if env.WorkspaceIdentity == "" {
		return fmt.Errorf("security graph: trusted workspace required")
	}
	workspaceHash := sha256.Sum256([]byte(env.WorkspaceIdentity))
	scope := hex.EncodeToString(workspaceHash[:])

	// 1. Agent Node
	agentNodeID := fmt.Sprintf("agent:%s:%s", scope, env.LogicalAgentIdentity)
	agentNode := GraphNode{
		ID:        agentNodeID,
		Type:      NodeAgent,
		Label:     fmt.Sprintf("Agent: %s", env.LogicalAgentIdentity),
		Timestamp: env.CreatedAt,
	}
	newNodes = append(newNodes, agentNode)

	// 2. Context Node
	ctxNodeID := fmt.Sprintf("ctx:%s:%s", scope, env.AuthorizationContextID)
	ctxNode := GraphNode{
		ID:             ctxNodeID,
		Type:           NodeContext,
		Label:          fmt.Sprintf("Context: %s", env.AuthorizationContextID),
		Classification: env.ContextClassification,
		Timestamp:      env.CreatedAt,
	}
	newNodes = append(newNodes, ctxNode)

	e1 := GraphEdge{
		From:        agentNodeID,
		To:          ctxNodeID,
		Relation:    "INITIATED",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	}
	newEdges = append(newEdges, e1)

	// 3. Tool Operation Node
	toolNodeID := fmt.Sprintf("op:%s", env.OperationID)
	toolNode := GraphNode{
		ID:        toolNodeID,
		Type:      NodeTool,
		Label:     fmt.Sprintf("Tool: %s (%s)", env.ToolIdentity, env.Action),
		Timestamp: env.CreatedAt,
		Metadata: map[string]interface{}{
			"action":                env.Action,
			"resource":              env.Resource,
			"provider":              env.Provider,
			"tool":                  env.ToolIdentity,
			"principal":             env.TrustedPrincipal,
			"requested_destination": env.VerifiedDestination,
			"argument_bytes":        len(env.CanonicalArgs),
			"classification":        env.EffectiveClassification.String(),
		},
	}
	if receipt != nil && receipt.ExecutionID != "" {
		toolNode.Metadata["broker_execution_id"] = receipt.ExecutionID
		toolNode.Metadata["credential_grant_id"] = receipt.GrantID
	}
	newNodes = append(newNodes, toolNode)

	e2 := GraphEdge{
		From:        ctxNodeID,
		To:          toolNodeID,
		Relation:    "INVOKED",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	}
	newEdges = append(newEdges, e2)

	// 4. Data Object Nodes (if any consumed)
	for _, handle := range env.DataObjectRefs {
		objNodeID := fmt.Sprintf("obj:%s:%s", scope, handle)
		objNode := GraphNode{
			ID:             objNodeID,
			Type:           NodeDataObject,
			Label:          fmt.Sprintf("Object: %s", handle),
			Classification: env.EffectiveClassification,
			Timestamp:      env.CreatedAt,
		}
		newNodes = append(newNodes, objNode)

		eObj := GraphEdge{
			From:        objNodeID,
			To:          toolNodeID,
			Relation:    "REFERENCED_BY",
			Type:        EdgeCausal,
			OperationID: env.OperationID,
		}
		newEdges = append(newEdges, eObj)
	}

	// 5. Destination Node (if applicable)
	if env.VerifiedDestination != "" {
		destNodeID := fmt.Sprintf("dest:%s:%s", scope, env.VerifiedDestination)
		destNode := GraphNode{
			ID:        destNodeID,
			Type:      NodeDestination,
			Label:     fmt.Sprintf("Destination: %s", env.VerifiedDestination),
			Timestamp: env.CreatedAt,
		}
		newNodes = append(newNodes, destNode)

		eDest := GraphEdge{
			From:        toolNodeID,
			To:          destNodeID,
			Relation:    "TARGETS_DESTINATION",
			Type:        EdgeCausal,
			OperationID: env.OperationID,
		}
		newEdges = append(newEdges, eDest)
	}

	// 6. Decision Node
	decisionNodeID := fmt.Sprintf("dec:%s", env.OperationID)
	allowed := env.State == StateSucceeded || env.State == StateDispatched
	decNode := GraphNode{
		ID:        decisionNodeID,
		Type:      NodeDecision,
		Label:     fmt.Sprintf("Decision: %s", decisionCode),
		Timestamp: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"code":                        decisionCode,
			"reason":                      reason,
			"allowed":                     allowed,
			"execution_state":             env.State,
			"transmission_confirmed":      transmitted,
			"credential_access_confirmed": credAccessed,
			"processing_latency_ms":       time.Since(env.CreatedAt).Milliseconds(),
		},
	}
	newNodes = append(newNodes, decNode)

	eDec := GraphEdge{
		From:        toolNodeID,
		To:          decisionNodeID,
		Relation:    "EVALUATED_AS",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	}
	newEdges = append(newEdges, eDec)

	// 7. Reconstruct incident if denied or failed
	var inc *IncidentTrace
	if env.State == StateDenied || env.State == StateFailed || env.State == StateIndeterminate {
		inc = &IncidentTrace{
			WorkspaceID:          env.WorkspaceIdentity,
			OperationID:          env.OperationID,
			OriginalDataSource:   env.Resource,
			Classification:       env.EffectiveClassification,
			RequestedDestination: env.VerifiedDestination,
			DestinationClearance: "public",
			ViolatedPolicy:       fmt.Sprintf("Policy v%d (code: %s)", env.PolicyVersion, decisionCode),
			CredentialAccessed:   credAccessed,
			RequestTransmitted:   transmitted,
			Explanation:          reason,
			Nodes:                newNodes,
			Edges:                newEdges,
		}
		if len(env.DataObjectRefs) > 0 {
			inc.OriginalDataSource = env.DataObjectRefs[0]
		}
	}

	// 8. Persist to SQLite if database is attached
	for i := range newNodes {
		newNodes[i].WorkspaceID = env.WorkspaceIdentity
		if newNodes[i].Metadata == nil {
			newNodes[i].Metadata = make(map[string]interface{})
		}
		newNodes[i].Metadata["workspace_id"] = env.WorkspaceIdentity
	}
	if g.db != nil {
		if err := func(nodes []GraphNode, edges []GraphEdge, incident *IncidentTrace) error {
			tx, err := g.db.Begin()
			if err != nil {
				return err
			}
			defer tx.Rollback()

			for _, n := range nodes {
				metaBytes, err := json.Marshal(n.Metadata)
				if err != nil {
					return err
				}
				_, err = tx.Exec(`INSERT OR REPLACE INTO causal_graph_nodes (id, type, label, classification, timestamp, metadata_json) VALUES (?, ?, ?, ?, ?, ?)`,
					n.ID, string(n.Type), n.Label, n.Classification.String(), n.Timestamp.Format(time.RFC3339), string(metaBytes))
				if err != nil {
					return err
				}
			}

			for _, e := range edges {
				_, err := tx.Exec(`INSERT INTO causal_graph_edges (from_node, to_node, relation, edge_type, operation_id, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
					e.From, e.To, e.Relation, string(e.Type), e.OperationID, time.Now().UTC().Format(time.RFC3339))
				if err != nil {
					return err
				}
			}

			if incident != nil {
				nodesBytes, err := json.Marshal(incident.Nodes)
				if err != nil {
					return err
				}
				edgesBytes, err := json.Marshal(incident.Edges)
				if err != nil {
					return err
				}
				credInt := 0
				if incident.CredentialAccessed {
					credInt = 1
				}
				transInt := 0
				if incident.RequestTransmitted {
					transInt = 1
				}
				_, err = tx.Exec(`INSERT OR REPLACE INTO causal_incidents (operation_id, original_data_source, classification, requested_destination, destination_clearance, violated_policy, credential_accessed, request_transmitted, explanation, nodes_json, edges_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					incident.OperationID, incident.OriginalDataSource, incident.Classification.String(), incident.RequestedDestination, incident.DestinationClearance, incident.ViolatedPolicy, credInt, transInt, incident.Explanation, string(nodesBytes), string(edgesBytes), time.Now().UTC().Format(time.RFC3339))
				if err != nil {
					return err
				}
			}

			if _, err := tx.Exec(`DELETE FROM causal_graph_nodes WHERE id NOT IN (SELECT id FROM causal_graph_nodes ORDER BY timestamp DESC,id LIMIT ?)`, g.maxNodes); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM causal_graph_edges WHERE from_node NOT IN(SELECT id FROM causal_graph_nodes) OR to_node NOT IN(SELECT id FROM causal_graph_nodes)`); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM causal_graph_edges WHERE id NOT IN(SELECT id FROM causal_graph_edges ORDER BY id DESC LIMIT ?)`, g.maxNodes*2); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM causal_incidents WHERE operation_id NOT IN(SELECT operation_id FROM causal_incidents ORDER BY created_at DESC,operation_id LIMIT 500)`); err != nil {
				return err
			}
			return tx.Commit()
		}(newNodes, newEdges, inc); err != nil {
			return fmt.Errorf("security graph: durable write failed: %w", err)
		}
	}
	for _, node := range newNodes {
		g.nodes[node.ID] = node
	}
	g.edges = append(g.edges, newEdges...)
	if inc != nil {
		g.incidents[env.OperationID] = inc
	}
	g.pruneLocked()
	return nil
}

// Query returns nodes and edges bounded by limit.
func (g *SecurityGraph) Query(limit int) ([]GraphNode, []GraphEdge) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.queryLocked("", limit)
}

func (g *SecurityGraph) QueryWorkspace(workspace string, limit int) ([]GraphNode, []GraphEdge) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if workspace == "" {
		return []GraphNode{}, []GraphEdge{}
	}
	return g.queryLocked(workspace, limit)
}

func (g *SecurityGraph) queryLocked(workspace string, limit int) ([]GraphNode, []GraphEdge) {

	if limit <= 0 || limit > g.maxNodes {
		limit = g.maxNodes
	}
	nodes := make([]GraphNode, 0)
	for _, n := range g.nodes {
		if workspace != "" && n.WorkspaceID != workspace {
			continue
		}
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Timestamp.Equal(nodes[j].Timestamp) {
			return nodes[i].ID < nodes[j].ID
		}
		return nodes[i].Timestamp.After(nodes[j].Timestamp)
	})
	if len(nodes) > limit {
		nodes = nodes[:limit]
	}
	selected := make(map[string]bool, len(nodes))
	for i := range nodes {
		selected[nodes[i].ID] = true
		// Deep-copy metadata so management callers cannot mutate retained evidence.
		raw, _ := json.Marshal(nodes[i].Metadata)
		nodes[i].Metadata = nil
		_ = json.Unmarshal(raw, &nodes[i].Metadata)
	}

	edges := make([]GraphEdge, 0)
	count := 0
	for _, e := range g.edges {
		if !selected[e.From] || !selected[e.To] {
			continue
		}
		edges = append(edges, e)
		count++
		if limit > 0 && count >= limit {
			break
		}
	}
	return nodes, edges
}

func workspaceFromMetadata(metadata map[string]interface{}) string {
	if value, ok := metadata["workspace_id"].(string); ok && value != "" {
		return value
	}
	return "workspace-default"
}

func (g *SecurityGraph) pruneLocked() {
	if len(g.nodes) > g.maxNodes {
		all := make([]GraphNode, 0, len(g.nodes))
		for _, node := range g.nodes {
			all = append(all, node)
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].Timestamp.Equal(all[j].Timestamp) {
				return all[i].ID < all[j].ID
			}
			return all[i].Timestamp.After(all[j].Timestamp)
		})
		for _, node := range all[g.maxNodes:] {
			delete(g.nodes, node.ID)
		}
	}
	edges := make([]GraphEdge, 0, len(g.edges))
	for _, edge := range g.edges {
		if _, ok := g.nodes[edge.From]; !ok {
			continue
		}
		if _, ok := g.nodes[edge.To]; !ok {
			continue
		}
		edges = append(edges, edge)
	}
	if len(edges) > g.maxNodes*2 {
		edges = edges[len(edges)-g.maxNodes*2:]
	}
	g.edges = edges
	if len(g.incidents) > 500 {
		ids := make([]string, 0, len(g.incidents))
		for id := range g.incidents {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] > ids[j] })
		for _, id := range ids[500:] {
			delete(g.incidents, id)
		}
	}
}

// GetIncident returns the causal incident trace for a specific operation ID.
func (g *SecurityGraph) GetIncident(opID string) (*IncidentTrace, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	inc, ok := g.incidents[opID]
	if !ok {
		return nil, false
	}
	raw, err := json.Marshal(inc)
	if err != nil {
		return nil, false
	}
	var copy IncidentTrace
	if json.Unmarshal(raw, &copy) != nil {
		return nil, false
	}
	return &copy, true
}

// Early V6 stored uint8 labels as single Unicode code points. Decode those
// explicitly rather than silently reporting every recovered node as Secret.
func parseStoredClassification(value string) (identity.Classification, error) {
	if len(value) == 1 && value[0] <= byte(identity.ClassSecret) {
		return identity.Classification(value[0]), nil
	}
	return identity.ParseClassification(value)
}
