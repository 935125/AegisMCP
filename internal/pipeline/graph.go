package pipeline

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"time"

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
				ts, _ := time.Parse(time.RFC3339, tsStr)
				var meta map[string]interface{}
				if metaJSON.Valid && metaJSON.String != "" {
					_ = json.Unmarshal([]byte(metaJSON.String), &meta)
				}
				c, _ := identity.ParseClassification(classStr)
				g.nodes[id] = GraphNode{
					ID:             id,
					Type:           NodeType(nodeType),
					Label:          label,
					Classification: c,
					Timestamp:      ts,
					Metadata:       meta,
				}
			}
		}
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
			}
		}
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
					_ = json.Unmarshal([]byte(nodesJSON.String), &nodes)
				}
				if edgesJSON.Valid {
					_ = json.Unmarshal([]byte(edgesJSON.String), &edges)
				}
				incClass, _ := identity.ParseClassification(classStr)
				g.incidents[opID] = &IncidentTrace{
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
			}
		}
	}

	return nil
}

// RecordOperation records all causal nodes and edges for an authorized or denied operation envelope.
func (g *SecurityGraph) RecordOperation(env *SecurityEnvelope, decisionCode, reason string, transmitted, credAccessed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	newNodes := make([]GraphNode, 0, 6)
	newEdges := make([]GraphEdge, 0, 6)

	// 1. Agent Node
	agentNodeID := fmt.Sprintf("agent:%s", env.LogicalAgentIdentity)
	agentNode := GraphNode{
		ID:        agentNodeID,
		Type:      NodeAgent,
		Label:     fmt.Sprintf("Agent: %s", env.LogicalAgentIdentity),
		Timestamp: env.CreatedAt,
	}
	g.nodes[agentNodeID] = agentNode
	newNodes = append(newNodes, agentNode)

	// 2. Context Node
	ctxNodeID := fmt.Sprintf("ctx:%s", env.AuthorizationContextID)
	ctxNode := GraphNode{
		ID:             ctxNodeID,
		Type:           NodeContext,
		Label:          fmt.Sprintf("Context: %s", env.AuthorizationContextID),
		Classification: env.ContextClassification,
		Timestamp:      env.CreatedAt,
	}
	g.nodes[ctxNodeID] = ctxNode
	newNodes = append(newNodes, ctxNode)

	e1 := GraphEdge{
		From:        agentNodeID,
		To:          ctxNodeID,
		Relation:    "INITIATED",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	}
	g.edges = append(g.edges, e1)
	newEdges = append(newEdges, e1)

	// 3. Tool Operation Node
	toolNodeID := fmt.Sprintf("op:%s", env.OperationID)
	toolNode := GraphNode{
		ID:        toolNodeID,
		Type:      NodeTool,
		Label:     fmt.Sprintf("Tool: %s (%s)", env.ToolIdentity, env.Action),
		Timestamp: env.CreatedAt,
		Metadata: map[string]interface{}{
			"action":   env.Action,
			"resource": env.Resource,
			"provider": env.Provider,
		},
	}
	g.nodes[toolNodeID] = toolNode
	newNodes = append(newNodes, toolNode)

	e2 := GraphEdge{
		From:        ctxNodeID,
		To:          toolNodeID,
		Relation:    "INVOKED",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	}
	g.edges = append(g.edges, e2)
	newEdges = append(newEdges, e2)

	// 4. Data Object Nodes (if any consumed)
	for _, handle := range env.DataObjectRefs {
		objNodeID := fmt.Sprintf("obj:%s", handle)
		objNode := GraphNode{
			ID:             objNodeID,
			Type:           NodeDataObject,
			Label:          fmt.Sprintf("Object: %s", handle),
			Classification: env.EffectiveClassification,
			Timestamp:      env.CreatedAt,
		}
		g.nodes[objNodeID] = objNode
		newNodes = append(newNodes, objNode)

		eObj := GraphEdge{
			From:        objNodeID,
			To:          toolNodeID,
			Relation:    "CONSUMED_BY",
			Type:        EdgeCausal,
			OperationID: env.OperationID,
		}
		g.edges = append(g.edges, eObj)
		newEdges = append(newEdges, eObj)
	}

	// 5. Destination Node (if applicable)
	if env.VerifiedDestination != "" {
		destNodeID := fmt.Sprintf("dest:%s", env.VerifiedDestination)
		destNode := GraphNode{
			ID:        destNodeID,
			Type:      NodeDestination,
			Label:     fmt.Sprintf("Destination: %s", env.VerifiedDestination),
			Timestamp: env.CreatedAt,
		}
		g.nodes[destNodeID] = destNode
		newNodes = append(newNodes, destNode)

		eDest := GraphEdge{
			From:        toolNodeID,
			To:          destNodeID,
			Relation:    "TARGETS_DESTINATION",
			Type:        EdgeCausal,
			OperationID: env.OperationID,
		}
		g.edges = append(g.edges, eDest)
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
			"code":    decisionCode,
			"reason":  reason,
			"allowed": allowed,
		},
	}
	g.nodes[decisionNodeID] = decNode
	newNodes = append(newNodes, decNode)

	eDec := GraphEdge{
		From:        toolNodeID,
		To:          decisionNodeID,
		Relation:    "EVALUATED_AS",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	}
	g.edges = append(g.edges, eDec)
	newEdges = append(newEdges, eDec)

	// 7. Reconstruct incident if denied or failed
	var inc *IncidentTrace
	if env.State == StateDenied || env.State == StateFailed {
		inc = &IncidentTrace{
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
		g.incidents[env.OperationID] = inc
	}

	// 8. Persist to SQLite if database is attached
	if g.db != nil {
		go func(nodes []GraphNode, edges []GraphEdge, incident *IncidentTrace) {
			tx, err := g.db.Begin()
			if err != nil {
				return
			}
			defer tx.Rollback()

			for _, n := range nodes {
				metaBytes, _ := json.Marshal(n.Metadata)
				_, _ = tx.Exec(`INSERT OR REPLACE INTO causal_graph_nodes (id, type, label, classification, timestamp, metadata_json) VALUES (?, ?, ?, ?, ?, ?)`,
					n.ID, string(n.Type), n.Label, string(n.Classification), n.Timestamp.Format(time.RFC3339), string(metaBytes))
			}

			for _, e := range edges {
				_, _ = tx.Exec(`INSERT INTO causal_graph_edges (from_node, to_node, relation, edge_type, operation_id, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
					e.From, e.To, e.Relation, string(e.Type), e.OperationID, time.Now().UTC().Format(time.RFC3339))
			}

			if incident != nil {
				nodesBytes, _ := json.Marshal(incident.Nodes)
				edgesBytes, _ := json.Marshal(incident.Edges)
				credInt := 0
				if incident.CredentialAccessed {
					credInt = 1
				}
				transInt := 0
				if incident.RequestTransmitted {
					transInt = 1
				}
				_, _ = tx.Exec(`INSERT OR REPLACE INTO causal_incidents (operation_id, original_data_source, classification, requested_destination, destination_clearance, violated_policy, credential_accessed, request_transmitted, explanation, nodes_json, edges_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					incident.OperationID, incident.OriginalDataSource, string(incident.Classification), incident.RequestedDestination, incident.DestinationClearance, incident.ViolatedPolicy, credInt, transInt, incident.Explanation, string(nodesBytes), string(edgesBytes), time.Now().UTC().Format(time.RFC3339))
			}

			_ = tx.Commit()
		}(newNodes, newEdges, inc)
	}
}

// Query returns nodes and edges bounded by limit.
func (g *SecurityGraph) Query(limit int) ([]GraphNode, []GraphEdge) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	var nodes []GraphNode
	for _, n := range g.nodes {
		nodes = append(nodes, n)
		if limit > 0 && len(nodes) >= limit {
			break
		}
	}

	var edges []GraphEdge
	count := 0
	for _, e := range g.edges {
		edges = append(edges, e)
		count++
		if limit > 0 && count >= limit {
			break
		}
	}
	return nodes, edges
}

// GetIncident returns the causal incident trace for a specific operation ID.
func (g *SecurityGraph) GetIncident(opID string) (*IncidentTrace, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	inc, ok := g.incidents[opID]
	return inc, ok
}
