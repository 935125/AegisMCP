package pipeline

import (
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

// SecurityGraph maintains the operation-level causal security graph.
type SecurityGraph struct {
	mu        sync.RWMutex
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

// RecordOperation records all causal nodes and edges for an authorized or denied operation envelope.
func (g *SecurityGraph) RecordOperation(env *SecurityEnvelope, decisionCode, reason string, transmitted, credAccessed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	// 1. Agent Node
	agentNodeID := fmt.Sprintf("agent:%s", env.LogicalAgentIdentity)
	g.nodes[agentNodeID] = GraphNode{
		ID:        agentNodeID,
		Type:      NodeAgent,
		Label:     fmt.Sprintf("Agent: %s", env.LogicalAgentIdentity),
		Timestamp: env.CreatedAt,
	}

	// 2. Context Node
	ctxNodeID := fmt.Sprintf("ctx:%s", env.AuthorizationContextID)
	g.nodes[ctxNodeID] = GraphNode{
		ID:             ctxNodeID,
		Type:           NodeContext,
		Label:          fmt.Sprintf("Context: %s", env.AuthorizationContextID),
		Classification: env.ContextClassification,
		Timestamp:      env.CreatedAt,
	}
	g.edges = append(g.edges, GraphEdge{
		From:        agentNodeID,
		To:          ctxNodeID,
		Relation:    "OPERATES_IN",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	})

	// 3. Tool Node
	toolNodeID := fmt.Sprintf("tool:%s", env.ToolIdentity)
	g.nodes[toolNodeID] = GraphNode{
		ID:        toolNodeID,
		Type:      NodeTool,
		Label:     fmt.Sprintf("Tool: %s", env.ToolIdentity),
		Timestamp: env.CreatedAt,
		Metadata: map[string]interface{}{
			"action":   env.Action,
			"resource": env.Resource,
			"provider": env.Provider,
		},
	}
	g.edges = append(g.edges, GraphEdge{
		From:        ctxNodeID,
		To:          toolNodeID,
		Relation:    "INVOKED_TOOL",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	})

	// 4. Data Object Nodes (if referenced)
	for _, objRef := range env.DataObjectRefs {
		objNodeID := fmt.Sprintf("obj:%s", objRef)
		g.nodes[objNodeID] = GraphNode{
			ID:             objNodeID,
			Type:           NodeDataObject,
			Label:          fmt.Sprintf("Object: %s", objRef),
			Classification: env.EffectiveClassification,
			Timestamp:      env.CreatedAt,
		}
		g.edges = append(g.edges, GraphEdge{
			From:        objNodeID,
			To:          toolNodeID,
			Relation:    "CONSUMED_BY",
			Type:        EdgeCausal,
			OperationID: env.OperationID,
		})
	}

	// 5. Destination Node (if applicable)
	if env.VerifiedDestination != "" {
		destNodeID := fmt.Sprintf("dest:%s", env.VerifiedDestination)
		g.nodes[destNodeID] = GraphNode{
			ID:        destNodeID,
			Type:      NodeDestination,
			Label:     fmt.Sprintf("Destination: %s", env.VerifiedDestination),
			Timestamp: env.CreatedAt,
		}
		g.edges = append(g.edges, GraphEdge{
			From:        toolNodeID,
			To:          destNodeID,
			Relation:    "TARGETS_DESTINATION",
			Type:        EdgeCausal,
			OperationID: env.OperationID,
		})
	}

	// 6. Decision Node
	decisionNodeID := fmt.Sprintf("dec:%s", env.OperationID)
	g.nodes[decisionNodeID] = GraphNode{
		ID:        decisionNodeID,
		Type:      NodeDecision,
		Label:     fmt.Sprintf("Decision: %s", decisionCode),
		Timestamp: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"code":    decisionCode,
			"reason":  reason,
			"allowed": env.State == StateSucceeded || env.State == StateDispatched,
		},
	}
	g.edges = append(g.edges, GraphEdge{
		From:        toolNodeID,
		To:          decisionNodeID,
		Relation:    "EVALUATED_AS",
		Type:        EdgeCausal,
		OperationID: env.OperationID,
	})

	// 7. Reconstruct incident if denied or blocked
	if env.State == StateDenied || env.State == StateFailed {
		trace := &IncidentTrace{
			OperationID:          env.OperationID,
			OriginalDataSource:   env.Resource,
			Classification:       env.EffectiveClassification,
			RequestedDestination: env.VerifiedDestination,
			DestinationClearance: "public",
			ViolatedPolicy:       fmt.Sprintf("Policy v%d (code: %s)", env.PolicyVersion, decisionCode),
			CredentialAccessed:   credAccessed,
			RequestTransmitted:   transmitted,
			Explanation:          reason,
		}
		if len(env.DataObjectRefs) > 0 {
			trace.OriginalDataSource = env.DataObjectRefs[0]
		}
		g.incidents[env.OperationID] = trace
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
