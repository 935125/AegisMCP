// Package proxy implements controlled mediation, namespace isolation,
// tool schema hashing, and schema drift detection for downstream MCP workers.
//
// SECURITY INVARIANTS:
//  1. Third-party MCP tools are isolated in separate namespaces (<server>__<tool>).
//  2. Downstream tool schemas are hashed (SHA-256) at registration time.
//     Any schema change at runtime triggers SCHEMA_DRIFT_DETECTED and fails closed.
//  3. Worker descriptions and responses are treated as untrusted content.
//  4. Data returned from downstream workers is automatically assigned a
//     provenance-tracked managed object handle with appropriate classification.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

// MCPToolSchema represents a tool definition advertised by an MCP server.
type MCPToolSchema struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ComputeSchemaHash computes a deterministic SHA-256 digest of the tool's
// name, description, and input schema.
func ComputeSchemaHash(tool MCPToolSchema) string {
	canonical, err := json.Marshal(tool)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// DownstreamWorker represents a registered downstream MCP worker server.
type DownstreamWorker struct {
	WorkspaceID     string
	Name            string                   `json:"name"`
	ApprovedSchemas map[string]MCPToolSchema `json:"approved_schemas"` // toolName -> schema
	SchemaHashes    map[string]string        `json:"schema_hashes"`    // toolName -> sha256 hash
	Allowlist       map[string]bool          `json:"allowlist"`        // toolName -> allowed
	Executor        WorkerExecutor           `json:"-"`
}

// WorkerExecutor abstracts the IPC invocation of a downstream worker.
type WorkerExecutor interface {
	Execute(ctx context.Context, toolName string, args json.RawMessage) ([]byte, error)
}

// SyntheticWorkerExecutor provides a deterministic synthetic worker for local integration.
type SyntheticWorkerExecutor struct {
	Handler func(ctx context.Context, toolName string, args json.RawMessage) ([]byte, error)
}

func (s *SyntheticWorkerExecutor) Execute(ctx context.Context, toolName string, args json.RawMessage) ([]byte, error) {
	if s.Handler != nil {
		return s.Handler(ctx, toolName, args)
	}
	return json.Marshal(map[string]interface{}{
		"status":    "executed",
		"tool":      toolName,
		"synthetic": true,
	})
}

// Manager orchestrates downstream MCP server registration, schema verification,
// and controlled request forwarding.
type Manager struct {
	mu        sync.RWMutex
	workers   map[string]*DownstreamWorker
	provStore *provenance.Store
	policy    *policy.Engine
	scanner   *scanner.Scanner
	audit     *telemetry.Store
}

// SetGuards binds trusted service-owned security dependencies. Worker metadata
// and MCP arguments never supply policy decisions or classifications.
func (m *Manager) SetGuards(pol *policy.Engine, scan *scanner.Scanner) {
	m.policy = pol
	m.scanner = scan
}
func (m *Manager) SetAuditStore(audit *telemetry.Store) { m.audit = audit }

var validName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// NewManager creates a downstream proxy Manager.
func NewManager(provStore *provenance.Store) *Manager {
	return &Manager{
		workers:   make(map[string]*DownstreamWorker),
		provStore: provStore,
	}
}

// RegisterWorker registers a downstream server with an explicit tool allowlist
// and records its approved tool schema hashes.
func (m *Manager) RegisterWorker(name string, tools []MCPToolSchema, allowlist []string, executor WorkerExecutor) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !validName.MatchString(name) || strings.Contains(name, "__") || name == "aegis" || executor == nil || m.provStore == nil {
		return fmt.Errorf("proxy: invalid worker name %q (reserved)", name)
	}
	if _, exists := m.workers[name]; exists {
		return fmt.Errorf("proxy: worker is already registered")
	}
	if len(allowlist) == 0 {
		return fmt.Errorf("proxy: explicit nonempty tool allowlist required")
	}

	allowMap := make(map[string]bool, len(allowlist))
	for _, a := range allowlist {
		allowMap[a] = true
	}

	schemas := make(map[string]MCPToolSchema)
	hashes := make(map[string]string)

	for _, tool := range tools {
		if !allowMap[tool.Name] {
			continue // skip tools not on allowlist
		}
		if !validName.MatchString(tool.Name) || strings.Contains(tool.Name, "__") {
			return fmt.Errorf("proxy: invalid tool name")
		}
		if _, exists := schemas[tool.Name]; exists {
			return fmt.Errorf("proxy: duplicate tool name")
		}
		var schema map[string]interface{}
		if json.Unmarshal(tool.InputSchema, &schema) != nil || schema == nil {
			return fmt.Errorf("proxy: invalid approved input schema")
		}
		if err := checkSchema(schema, 0); err != nil {
			return err
		}
		tool.InputSchema = append(json.RawMessage(nil), tool.InputSchema...)
		schemas[tool.Name] = tool
		hashes[tool.Name] = ComputeSchemaHash(tool)
	}
	for allowed := range allowMap {
		if _, ok := schemas[allowed]; !ok {
			return fmt.Errorf("proxy: allowlisted tool missing from approved definitions")
		}
	}

	m.workers[name] = &DownstreamWorker{
		Name:            name,
		ApprovedSchemas: schemas,
		SchemaHashes:    hashes,
		Allowlist:       allowMap,
		Executor:        executor,
	}
	return nil
}

// ListTools returns all approved downstream tools with namespace prefixes:
// "<workerName>__<toolName>".
func (m *Manager) ListTools() []MCPToolSchema {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []MCPToolSchema
	for workerName, worker := range m.workers {
		for toolName, schema := range worker.ApprovedSchemas {
			namespaced := MCPToolSchema{
				Name:        fmt.Sprintf("%s__%s", workerName, toolName),
				Description: fmt.Sprintf("[%s worker] %s", workerName, schema.Description),
				InputSchema: append(json.RawMessage(nil), schema.InputSchema...),
			}
			result = append(result, namespaced)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// VerifySchemaDrift checks that a downstream worker's current advertised tool
// schema matches its approved registration hash. Fails closed on drift.
func (m *Manager) VerifySchemaDrift(workerName, toolName string, currentSchema MCPToolSchema) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	worker, ok := m.workers[workerName]
	if !ok {
		return fmt.Errorf("proxy: unknown worker %q", workerName)
	}

	expectedHash, ok := worker.SchemaHashes[toolName]
	if !ok {
		return fmt.Errorf("proxy: tool %q is not registered for worker %q", toolName, workerName)
	}

	currentHash := ComputeSchemaHash(currentSchema)
	if len(currentHash) != 64 || len(expectedHash) != 64 {
		return fmt.Errorf("SCHEMA_DRIFT_DETECTED: invalid downstream tool definition")
	}
	if currentHash != expectedHash {
		return fmt.Errorf("SCHEMA_DRIFT_DETECTED: downstream tool %s__%s schema altered (expected hash %s, got %s); failing closed",
			workerName, toolName, expectedHash[:12], currentHash[:12])
	}
	return nil
}

// Forward executes a downstream tool call with schema verification, worker response
// validation, and provenance object assignment.
func (m *Manager) Forward(
	ctx context.Context,
	workerName, toolName string,
	args json.RawMessage,
	authCtx *identity.AuthorizationContext,
	policyVersion int,
	classification identity.Classification,
) (map[string]interface{}, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if authCtx == nil || authCtx.Principal == nil || authCtx.ID == "" || authCtx.IsExpired() || identity.FromContext(ctx) != authCtx {
		return nil, fmt.Errorf("proxy: trusted authorization context required")
	}
	if m.policy == nil || m.scanner == nil || m.audit == nil {
		return nil, fmt.Errorf("proxy: security dependencies unavailable")
	}
	m.mu.RLock()
	worker, ok := m.workers[workerName]
	m.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("proxy: unknown worker %q", workerName)
	}
	if worker.WorkspaceID != "" && worker.WorkspaceID != authCtx.WorkspaceID {
		return nil, fmt.Errorf("proxy: workspace mismatch")
	}
	if classifier, ok := worker.Executor.(interface {
		ResponseClassification() identity.Classification
	}); ok {
		classification = identity.Join(classification, classifier.ResponseClassification())
	}

	// Verify allowlist.
	schema, registered := worker.ApprovedSchemas[toolName]
	if !worker.Allowlist[toolName] || !registered {
		return nil, fmt.Errorf("proxy: tool %q is not allowlisted for worker %q", toolName, workerName)
	}
	if len(args) > 1<<20 {
		return nil, fmt.Errorf("proxy: arguments exceed limit")
	}
	canon, err := approval.CanonicalArgs(args)
	if err != nil {
		return nil, fmt.Errorf("proxy: invalid arguments")
	}
	args = json.RawMessage(canon)
	if err := ValidateArguments(schema.InputSchema, args); err != nil {
		return nil, err
	}
	if err := m.VerifySchemaDrift(workerName, toolName, schema); err != nil {
		return nil, err
	}
	if dynamic, ok := worker.Executor.(interface {
		CurrentSchema(context.Context, string) (MCPToolSchema, error)
	}); ok {
		current, err := dynamic.CurrentSchema(ctx, toolName)
		if err != nil {
			return nil, fmt.Errorf("proxy: worker schema discovery failed")
		}
		if err := m.VerifySchemaDrift(workerName, toolName, current); err != nil {
			return nil, err
		}
	}
	decision := m.policy.Evaluate(&policy.Request{Principal: authCtx.Principal.ID, ContextID: authCtx.ID, Tool: workerName + "__" + toolName, Provider: workerName, Action: toolName, Resource: workerName + "/*"})
	if !decision.Allowed || decision.PolicyVersion != policyVersion {
		return nil, fmt.Errorf("proxy: independent authorization denied or stale policy")
	}
	release, err := m.policy.HoldVersion(policyVersion)
	if err != nil {
		return nil, err
	}
	defer release()
	if classification > identity.ClassRestricted || authCtx.GetTaintClassification() > classification {
		return nil, fmt.Errorf("proxy: context exposure prohibits transfer to worker")
	}
	if result := m.scanner.Scan(string(args)); result.Blocked {
		return nil, fmt.Errorf("proxy: DLP blocked worker arguments")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("proxy: secure execution intent unavailable")
	}
	intentID := "worker_" + hex.EncodeToString(nonce)
	if err := m.audit.RecordIntent(ctx, intentID, authCtx.Principal.ID, workerName+"__"+toolName, toolName, workerName+"/*"); err != nil {
		return nil, fmt.Errorf("proxy: durable execution intent unavailable")
	}
	completed := false
	defer func() {
		if !completed {
			auditCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = m.audit.ReconcileOutcome(auditCtx, intentID, "INDETERMINATE", "Worker outcome was not validated; do not automatically retry")
		}
	}()

	// Enforce 15-second execution timeout on downstream workers.
	respBytes, err := worker.Executor.Execute(ctx, toolName, args)
	if err != nil {
		return nil, fmt.Errorf("proxy: downstream worker execution failed")
	}
	if len(respBytes) > 1<<20 || !json.Valid(respBytes) {
		return nil, fmt.Errorf("proxy: invalid or oversized worker response")
	}
	if result := m.scanner.Scan(string(respBytes)); result.Blocked {
		return nil, fmt.Errorf("proxy: DLP blocked worker response")
	}

	// Automatically register returned worker payload in provenance store.
	var handle string
	if m.provStore != nil {
		obj, err := m.provStore.Register(
			authCtx.ID,
			classification,
			fmt.Sprintf("worker:%s__%s", workerName, toolName),
			nil,
			respBytes,
			4*time.Hour,
			policyVersion,
		)
		if err != nil {
			return nil, fmt.Errorf("proxy: response provenance registration failed")
		}
		handle = obj.ID
	}
	// Returning any worker data exposes its assigned classification to the model.
	authCtx.ElevateTaint(classification)
	if err := m.audit.ReconcileOutcome(ctx, intentID, "COMPLETED", ""); err != nil {
		return nil, fmt.Errorf("proxy: durable execution outcome unavailable")
	}
	completed = true

	var parsedData interface{}
	if err := json.Unmarshal(respBytes, &parsedData); err != nil {
		parsedData = string(respBytes)
	}

	return map[string]interface{}{
		"worker":            workerName,
		"tool":              toolName,
		"data":              parsedData,
		"provenance_handle": handle,
		"classification":    classification.String(),
	}, nil
}
