// Package gateway implements the AegisMCP MCP gateway.
//
// The gateway speaks the Model Context Protocol (MCP) JSON-RPC 2.0 protocol
// over stdio. All MCP message framing uses os.Stdout exclusively.
// All diagnostic and structured logs MUST write to os.Stderr.
//
// The security pipeline for each tool call is:
//  1. Principal & context resolution
//  2. Tool schema & payload size validation
//  3. Capability authorization (default-deny)
//  4. Provenance IFC evaluation
//  5. Outbound DLP scanning
//  6. Approval verification (if required)
//  7. Trusted Execution Broker dispatch
//  8. Audit event recording
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/providers/mockapi"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

// ---- MCP Protocol Types ----------------------------------------------------

// Explicitly supported legacy lifecycle revisions. The 2026 stateless lifecycle
// is not implemented; unsupported clients receive our preferred revision.
const mcpProtocolVersion = "2025-11-25"

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCNotification struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// MCP error codes.
const (
	errParseError     = -32700
	errInvalidRequest = -32600
	errMethodNotFound = -32601
	errInvalidParams  = -32602
	errInternalError  = -32603
)

// Tool definition for MCP tools/list.
type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ---- Gateway ---------------------------------------------------------------

// Gateway is the MCP stdio gateway and security pipeline orchestrator.
type Gateway struct {
	cfg            *config.Config
	resolver       *identity.Resolver
	policyEng      *policy.Engine
	provStore      *provenance.Store
	dlpScanner     *scanner.Scanner
	approvalEng    *approval.Engine
	broker         *broker.Broker
	audit          *telemetry.Store
	proxyMgr       *proxy.Manager
	refMonitor     *pipeline.ReferenceMonitor
	securityGraph  *pipeline.SecurityGraph
	connCtx        *identity.AuthorizationContext
	maxPayload     int64
	initialized    bool
	ready          bool
	runtimeVersion string
	writeMu        sync.Mutex
	executionMu    *sync.Mutex
	writeErr       error
	pendingMu      sync.Mutex
	pending        map[string]context.CancelFunc
	requests       sync.WaitGroup
	slots          chan struct{}

	in  *bufio.Reader
	out *bufio.Writer
}

// SetExecutionMutex serializes tool execution across transports sharing one
// exposure context so a read and a public write cannot race exposure checks.
func (g *Gateway) SetExecutionMutex(mu *sync.Mutex) { g.executionMu = mu }

// New creates a new Gateway from its dependencies.
func New(
	cfg *config.Config,
	resolver *identity.Resolver,
	pol *policy.Engine,
	prov *provenance.Store,
	scan *scanner.Scanner,
	appr *approval.Engine,
	brk *broker.Broker,
	audit *telemetry.Store,
	proxyMgr *proxy.Manager,
) *Gateway {
	max := cfg.MaxPayloadBytes
	if max <= 0 {
		max = 1 * 1024 * 1024
	}
	refMon := pipeline.NewReferenceMonitor(resolver, pol, prov, scan, appr, brk, audit)
	return &Gateway{
		cfg:            cfg,
		resolver:       resolver,
		policyEng:      pol,
		provStore:      prov,
		dlpScanner:     scan,
		approvalEng:    appr,
		broker:         brk,
		audit:          audit,
		proxyMgr:       proxyMgr,
		refMonitor:     refMon,
		maxPayload:     max,
		runtimeVersion: "development",
		executionMu:    &sync.Mutex{},
		pending:        make(map[string]context.CancelFunc),
		slots:          make(chan struct{}, 16),
		in:             bufio.NewReader(os.Stdin),
		out:            bufio.NewWriter(os.Stdout),
	}
}

// SetReferenceMonitor overrides or sets the unified reference monitor.
func (g *Gateway) SetReferenceMonitor(rm *pipeline.ReferenceMonitor) {
	g.refMonitor = rm
	if rm != nil {
		g.securityGraph = rm.SecurityGraph()
	}
}

// ReferenceMonitor returns the active unified reference monitor.
func (g *Gateway) ReferenceMonitor() *pipeline.ReferenceMonitor { return g.refMonitor }

// SecurityGraph returns the causal security graph attached to the gateway.
func (g *Gateway) SecurityGraph() *pipeline.SecurityGraph { return g.securityGraph }

func (g *Gateway) SetRuntimeVersion(version string) { g.runtimeVersion = version }

// Run is the main MCP stdio event loop.
func (g *Gateway) Run(ctx context.Context) (retErr error) {
	if g.connCtx == nil {
		g.connCtx = g.resolver.CreateConnectionContext("developer", "Developer (transport bound)")
	}
	logf("AegisMCP gateway started (mode=%s)", g.cfg.Mode)
	defer func() {
		g.pendingMu.Lock()
		for _, cancel := range g.pending {
			cancel()
		}
		g.pendingMu.Unlock()
		g.requests.Wait()
		if retErr == nil {
			retErr = g.outputError()
		}
	}()
	// Scanner bounds allocation while reading, rather than checking only after
	// an attacker-controlled unterminated line has been fully allocated.
	input := bufio.NewScanner(g.in)
	bufferSize := 4096
	if int64(bufferSize) > g.maxPayload+1 {
		bufferSize = int(g.maxPayload) + 1
	}
	input.Buffer(make([]byte, bufferSize), int(g.maxPayload)+1)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if !input.Scan() {
			if err := input.Err(); err != nil {
				return fmt.Errorf("gateway: bounded frame read: %w", err)
			}
			return g.outputError()
		}
		line := strings.TrimSpace(input.Text())
		if line == "" {
			continue
		}

		// Enforce message size limit.
		if int64(len(line)) > g.maxPayload || !utf8.ValidString(line) {
			g.writeError(nil, errInvalidRequest, fmt.Sprintf("message size %d exceeds limit %d", len(line), g.maxPayload))
			return fmt.Errorf("gateway: invalid or oversized frame")
		}

		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			g.writeError(nil, errParseError, "invalid JSON")
			continue
		}

		if !validRequestID(req.ID) {
			g.writeError(nil, errInvalidRequest, "invalid JSON-RPC request identifier")
			continue
		}
		if req.JSONRPC != "2.0" || req.Method == "" {
			g.writeError(req.ID, errInvalidRequest, "only JSON-RPC 2.0 is supported")
			continue
		}

		g.dispatch(ctx, &req)
		if err := g.outputError(); err != nil {
			return err
		}
	}
}

// Serve uses a transport owned by the persistent service. The caller, never
// the MCP peer, supplies the trusted authorization context. A Gateway instance
// serves one connection; shared authorization state belongs to the daemon.
func (g *Gateway) Serve(ctx context.Context, input io.Reader, output io.Writer, authCtx *identity.AuthorizationContext) error {
	if input == nil || output == nil || authCtx == nil || authCtx.Principal == nil || authCtx.ID == "" || authCtx.IsExpired() {
		return fmt.Errorf("gateway: invalid trusted transport context")
	}
	g.connCtx = authCtx
	g.in = bufio.NewReader(input)
	g.out = bufio.NewWriter(output)
	return g.Run(ctx)
}

// dispatch routes an incoming request to the appropriate handler.
func (g *Gateway) dispatch(ctx context.Context, req *jsonRPCRequest) {
	if len(req.ID) == 0 {
		// Notifications never receive JSON-RPC responses and must never execute
		// a tool. An agent cannot hide side effects in tools/call notifications.
		if req.Method == "notifications/initialized" && g.initialized {
			g.ready = true
		}
		if req.Method == "notifications/cancelled" {
			var params struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if json.Unmarshal(req.Params, &params) == nil && len(params.RequestID) > 0 && validRequestID(params.RequestID) {
				g.pendingMu.Lock()
				cancel := g.pending[requestKey(params.RequestID)]
				g.pendingMu.Unlock()
				if cancel != nil {
					cancel()
				}
			}
		}
		return
	}
	if req.Method != "initialize" && req.Method != "ping" && !g.ready {
		g.writeError(req.ID, errInvalidRequest, "MCP initialization is incomplete")
		return
	}
	switch req.Method {
	case "initialize":
		g.handleInitialize(req)
	case "notifications/initialized":
		// No response — this is a notification.
		logf("client initialized")
	case "ping":
		g.writeResult(req.ID, map[string]interface{}{})
	case "tools/list":
		g.handleToolsList(req)
	case "tools/call":
		select {
		case g.slots <- struct{}{}:
		default:
			g.writeError(req.ID, errInvalidRequest, "concurrent request limit exceeded")
			return
		}
		key := requestKey(req.ID)
		g.pendingMu.Lock()
		if _, exists := g.pending[key]; exists {
			g.pendingMu.Unlock()
			<-g.slots
			g.writeError(req.ID, errInvalidRequest, "duplicate active request identifier")
			return
		}
		callCtx, cancel := context.WithCancel(ctx)
		g.pending[key] = cancel
		g.pendingMu.Unlock()
		g.requests.Add(1)
		go func() {
			defer g.requests.Done()
			defer func() { cancel(); g.pendingMu.Lock(); delete(g.pending, key); g.pendingMu.Unlock(); <-g.slots }()
			g.handleToolsCall(callCtx, req)
		}()
	default:
		g.writeError(req.ID, errMethodNotFound, fmt.Sprintf("unknown method %q", req.Method))
	}
}

// ---- Handlers -------------------------------------------------------------

func (g *Gateway) handleInitialize(req *jsonRPCRequest) {
	if g.initialized {
		g.writeError(req.ID, errInvalidRequest, "connection already initialized")
		return
	}
	var params struct {
		ProtocolVersion string                 `json:"protocolVersion"`
		Capabilities    map[string]interface{} `json:"capabilities"`
		ClientInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"clientInfo"`
	}
	if json.Unmarshal(req.Params, &params) != nil || params.ProtocolVersion == "" || params.Capabilities == nil || params.ClientInfo.Name == "" || params.ClientInfo.Version == "" {
		g.writeError(req.ID, errInvalidParams, "initialize requires protocolVersion, capabilities and clientInfo")
		return
	}
	version := mcpProtocolVersion
	switch params.ProtocolVersion {
	case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
		version = params.ProtocolVersion
	}
	g.initialized = true
	result := map[string]interface{}{
		"protocolVersion": version,
		"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
		"serverInfo": map[string]interface{}{
			"name":    "AegisMCP",
			"version": g.runtimeVersion,
		},
	}
	g.writeResult(req.ID, result)
}

func (g *Gateway) handleToolsList(req *jsonRPCRequest) {
	tools := g.builtinTools()
	if g.proxyMgr != nil {
		for _, dt := range g.proxyMgr.ListTools() {
			tools = append(tools, mcpTool{
				Name:        dt.Name,
				Description: dt.Description,
				InputSchema: dt.InputSchema,
			})
		}
	}
	g.writeResult(req.ID, map[string]interface{}{"tools": tools})
}

func (g *Gateway) handleToolsCall(ctx context.Context, req *jsonRPCRequest) {
	if g.resolver == nil || g.policyEng == nil || g.provStore == nil || g.dlpScanner == nil || g.approvalEng == nil || g.broker == nil || g.audit == nil || g.refMonitor == nil {
		g.writeToolResult(req.ID, map[string]interface{}{"error": "required security dependency unavailable"}, true)
		return
	}
	if g.executionMu != nil {
		g.executionMu.Lock()
		defer g.executionMu.Unlock()
	}
	if ctx.Err() != nil {
		g.writeToolResult(req.ID, map[string]interface{}{"error": "request cancelled"}, true)
		return
	}
	start := time.Now()

	type callParams struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	var p callParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		g.writeError(req.ID, errInvalidParams, "invalid tools/call params")
		return
	}
	if p.Name == "" {
		g.writeError(req.ID, errInvalidParams, "tool name is required")
		return
	}
	if len(p.Arguments) == 0 {
		p.Arguments = json.RawMessage(`{}`)
	}
	canon, err := approval.CanonicalArgs(p.Arguments)
	if err != nil {
		g.writeError(req.ID, errInvalidParams, "arguments must be valid canonicalizable JSON")
		return
	}
	p.Arguments = json.RawMessage(canon)
	found := false
	for _, tool := range g.builtinTools() {
		if tool.Name == p.Name {
			found = true
			if err := proxy.ValidateArguments(tool.InputSchema, p.Arguments); err != nil {
				g.writeError(req.ID, errInvalidParams, "arguments do not match tool schema")
				return
			}
			break
		}
	}
	if !found && !strings.Contains(p.Name, "__") {
		g.writeError(req.ID, errInvalidParams, "unknown tool")
		return
	}

	// Bind to transport connection's immutable authorization context.
	// Callers cannot reset taint state by passing arbitrary session IDs.
	authCtx := g.connCtx
	if authCtx == nil || authCtx.Principal == nil || authCtx.IsExpired() {
		g.writeError(req.ID, errInvalidRequest, "trusted context unavailable or expired")
		return
	}
	if reqSessionID := extractSessionID(p.Arguments); reqSessionID != "" && reqSessionID != "default-session" && reqSessionID != authCtx.ID {
		logf("SECURITY ADVISORY: caller session_id ignored; context is transport bound")
	}
	ctx = identity.WithAuthContext(ctx, authCtx)

	// Payload size re-check on arguments.
	if int64(len(p.Arguments)) > g.maxPayload {
		g.writeError(req.ID, errInvalidParams, "arguments exceed maximum payload size")
		return
	}

	// DLP scan on inbound arguments.
	if len(p.Arguments) > 0 {
		scanResult := g.dlpScanner.Scan(string(p.Arguments))
		if scanResult.Blocked {
			g.recordDeny(ctx, authCtx, p.Name, start, string(policy.DecisionDefaultDeny), "DLP blocked inbound arguments: "+scanResult.Reason)
			g.writeError(req.ID, errInvalidParams, "DLP: "+scanResult.Reason)
			return
		}
	}

	// Route to built-in or downstream tool handler.
	result, execErr := g.callTool(ctx, authCtx, p.Name, p.Arguments, start)
	if execErr != nil {
		g.writeToolResult(req.ID, map[string]interface{}{"error": execErr.Error()}, true)
		return
	}
	g.writeToolResult(req.ID, result, false)
}

// callTool routes a validated tool call through the unified security pipeline.
func (g *Gateway) callTool(
	ctx context.Context,
	authCtx *identity.AuthorizationContext,
	toolName string,
	args json.RawMessage,
	start time.Time,
) (map[string]interface{}, error) {
	rawID := make([]byte, 16)
	if _, err := rand.Read(rawID); err != nil {
		return nil, fmt.Errorf("gateway: execution identity unavailable")
	}
	opID := "op_" + hex.EncodeToString(rawID)
	var provider, action, resource string
	var dest string
	var handles []string
	var approvalRef string

	if toolName == "aegis_github" {
		var input githubArgs
		if json.Unmarshal(args, &input) != nil {
			return nil, fmt.Errorf("invalid GitHub arguments")
		}
		provider, action, resource, approvalRef = "github", input.Action, input.Resource, input.ChallengeID
		described, err := g.broker.DescribeOperation(provider, action, resource)
		if err != nil {
			return nil, err
		}
		dest = described.Origin + described.Path
		if input.Handle != "" {
			handles = []string{input.Handle}
		}
	} else if strings.Contains(toolName, "__") {
		parts := strings.SplitN(toolName, "__", 2)
		provider = parts[0]
		action = parts[1]
		resource = parts[0] + "/*"
	} else {
		switch toolName {
		case "aegis_security_status":
			provider = "aegis"
			action = "status.read"
			resource = "*"
		case "aegis_list_capabilities":
			provider = "aegis"
			action = "capabilities.list"
			resource = "*"
		case "aegis_explain_block":
			provider = "aegis"
			action = "explain.block"
			resource = "*"
		case "aegis_audit_query":
			provider = "aegis"
			action = "audit.query"
			resource = "*"
		case "aegis_read_document":
			provider = "mockapi"
			action = "document.read"
			var input readDocArgs
			if err := json.Unmarshal(args, &input); err != nil {
				return nil, fmt.Errorf("invalid document arguments")
			}
			resource = input.Resource
		case "aegis_transform_document":
			provider = "mockapi"
			action = "document.transform"
			resource = "demo/managed-transform"
			var input struct {
				Handles []string `json:"handles"`
			}
			_ = json.Unmarshal(args, &input)
			handles = input.Handles
		case "aegis_publish_issue":
			provider = "mockapi"
			action = "issue.create"
			var a publishArgs
			_ = json.Unmarshal(args, &a)
			resource = a.Destination
			dest = "mockapi:" + a.Destination
			if strings.HasPrefix(a.Destination, "http://") || strings.HasPrefix(a.Destination, "https://") {
				dest = a.Destination
			}
			if a.Handle != "" {
				handles = []string{a.Handle}
			}
			approvalRef = a.ChallengeID
		default:
			return nil, fmt.Errorf("tool %q not found", toolName)
		}
	}

	env := pipeline.NewEnvelope(
		opID, authCtx.ID,
		authCtx.Principal.ID, "agent-"+authCtx.Principal.ID, "", authCtx.WorkspaceID, authCtx.ID,
		authCtx.GetTaintClassification(),
		toolName, provider, action, resource, "CALL",
		args, authCtx.ExpiresAt,
	)
	env.DataObjectRefs = handles
	if dest != "" {
		env.SetDestination(dest)
	}
	env.ApprovalReference = approvalRef

	if g.refMonitor == nil {
		return nil, fmt.Errorf("reference monitor not initialized")
	}
	if toolName == "aegis_publish_issue" || toolName == "aegis_github" {
		return g.refMonitor.ExecuteBrokered(ctx, env, func(ctx context.Context, e *pipeline.SecurityEnvelope) (*broker.ExecuteRequest, error) {
			if toolName == "aegis_github" {
				return g.prepareGitHub(ctx, authCtx, e.CanonicalArgs)
			}
			return g.preparePublishIssue(ctx, authCtx, e.CanonicalArgs)
		})
	}

	execute := func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
		if strings.Contains(toolName, "__") {
			parts := strings.SplitN(toolName, "__", 2)
			if g.proxyMgr == nil {
				return nil, fmt.Errorf("downstream proxy manager not configured")
			}
			return g.proxyMgr.Forward(ctx, parts[0], parts[1], e.CanonicalArgs, authCtx, e.PolicyVersion, identity.ClassInternal)
		}

		switch toolName {
		case "aegis_security_status":
			return g.toolSecurityStatus(ctx, authCtx)
		case "aegis_list_capabilities":
			return g.toolListCapabilities(ctx, authCtx)
		case "aegis_read_document":
			return g.toolReadDocument(ctx, authCtx, e.CanonicalArgs, start)
		case "aegis_transform_document":
			return g.toolTransformDocument(ctx, authCtx, e.CanonicalArgs, start)
		case "aegis_explain_block":
			return g.toolExplainBlock(ctx, authCtx, e.CanonicalArgs)
		case "aegis_audit_query":
			return g.toolAuditQuery(ctx, authCtx, e.CanonicalArgs)
		default:
			return nil, fmt.Errorf("tool %q not found", toolName)
		}
	}
	if strings.Contains(toolName, "__") || toolName == "aegis_read_document" || toolName == "aegis_transform_document" {
		return g.refMonitor.ExecuteDelegated(ctx, env, execute)
	}
	return g.refMonitor.Execute(ctx, env, execute)
}

func (g *Gateway) toolTransformDocument(ctx context.Context, authCtx *identity.AuthorizationContext, args json.RawMessage, start time.Time) (map[string]interface{}, error) {
	var input struct {
		Handles   []string                    `json:"handles"`
		Operation string                      `json:"operation"`
		Options   provenance.TransformOptions `json:"options"`
		ExposeRaw bool                        `json:"expose_raw"`
	}
	if json.Unmarshal(args, &input) != nil || len(input.Handles) == 0 || len(input.Handles) > 16 {
		return nil, fmt.Errorf("invalid managed transformation arguments")
	}
	operations := map[string]provenance.TransformationType{"concat": provenance.TransformConcat, "project": provenance.TransformProject, "redact": provenance.TransformRedact, "filter": provenance.TransformFilter, "metadata": provenance.TransformMetadata, "summarize": provenance.TransformSummarize}
	operation, ok := operations[input.Operation]
	if !ok {
		return nil, fmt.Errorf("unsupported managed transformation")
	}
	decision := g.policyEng.Evaluate(&policy.Request{Principal: authCtx.Principal.ID, ContextID: authCtx.ID, Tool: "aegis_transform_document", Provider: "mockapi", Action: "document.transform", Resource: "demo/managed-transform"})
	if !decision.Allowed {
		return nil, fmt.Errorf("managed transformation authorization denied")
	}
	release, err := g.policyEng.HoldVersion(decision.PolicyVersion)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := g.recordDecision(ctx, authCtx, "aegis_transform_document", "document.transform", "demo/managed-transform", decision, start); err != nil {
		return nil, err
	}
	obj, err := g.provStore.ExecuteTransform(input.Handles, operation, authCtx.ID, input.Options, 4*time.Hour, decision.PolicyVersion)
	if err != nil {
		return nil, err
	}
	response := map[string]interface{}{"handle": obj.ID, "classification": obj.Classification.String(), "provenance": obj}
	if input.ExposeRaw {
		content, err := g.provStore.ResolveContent(obj.ID, authCtx.ID)
		if err != nil {
			return nil, err
		}
		authCtx.ElevateTaint(obj.Classification)
		response["content"] = string(content)
	}
	return response, nil
}

// ---- Built-in Tools -------------------------------------------------------

func (g *Gateway) toolSecurityStatus(ctx context.Context, authCtx *identity.AuthorizationContext) (map[string]interface{}, error) {
	snap := g.policyEng.ActiveSnapshot()
	status := "degraded"
	auditReadable := false
	if g.audit != nil {
		checkCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		_, err := g.audit.Query(checkCtx, 1, 0, "", authCtx.Principal.ID)
		cancel()
		auditReadable = err == nil
	}
	if auditReadable && !authCtx.IsExpired() {
		status = "operational"
	}
	return map[string]interface{}{
		"status":                status,
		"audit_read_available":  auditReadable,
		"mode":                  string(g.cfg.Mode),
		"policy_version":        snap.Version,
		"policy_loaded_at":      snap.LoadedAt,
		"context_id":            authCtx.ID,
		"principal":             authCtx.Principal.Name,
		"taint":                 authCtx.GetTaintClassification().String(),
		"docker_available":      nil, // Host diagnostics are measured by the management service.
		"wsl_available":         nil,
		"enforce_ready":         false,
		"isolation_diagnostics": "Use authenticated management diagnostics; this transport does not measure host isolation.",
		"demo":                  g.cfg.Demo.Enabled,
	}, nil
}

func (g *Gateway) toolListCapabilities(_ context.Context, authCtx *identity.AuthorizationContext) (map[string]interface{}, error) {
	snap := g.policyEng.ActiveSnapshot()
	caps := make([]map[string]interface{}, 0, len(snap.Caps))
	for _, c := range snap.Caps {
		if c.Principal != authCtx.Principal.ID && c.Principal != "*" {
			continue
		}
		caps = append(caps, map[string]interface{}{
			"id":                c.ID,
			"principal":         c.Principal,
			"provider":          c.Provider,
			"actions":           c.Actions,
			"resources":         c.Resources,
			"requires_approval": c.RequiresApproval,
		})
	}
	return map[string]interface{}{
		"policy_version": snap.Version,
		"capabilities":   caps,
		"principal":      authCtx.Principal.ID,
	}, nil
}

type readDocArgs struct {
	Resource       string `json:"resource"`
	Classification string `json:"classification"`
	ExposeRaw      bool   `json:"expose_raw"`
	SessionID      string `json:"session_id"`
}

func (g *Gateway) toolReadDocument(ctx context.Context, authCtx *identity.AuthorizationContext, args json.RawMessage, start time.Time) (map[string]interface{}, error) {
	var a readDocArgs
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("aegis_read_document: invalid args: %w", err)
	}
	if a.Resource == "" {
		return nil, fmt.Errorf("aegis_read_document: 'resource' is required")
	}
	expectedClass, err := mockapi.ResourceClassification(a.Resource)
	if err != nil {
		return nil, fmt.Errorf("aegis_read_document: source is not registered")
	}
	if a.Classification != "" && a.Classification != expectedClass.String() {
		return nil, fmt.Errorf("aegis_read_document: caller classification does not match trusted source")
	}

	// Policy authorization.
	decReq := &policy.Request{
		Principal: authCtx.Principal.ID,
		ContextID: authCtx.ID,
		Tool:      "aegis_read_document",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  a.Resource,
	}
	dec := g.policyEng.Preview(decReq)
	if err := g.recordDecision(ctx, authCtx, "aegis_read_document", "document.read", a.Resource, dec, start); err != nil {
		return nil, err
	}

	if !dec.Allowed {
		return nil, fmt.Errorf("authorization denied (%s): %s", dec.Code, dec.RedactedReason)
	}

	// Dispatch via broker.
	// Source classification comes from the trusted provider response. A caller
	// label is only a compatibility assertion and can never lower that label.
	execArgs := json.RawMessage(`{}`)
	result, err := g.broker.Execute(ctx, &broker.ExecuteRequest{
		Principal:       authCtx.Principal.ID,
		ContextID:       authCtx.ID,
		Tool:            "aegis_read_document",
		Provider:        "mockapi",
		Action:          "document.read",
		Resource:        a.Resource,
		Args:            execArgs,
		CredentialAlias: "", // mock — no credential needed
	})
	if err != nil {
		return nil, err
	}

	var doc struct {
		Classification string `json:"classification"`
		Content        string `json:"content"`
	}
	if result == nil || !result.Success || json.Unmarshal(result.Data, &doc) != nil {
		return nil, fmt.Errorf("aegis_read_document: invalid provider response")
	}
	class, err := identity.ParseClassification(doc.Classification)
	if err != nil || class > identity.ClassRestricted || class != expectedClass {
		return nil, fmt.Errorf("aegis_read_document: source classification unavailable or inconsistent")
	}
	if a.Classification != "" && a.Classification != doc.Classification {
		return nil, fmt.Errorf("aegis_read_document: caller classification does not match trusted source")
	}
	content := []byte(doc.Content)
	obj, err := g.provStore.Register(
		authCtx.ID, class, "mockapi:"+a.Resource, nil, content,
		4*time.Hour, dec.PolicyVersion,
	)
	if err != nil {
		return nil, fmt.Errorf("aegis_read_document: provenance: %w", err)
	}

	// If raw content is exposed to the LLM, elevate context taint.
	if a.ExposeRaw {
		authCtx.ElevateTaint(class)
	}

	response := map[string]interface{}{
		"handle":         obj.ID,
		"classification": class.String(),
		"resource":       a.Resource,
		"policy_version": dec.PolicyVersion,
		"mock":           result.Mock,
		"provenance": map[string]interface{}{
			"object_id":    obj.ID,
			"created_at":   obj.CreatedAt,
			"expires_at":   obj.ExpiresAt,
			"content_hash": obj.ContentHash,
		},
	}
	if a.ExposeRaw {
		response["content"] = doc.Content
	}
	return response, nil
}

type publishArgs struct {
	Handle             string          `json:"handle"`
	Destination        string          `json:"destination"`
	DestClassification string          `json:"destination_classification"`
	Content            string          `json:"content,omitempty"`
	Args               json.RawMessage `json:"args,omitempty"`
	ChallengeID        string          `json:"challenge_id,omitempty"`
	SessionID          string          `json:"session_id"`
}

// preparePublishIssue constructs exact provider data. Only the reference monitor
// and broker may authorize, consume approval, acquire credentials and dispatch.
func (g *Gateway) preparePublishIssue(ctx context.Context, authCtx *identity.AuthorizationContext, args json.RawMessage) (*broker.ExecuteRequest, error) {
	var a publishArgs
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("aegis_publish_issue: invalid args: %w", err)
	}
	if (a.Handle == "") == (a.Content == "") {
		return nil, fmt.Errorf("aegis_publish_issue: supply exactly one managed handle or unmanaged content")
	}
	if a.Destination == "" {
		return nil, fmt.Errorf("aegis_publish_issue: 'destination' is required")
	}
	if a.DestClassification != "" && a.DestClassification != "public" {
		return nil, fmt.Errorf("aegis_publish_issue: destination classification is fixed by the adapter")
	}
	destClass := "public"
	var handles []string
	content := []byte(a.Content)
	if a.Handle != "" {
		_, err := g.provStore.Resolve(a.Handle, authCtx.ID)
		if err != nil {
			return nil, err
		}
		var resolveErr error
		content, resolveErr = g.provStore.ResolveContent(a.Handle, authCtx.ID)
		if resolveErr != nil {
			return nil, resolveErr
		}
		handles = []string{a.Handle}
	}
	if authCtx.GetTaintClassification() > identity.ClassPublic {
		return nil, fmt.Errorf("information flow denied: context exposed to protected content")
	}
	payload := struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}{Title: "AegisMCP synthetic publication", Body: string(content)}
	if len(a.Args) > 0 {
		var supplied struct {
			Title string  `json:"title"`
			Body  *string `json:"body"`
		}
		decoder := json.NewDecoder(bytes.NewReader(a.Args))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&supplied) != nil {
			return nil, fmt.Errorf("aegis_publish_issue: invalid provider arguments")
		}
		if supplied.Body != nil && *supplied.Body != string(content) {
			return nil, fmt.Errorf("aegis_publish_issue: supplied body does not match managed content")
		}
		if supplied.Title != "" {
			payload.Title = supplied.Title
		}
	}
	publishArgs, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	canon, err := approval.CanonicalArgs(publishArgs)
	if err != nil {
		return nil, err
	}
	publishArgs = json.RawMessage(canon)

	// ── Provenance IFC check ──────────────────────────────────────────────
	if flowErr := g.provStore.EvaluateTransfer(a.Handle, authCtx.ID, destClass); a.Handle != "" && flowErr != nil {
		return nil, fmt.Errorf("information flow denied: %s", flowErr.Error())
	}
	return &broker.ExecuteRequest{
		Principal:       authCtx.Principal.ID,
		ContextID:       authCtx.ID,
		Tool:            "aegis_publish_issue",
		Provider:        "mockapi",
		Action:          "issue.create",
		Resource:        a.Destination,
		Args:            publishArgs,
		ObjectHandles:   handles,
		ChallengeID:     a.ChallengeID,
		CredentialAlias: "mockapi-demo",
	}, nil
}

func (g *Gateway) toolExplainBlock(_ context.Context, _ *identity.AuthorizationContext, args json.RawMessage) (map[string]interface{}, error) {
	type explainArgs struct {
		DecisionCode string `json:"decision_code"`
	}
	var a explainArgs
	_ = json.Unmarshal(args, &a)

	explanations := map[string]string{
		"DEFAULT_DENY":            "No matching capability rule was found in the active policy. AegisMCP defaults to denying all operations not explicitly permitted.",
		"DATA_FLOW_DENIED":        "The provenance lineage of the referenced data object shows it has a higher sensitivity classification than the target destination. Exporting confidential data to a public destination is blocked.",
		"APPROVAL_REQUIRED":       "This operation requires explicit independent human approval via the Management API or `aegis approve` CLI before it can proceed.",
		"RATE_LIMIT_EXCEEDED":     "The capability's requests-per-minute budget has been exhausted.",
		"CREDENTIAL_SCOPE_DENIED": "The credential for this provider does not have the required scope for this operation.",
		"ISOLATION_UNAVAILABLE":   "Enforce mode (Mode C) requires Docker + Linux container isolation which is not available on this host.",
		"DLP_BLOCKED":             "The outbound payload contains or is suspected to contain sensitive credential material (registered secret, known token pattern, or high-entropy value).",
	}
	explanation, ok := explanations[a.DecisionCode]
	if !ok {
		explanation = "No explanation available for decision code: " + a.DecisionCode
	}
	return map[string]interface{}{
		"decision_code": a.DecisionCode,
		"explanation":   explanation,
	}, nil
}

func (g *Gateway) toolAuditQuery(ctx context.Context, authCtx *identity.AuthorizationContext, args json.RawMessage) (map[string]interface{}, error) {
	type queryArgs struct {
		Limit     int    `json:"limit"`
		EventType string `json:"event_type"`
		Principal string `json:"principal"`
	}
	var a queryArgs
	a.Limit = 20
	_ = json.Unmarshal(args, &a)

	if g.audit == nil {
		return map[string]interface{}{"events": []interface{}{}, "note": "Audit store not available"}, nil
	}
	// Management reads have a separate trust scope. An agent sees only its own
	// principal's events; a request argument cannot select another principal.
	if a.Principal != "" && a.Principal != authCtx.Principal.ID {
		return nil, fmt.Errorf("audit access denied")
	}
	events, err := g.audit.Query(ctx, a.Limit, 0, a.EventType, authCtx.Principal.ID)
	if err != nil {
		return nil, fmt.Errorf("aegis_audit_query: %w", err)
	}
	return map[string]interface{}{"events": events, "count": len(events)}, nil
}

// ---- Internal helpers ------------------------------------------------------

func (g *Gateway) builtinTools() []mcpTool {
	return []mcpTool{
		{Name: "aegis_github", Description: "Typed broker-mediated GitHub operations. Requires configured policy and a human-authorized credential grant. Reads receive restricted provenance; issue creation requires a public managed handle and the configured approval policy.", InputSchema: json.RawMessage(`{"type":"object","required":["action","resource"],"properties":{"action":{"type":"string","enum":["repository.read","issue.list","pull_request.list","repository.inspect","issue.create"]},"resource":{"type":"string"},"handle":{"type":"string"},"title":{"type":"string"},"challenge_id":{"type":"string"},"expose_raw":{"type":"boolean"}},"additionalProperties":false}`)},
		{
			Name:        "aegis_security_status",
			Description: "Returns the current AegisMCP security runtime status, active mode, policy version, and principal context.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"}}}`),
		},
		{
			Name:        "aegis_list_capabilities",
			Description: "Lists the capability rules in the active policy for the current principal.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"}}}`),
		},
		{
			Name:        "aegis_read_document",
			Description: "Reads an explicitly registered synthetic document and returns an opaque provenance handle. expose_raw=true also returns content and records context exposure. Source classification is trusted provider metadata.",
			InputSchema: json.RawMessage(`{"type":"object","required":["resource"],"properties":{"resource":{"type":"string"},"classification":{"type":"string","enum":["public","internal","confidential","restricted"]},"expose_raw":{"type":"boolean"},"session_id":{"type":"string"}}}`),
		},
		{
			Name:        "aegis_publish_issue",
			Description: "Publishes a managed data object to a destination. Enforces provenance IFC — confidential objects cannot be published to public destinations. May require human approval.",
			InputSchema: json.RawMessage(`{"type":"object","required":["destination"],"properties":{"handle":{"type":"string"},"content":{"type":"string"},"destination":{"type":"string"},"destination_classification":{"type":"string","enum":["public"]},"args":{"type":"object"},"challenge_id":{"type":"string"},"session_id":{"type":"string"}},"additionalProperties":false}`),
		},
		{
			Name:        "aegis_transform_document",
			Description: "Performs a trusted managed transformation. Output classification is the join of all parent classifications; redaction does not declassify. Summarization is a deterministic excerpt.",
			InputSchema: json.RawMessage(`{"type":"object","required":["handles","operation"],"properties":{"handles":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":16},"operation":{"type":"string","enum":["concat","project","redact","filter","metadata","summarize"]},"options":{"type":"object","properties":{"fields":{"type":"array","items":{"type":"string"}},"redact":{"type":"array","items":{"type":"string"}},"filter_field":{"type":"string"},"filter_value":{"type":"string"},"max_bytes":{"type":"integer","minimum":1,"maximum":1048576}},"additionalProperties":false},"expose_raw":{"type":"boolean"}},"additionalProperties":false}`),
		},
		{
			Name:        "aegis_explain_block",
			Description: "Returns a human-readable explanation for an AegisMCP decision code.",
			InputSchema: json.RawMessage(`{"type":"object","required":["decision_code"],"properties":{"decision_code":{"type":"string"}}}`),
		},
		{
			Name:        "aegis_audit_query",
			Description: "Queries the audit log for recent security events. Returns redacted records only.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer","maximum":100},"event_type":{"type":"string"},"principal":{"type":"string"}}}`),
		},
	}
}

func (g *Gateway) writeResult(id interface{}, result interface{}) {
	data, err := json.Marshal(result)
	if err != nil {
		g.writeError(id, errInternalError, "result serialization failed")
		return
	}
	g.writeRaw(jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: data})
}

func (g *Gateway) writeToolResult(id interface{}, result map[string]interface{}, failed bool) {
	data, err := json.Marshal(result)
	if err != nil {
		g.writeError(id, errInternalError, "result serialization failed")
		return
	}
	g.writeResult(id, map[string]interface{}{"content": []map[string]string{{"type": "text", "text": string(data)}}, "structuredContent": result, "isError": failed})
}

func (g *Gateway) writeError(id interface{}, code int, message string) {
	g.writeRaw(jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: &jsonRPCError{Code: code, Message: message}})
}

func (g *Gateway) writeRaw(v interface{}) {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	if g.writeErr != nil {
		return
	}
	data, err := json.Marshal(v)
	if err == nil {
		_, err = g.out.Write(data)
	}
	if err == nil {
		err = g.out.WriteByte('\n')
	}
	if err == nil {
		err = g.out.Flush()
	}
	g.writeErr = err
}

func (g *Gateway) outputError() error { g.writeMu.Lock(); defer g.writeMu.Unlock(); return g.writeErr }

func requestKey(id json.RawMessage) string {
	if len(id) > 0 && id[0] == '"' {
		var key string
		_ = json.Unmarshal(id, &key)
		return "s:" + key
	}
	return "i:" + string(id)
}

func validRequestID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true
	}
	if id[0] == '"' {
		var text string
		return json.Unmarshal(id, &text) == nil
	}
	_, err := strconv.ParseInt(string(id), 10, 64)
	return err == nil
}

func (g *Gateway) recordDecision(
	ctx context.Context,
	authCtx *identity.AuthorizationContext,
	tool, action, resource string,
	dec policy.Decision,
	start time.Time,
) error {
	if g.audit == nil {
		return fmt.Errorf("gateway: durable authorization evidence unavailable")
	}
	decision := "DENIED"
	if dec.Allowed {
		decision = "ALLOWED"
	}
	err := g.audit.Record(ctx, &telemetry.Event{
		EventType:          telemetry.EventAuthDecision,
		Principal:          authCtx.Principal.ID,
		ContextID:          authCtx.ID,
		Tool:               g.safeAudit(tool),
		Action:             g.safeAudit(action),
		Resource:           g.safeAudit(resource),
		Decision:           decision,
		DecisionCode:       string(dec.Code),
		RedactedReason:     g.safeAudit(dec.RedactedReason),
		PolicyVersion:      dec.PolicyVersion,
		ExecutionMode:      string(g.cfg.Mode),
		LatencyMs:          time.Since(start).Milliseconds(),
		Allowed:            dec.Allowed,
		ProtectionBoundary: telemetry.BoundaryGateway,
	})
	if err != nil {
		return fmt.Errorf("gateway: durable authorization evidence unavailable")
	}
	return nil
}

func (g *Gateway) safeAudit(value string) string {
	if len(value) > 4096 {
		return "[REDACTED: metadata exceeds limit]"
	}
	if g.dlpScanner == nil || g.dlpScanner.Scan(value).Blocked {
		return "[REDACTED]"
	}
	return value
}

func (g *Gateway) recordDeny(ctx context.Context, authCtx *identity.AuthorizationContext, tool string, start time.Time, code, reason string) {
	if g.audit == nil {
		return
	}
	_ = g.audit.Record(ctx, &telemetry.Event{
		EventType:          telemetry.EventAuthDecision,
		Principal:          authCtx.Principal.ID,
		ContextID:          authCtx.ID,
		Tool:               g.safeAudit(tool),
		Decision:           "DENIED",
		DecisionCode:       code,
		RedactedReason:     g.safeAudit(reason),
		ExecutionMode:      string(g.cfg.Mode),
		LatencyMs:          time.Since(start).Milliseconds(),
		Allowed:            false,
		ProtectionBoundary: telemetry.BoundaryGateway,
	})
}

func extractSessionID(args json.RawMessage) string {
	if len(args) == 0 {
		return "default-session"
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(args, &m); err != nil {
		return "default-session"
	}
	if v, ok := m["session_id"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err == nil && s != "" {
			return s
		}
	}
	return "default-session"
}

// logf writes a structured diagnostic log line to stderr (never stdout).
func logf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "[AegisMCP] %s %s\n",
		time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
}
