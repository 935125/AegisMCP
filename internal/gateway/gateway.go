// Package gateway implements the AegisMCP MCP gateway.
//
// The gateway speaks the Model Context Protocol (MCP) JSON-RPC 2.0 protocol
// over stdio. All MCP message framing uses os.Stdout exclusively.
// All diagnostic and structured logs MUST write to os.Stderr.
//
// The security pipeline for each tool call is:
//   1. Principal & context resolution
//   2. Tool schema & payload size validation
//   3. Capability authorization (default-deny)
//   4. Provenance IFC evaluation
//   5. Outbound DLP scanning
//   6. Approval verification (if required)
//   7. Trusted Execution Broker dispatch
//   8. Audit event recording
package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

// ---- MCP Protocol Types ----------------------------------------------------

const mcpProtocolVersion = "2024-11-05"

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id,omitempty"`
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
	cfg        *config.Config
	resolver   *identity.Resolver
	policyEng  *policy.Engine
	provStore  *provenance.Store
	dlpScanner *scanner.Scanner
	approvalEng *approval.Engine
	broker     *broker.Broker
	audit      *telemetry.Store
	maxPayload int64

	in  *bufio.Reader
	out *bufio.Writer
}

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
) *Gateway {
	max := cfg.MaxPayloadBytes
	if max <= 0 {
		max = 1 * 1024 * 1024
	}
	return &Gateway{
		cfg:         cfg,
		resolver:    resolver,
		policyEng:   pol,
		provStore:   prov,
		dlpScanner:  scan,
		approvalEng: appr,
		broker:      brk,
		audit:       audit,
		maxPayload:  max,
		in:          bufio.NewReader(os.Stdin),
		out:         bufio.NewWriter(os.Stdout),
	}
}

// Run is the main MCP stdio event loop.
func (g *Gateway) Run(ctx context.Context) error {
	logf("AegisMCP gateway started (mode=%s)", g.cfg.Mode)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line, err := g.in.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				logf("stdin closed, shutting down")
				return nil
			}
			return fmt.Errorf("gateway: read: %w", err)
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Enforce message size limit.
		if int64(len(line)) > g.maxPayload {
			g.writeError(nil, errInvalidRequest, fmt.Sprintf("message size %d exceeds limit %d", len(line), g.maxPayload))
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			g.writeError(nil, errParseError, "invalid JSON")
			continue
		}

		if req.JSONRPC != "2.0" {
			g.writeError(req.ID, errInvalidRequest, "only JSON-RPC 2.0 is supported")
			continue
		}

		g.dispatch(ctx, &req)
	}
}

// dispatch routes an incoming request to the appropriate handler.
func (g *Gateway) dispatch(ctx context.Context, req *jsonRPCRequest) {
	switch req.Method {
	case "initialize":
		g.handleInitialize(req)
	case "notifications/initialized":
		// No response — this is a notification.
		logf("client initialized")
	case "ping":
		g.writeResult(req.ID, map[string]string{"status": "ok"})
	case "tools/list":
		g.handleToolsList(req)
	case "tools/call":
		g.handleToolsCall(ctx, req)
	default:
		g.writeError(req.ID, errMethodNotFound, fmt.Sprintf("unknown method %q", req.Method))
	}
}

// ---- Handlers -------------------------------------------------------------

func (g *Gateway) handleInitialize(req *jsonRPCRequest) {
	result := map[string]interface{}{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
		"serverInfo": map[string]interface{}{
			"name":    "AegisMCP",
			"version": "2.0.0",
		},
	}
	g.writeResult(req.ID, result)

	// Send initialized notification (server→client).
	notif := jsonRPCNotification{
		JSONRPC: "2.0",
		Method:  "notifications/initialized",
	}
	g.writeRaw(notif)
}

func (g *Gateway) handleToolsList(req *jsonRPCRequest) {
	tools := g.builtinTools()
	g.writeResult(req.ID, map[string]interface{}{"tools": tools})
}

func (g *Gateway) handleToolsCall(ctx context.Context, req *jsonRPCRequest) {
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

	// Resolve authorization context (session ID from tool arguments or generated).
	sessionID := extractSessionID(p.Arguments)
	authCtx, err := g.resolver.Resolve(sessionID)
	if err != nil {
		g.writeError(req.ID, errInvalidRequest, "identity resolution failed")
		return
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

	// Route to built-in tool handler.
	result, execErr := g.callTool(ctx, authCtx, p.Name, p.Arguments, start)
	if execErr != nil {
		g.writeError(req.ID, errInternalError, execErr.Error())
		return
	}
	g.writeResult(req.ID, result)
}

// callTool routes a validated tool call through the security pipeline.
func (g *Gateway) callTool(
	ctx context.Context,
	authCtx *identity.AuthorizationContext,
	toolName string,
	args json.RawMessage,
	start time.Time,
) (map[string]interface{}, error) {
	switch toolName {
	case "aegis_security_status":
		return g.toolSecurityStatus(ctx, authCtx)
	case "aegis_list_capabilities":
		return g.toolListCapabilities(ctx, authCtx)
	case "aegis_read_document":
		return g.toolReadDocument(ctx, authCtx, args, start)
	case "aegis_publish_issue":
		return g.toolPublishIssue(ctx, authCtx, args, start)
	case "aegis_explain_block":
		return g.toolExplainBlock(ctx, authCtx, args)
	case "aegis_audit_query":
		return g.toolAuditQuery(ctx, authCtx, args)
	default:
		return nil, fmt.Errorf("tool %q not found", toolName)
	}
}

// ---- Built-in Tools -------------------------------------------------------

func (g *Gateway) toolSecurityStatus(_ context.Context, authCtx *identity.AuthorizationContext) (map[string]interface{}, error) {
	snap := g.policyEng.ActiveSnapshot()
	return map[string]interface{}{
		"status":           "operational",
		"mode":             string(g.cfg.Mode),
		"policy_version":   snap.Version,
		"policy_loaded_at": snap.LoadedAt,
		"context_id":       authCtx.ID,
		"principal":        authCtx.Principal.Name,
		"taint":            authCtx.GetTaintClassification().String(),
		"docker_available": false, // Phase 7 will set this dynamically
		"wsl_available":    false,
		"enforce_ready":    false,
		"demo":             g.cfg.Demo.Enabled,
	}, nil
}

func (g *Gateway) toolListCapabilities(_ context.Context, authCtx *identity.AuthorizationContext) (map[string]interface{}, error) {
	snap := g.policyEng.ActiveSnapshot()
	caps := make([]map[string]interface{}, 0, len(snap.Caps))
	for _, c := range snap.Caps {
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
	if a.Classification == "" {
		a.Classification = "public"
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
	dec := g.policyEng.Evaluate(decReq)
	g.recordDecision(ctx, authCtx, "aegis_read_document", "document.read", a.Resource, dec, start)

	if !dec.Allowed {
		return nil, fmt.Errorf("authorization denied (%s): %s", dec.Code, dec.RedactedReason)
	}

	// Dispatch via broker.
	execArgs, _ := json.Marshal(map[string]string{"classification": a.Classification})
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

	// Register provenance object.
	class, _ := identity.ParseClassification(a.Classification)
	content := []byte(a.Resource + "|" + a.Classification)
	obj, err := g.provStore.Register(
		authCtx.ID, class, "document.read", nil, content,
		4*time.Hour, dec.PolicyVersion,
	)
	if err != nil {
		return nil, fmt.Errorf("aegis_read_document: provenance: %w", err)
	}

	// If raw content is exposed to the LLM, elevate context taint.
	if a.ExposeRaw && class > identity.ClassPublic {
		authCtx.ElevateTaint(class)
	}

	return map[string]interface{}{
		"handle":         obj.ID,
		"classification": a.Classification,
		"resource":       a.Resource,
		"policy_version": dec.PolicyVersion,
		"mock":           result.Mock,
		"content":        string(result.Data),
		"provenance": map[string]interface{}{
			"object_id":    obj.ID,
			"created_at":   obj.CreatedAt,
			"expires_at":   obj.ExpiresAt,
			"content_hash": obj.ContentHash,
		},
	}, nil
}

type publishArgs struct {
	Handle        string          `json:"handle"`
	Destination   string          `json:"destination"`
	DestClassification string     `json:"destination_classification"`
	Content       string          `json:"content,omitempty"`
	Args          json.RawMessage `json:"args,omitempty"`
	ChallengeID   string          `json:"challenge_id,omitempty"`
	SessionID     string          `json:"session_id"`
}

func (g *Gateway) toolPublishIssue(ctx context.Context, authCtx *identity.AuthorizationContext, args json.RawMessage, start time.Time) (map[string]interface{}, error) {
	var a publishArgs
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("aegis_publish_issue: invalid args: %w", err)
	}
	if a.Handle == "" {
		return nil, fmt.Errorf("aegis_publish_issue: 'handle' is required")
	}
	if a.Destination == "" {
		return nil, fmt.Errorf("aegis_publish_issue: 'destination' is required")
	}
	destClass := "public"
	if a.DestClassification != "" {
		destClass = a.DestClassification
	}

	// Policy authorization.
	decReq := &policy.Request{
		Principal: authCtx.Principal.ID,
		ContextID: authCtx.ID,
		Tool:      "aegis_publish_issue",
		Provider:  "mockapi",
		Action:    "issue.create",
		Resource:  a.Destination,
	}
	dec := g.policyEng.Evaluate(decReq)

	// ── Provenance IFC check ──────────────────────────────────────────────
	if flowErr := g.provStore.EvaluateTransfer(a.Handle, authCtx.ID, destClass); flowErr != nil {
		// Record flow denial.
		g.recordDecision(ctx, authCtx, "aegis_publish_issue", "issue.create", a.Destination,
			policy.Decision{Allowed: false, Code: policy.DecisionDataFlowDenied,
				RedactedReason: flowErr.Error(), PolicyVersion: dec.PolicyVersion}, start)
		return nil, fmt.Errorf("information flow denied: %s", flowErr.Error())
	}

	g.recordDecision(ctx, authCtx, "aegis_publish_issue", "issue.create", a.Destination, dec, start)
	if !dec.Allowed {
		if dec.RequiresApproval {
			// Create approval challenge.
			canon, _ := json.Marshal(map[string]string{"destination": a.Destination, "handle": a.Handle})
			challenge, err := g.approvalEng.Create(
				authCtx.Principal.ID, authCtx.ID,
				"aegis_publish_issue", "mockapi", "issue.create", a.Destination,
				canon, []string{a.Handle}, nil,
				dec.PolicyVersion, dec.CapabilityID,
			)
			if err != nil {
				return nil, fmt.Errorf("aegis_publish_issue: approval creation failed: %w", err)
			}
			return map[string]interface{}{
				"status":       "approval_required",
				"challenge_id": challenge.ID,
				"expires_at":   challenge.ExpiresAt,
				"message":      "Human approval required. Submit challenge_id via the management API or CLI.",
			}, nil
		}
		return nil, fmt.Errorf("authorization denied (%s): %s", dec.Code, dec.RedactedReason)
	}

	// Dispatch.
	publishArgs := a.Args
	if publishArgs == nil {
		publishArgs = json.RawMessage(`{"title":"AegisMCP Published Issue","body":"Content from managed object."}`)
	}
	result, err := g.broker.Execute(ctx, &broker.ExecuteRequest{
		Principal:       authCtx.Principal.ID,
		ContextID:       authCtx.ID,
		Tool:            "aegis_publish_issue",
		Provider:        "mockapi",
		Action:          "issue.create",
		Resource:        a.Destination,
		Args:            publishArgs,
		ObjectHandles:   []string{a.Handle},
		ChallengeID:     a.ChallengeID,
		CredentialAlias: "",
	})
	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"status":   "published",
		"mock":     result.Mock,
		"result":   result.Data,
		"handle":   a.Handle,
		"decision": "ALLOWED",
	}, nil
}

func (g *Gateway) toolExplainBlock(_ context.Context, _ *identity.AuthorizationContext, args json.RawMessage) (map[string]interface{}, error) {
	type explainArgs struct {
		DecisionCode string `json:"decision_code"`
	}
	var a explainArgs
	_ = json.Unmarshal(args, &a)

	explanations := map[string]string{
		"DEFAULT_DENY":           "No matching capability rule was found in the active policy. AegisMCP defaults to denying all operations not explicitly permitted.",
		"DATA_FLOW_DENIED":       "The provenance lineage of the referenced data object shows it has a higher sensitivity classification than the target destination. Exporting confidential data to a public destination is blocked.",
		"APPROVAL_REQUIRED":      "This operation requires explicit independent human approval via the Management API or `aegis approve` CLI before it can proceed.",
		"RATE_LIMIT_EXCEEDED":    "The capability's requests-per-minute budget has been exhausted.",
		"CREDENTIAL_SCOPE_DENIED": "The credential for this provider does not have the required scope for this operation.",
		"ISOLATION_UNAVAILABLE":  "Enforce mode (Mode C) requires Docker + Linux container isolation which is not available on this host.",
		"DLP_BLOCKED":            "The outbound payload contains or is suspected to contain sensitive credential material (registered secret, known token pattern, or high-entropy value).",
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

func (g *Gateway) toolAuditQuery(ctx context.Context, _ *identity.AuthorizationContext, args json.RawMessage) (map[string]interface{}, error) {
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
	events, err := g.audit.Query(ctx, a.Limit, 0, a.EventType, a.Principal)
	if err != nil {
		return nil, fmt.Errorf("aegis_audit_query: %w", err)
	}
	return map[string]interface{}{"events": events, "count": len(events)}, nil
}

// ---- Internal helpers ------------------------------------------------------

func (g *Gateway) builtinTools() []mcpTool {
	return []mcpTool{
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
			Description: "Reads a document resource and returns an opaque provenance handle. expose_raw=true exposes content to the LLM context and elevates the session taint classification.",
			InputSchema: json.RawMessage(`{"type":"object","required":["resource"],"properties":{"resource":{"type":"string"},"classification":{"type":"string","enum":["public","internal","confidential","restricted"]},"expose_raw":{"type":"boolean"},"session_id":{"type":"string"}}}`),
		},
		{
			Name:        "aegis_publish_issue",
			Description: "Publishes a managed data object to a destination. Enforces provenance IFC — confidential objects cannot be published to public destinations. May require human approval.",
			InputSchema: json.RawMessage(`{"type":"object","required":["handle","destination"],"properties":{"handle":{"type":"string"},"destination":{"type":"string"},"destination_classification":{"type":"string"},"args":{"type":"object"},"challenge_id":{"type":"string"},"session_id":{"type":"string"}}}`),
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
	data, _ := json.Marshal(result)
	g.writeRaw(jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: data})
}

func (g *Gateway) writeError(id interface{}, code int, message string) {
	g.writeRaw(jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: &jsonRPCError{Code: code, Message: message}})
}

func (g *Gateway) writeRaw(v interface{}) {
	data, _ := json.Marshal(v)
	g.out.Write(data)
	g.out.WriteByte('\n')
	g.out.Flush()
}

func (g *Gateway) recordDecision(
	ctx context.Context,
	authCtx *identity.AuthorizationContext,
	tool, action, resource string,
	dec policy.Decision,
	start time.Time,
) {
	if g.audit == nil {
		return
	}
	decision := "DENIED"
	if dec.Allowed {
		decision = "ALLOWED"
	}
	_ = g.audit.Record(ctx, &telemetry.Event{
		EventType:      telemetry.EventAuthDecision,
		Principal:      authCtx.Principal.ID,
		ContextID:      authCtx.ID,
		Tool:           tool,
		Action:         action,
		Resource:       resource,
		Decision:       decision,
		DecisionCode:   string(dec.Code),
		RedactedReason: dec.RedactedReason,
		PolicyVersion:  dec.PolicyVersion,
		ExecutionMode:  string(g.cfg.Mode),
		LatencyMs:      time.Since(start).Milliseconds(),
		Allowed:        dec.Allowed,
	})
}

func (g *Gateway) recordDeny(ctx context.Context, authCtx *identity.AuthorizationContext, tool string, start time.Time, code, reason string) {
	if g.audit == nil {
		return
	}
	_ = g.audit.Record(ctx, &telemetry.Event{
		EventType:      telemetry.EventAuthDecision,
		Principal:      authCtx.Principal.ID,
		ContextID:      authCtx.ID,
		Tool:           tool,
		Decision:       "DENIED",
		DecisionCode:   code,
		RedactedReason: reason,
		ExecutionMode:  string(g.cfg.Mode),
		LatencyMs:      time.Since(start).Milliseconds(),
		Allowed:        false,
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
