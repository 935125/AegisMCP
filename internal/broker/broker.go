// Package broker implements the final, independently checked execution boundary.
package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Provider adapters are trusted code. Preflight validates the exact typed
// operation without credentials or side effects before authorization completes.
type Provider interface {
	Name() string
	ValidateRequest(action, resource string, args json.RawMessage) error
	Execute(context.Context, string, string, json.RawMessage, string) (*ProviderResult, error)
}

type ProviderResult struct {
	Success  bool            `json:"success"`
	Data     json.RawMessage `json:"data,omitempty"`
	Mock     bool            `json:"mock"`
	Provider string          `json:"provider"`
	Action   string          `json:"action"`
	Resource string          `json:"resource"`
}

type ExecuteRequest struct {
	Principal            string
	ContextID            string
	Tool                 string
	Provider             string
	Action               string
	Resource             string
	Args                 json.RawMessage
	CredentialAlias      string
	ObjectHandles        []string
	ChallengeID          string
	GatewayPolicyVersion int // diagnostic only; never an authorization assertion
}

type Broker struct {
	policy     *policy.Engine
	provenance *provenance.Store
	scanner    *scanner.Scanner
	approval   *approval.Engine
	vault      *vault.Vault
	mu         sync.RWMutex
	providers  map[string]Provider
	audit      *telemetry.Store
	admission  chan struct{}
}

func New(pol *policy.Engine, prov *provenance.Store, scan *scanner.Scanner, appr *approval.Engine, v *vault.Vault) *Broker {
	return &Broker{policy: pol, provenance: prov, scanner: scan, approval: appr, vault: v, providers: make(map[string]Provider), admission: make(chan struct{}, 1)}
}

func (b *Broker) RegisterProvider(p Provider) {
	if p == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.providers[p.Name()] = p
}

// SetAuditStore configures required durable execution evidence. Nil fails closed.
func (b *Broker) SetAuditStore(audit *telemetry.Store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.audit = audit
}

func (b *Broker) Execute(ctx context.Context, input *ExecuteRequest) (*ProviderResult, error) {
	if input == nil || b.policy == nil || b.provenance == nil || b.scanner == nil || b.approval == nil || b.vault == nil {
		return nil, fmt.Errorf("broker: invalid request or unavailable security control")
	}
	// Admit before copying/parsing large payloads. Shared execution is deliberately
	// serialized; queued calls retain cancellation and all security checks.
	select {
	case b.admission <- struct{}{}:
		defer func() { <-b.admission }()
	case <-ctx.Done():
		return nil, fmt.Errorf("broker: execution cancelled while awaiting admission")
	}
	if len(input.Args) > 1<<20 {
		return nil, fmt.Errorf("broker: payload exceeds supported limit")
	}
	// Snapshot mutable request fields before binding approval or using credentials.
	req := *input
	req.Args = append(json.RawMessage(nil), input.Args...)
	req.ObjectHandles = append([]string(nil), input.ObjectHandles...)
	if len(req.Tool) == 0 || len(req.Tool) > 256 || len(req.Resource) > 1024 || len(req.ObjectHandles) > 64 || len(req.CredentialAlias) > 128 {
		return nil, fmt.Errorf("broker: operation identity or lineage exceeds limits")
	}
	auth := identity.FromContext(ctx)
	if auth == nil || auth.Principal == nil || auth.ID == "" || auth.Principal.ID == "" || auth.IsExpired() ||
		auth.ID != req.ContextID || auth.Principal.ID != req.Principal {
		return nil, fmt.Errorf("broker: trusted authorization context mismatch")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("broker: execution cancelled")
	}
	b.mu.RLock()
	provider := b.providers[req.Provider]
	audit := b.audit
	b.mu.RUnlock()
	if audit == nil {
		return nil, fmt.Errorf("broker: AUDIT_UNAVAILABLE")
	}
	if provider == nil {
		return nil, fmt.Errorf("broker: unknown provider")
	}
	canon, err := approval.CanonicalArgs(req.Args)
	if err != nil {
		return nil, fmt.Errorf("broker: invalid canonical arguments")
	}
	req.Args = json.RawMessage(canon)

	if strings.HasPrefix(req.Resource, "http://") || strings.HasPrefix(req.Resource, "https://") {
		canonResource, err := CanonicalizeDestination(req.Resource)
		if err != nil {
			return nil, fmt.Errorf("broker: destination canonicalization failed: %w", err)
		}
		req.Resource = canonResource
	}

	if err := provider.ValidateRequest(req.Action, req.Resource, req.Args); err != nil {
		return nil, fmt.Errorf("broker: invalid provider operation")
	}
	decision := b.policy.Evaluate(&policy.Request{Principal: req.Principal, ContextID: req.ContextID,
		Tool: req.Tool, Provider: req.Provider, Action: req.Action, Resource: req.Resource})
	if !decision.Allowed && decision.Code != policy.DecisionApprovalRequired {
		return nil, fmt.Errorf("broker: authorization denied (%s)", decision.Code)
	}
	release, err := b.policy.HoldVersion(decision.PolicyVersion)
	if err != nil {
		return nil, fmt.Errorf("broker: policy changed before execution")
	}
	defer release()

	// Every supported outbound operation targets an external/public sink. A caller
	// cannot upgrade its trust using a destination classification argument.
	outbound := req.Action != "document.read" && req.Action != "repository.read" && req.Action != "issue.list"
	if outbound && auth.GetTaintClassification() > identity.ClassPublic {
		return nil, fmt.Errorf("broker: DATA_FLOW_DENIED: context exposure prohibits public output")
	}
	if outbound && len(req.ObjectHandles) == 0 {
		return nil, fmt.Errorf("broker: UNKNOWN_PROVENANCE: managed outbound content required")
	}
	hashes := make([]string, 0, len(req.ObjectHandles))
	for _, handle := range req.ObjectHandles {
		object, err := b.provenance.Resolve(handle, req.ContextID)
		if err != nil {
			return nil, fmt.Errorf("broker: managed object resolution denied")
		}
		if outbound {
			if err := b.provenance.EvaluateTransfer(handle, req.ContextID, "public"); err != nil {
				return nil, fmt.Errorf("broker: DATA_FLOW_DENIED")
			}
			flow := b.policy.EvaluateFlow(object.Classification.String(), "public")
			if !flow.Allowed {
				return nil, fmt.Errorf("broker: DATA_FLOW_DENIED: policy forbids transfer")
			}
			// Managed provider writes carry their object's exact bytes in body.
			// A public handle cannot authorize substituted arbitrary content.
			var payload struct {
				Body string `json:"body"`
			}
			if err := json.Unmarshal(req.Args, &payload); err != nil || b.provenance.ValidateContent(handle, req.ContextID, []byte(payload.Body)) != nil {
				return nil, fmt.Errorf("broker: managed content substitution denied")
			}
		}
		hashes = append(hashes, object.ContentHash)
	}
	// Inspect both serialized JSON and decoded keys/string values so unicode
	// escapes cannot hide a registered credential from the scanner.
	// Scanner.Scan itself inspects decoded JSON keys/values, including Unicode
	// escapes. Repeating a flattened-body scan added allocations without inspecting
	// any additional outbound representation.
	for _, payload := range []string{strings.Join([]string{req.Principal, req.ContextID, req.Tool, req.Provider, req.Action, req.CredentialAlias, req.Resource}, "\n"), canon} {
		if scan := b.scanner.Scan(payload); scan.Blocked {
			return nil, fmt.Errorf("broker: DLP blocked outbound request")
		}
	}
	if outbound {
		flow := b.policy.EvaluateFlow(auth.GetTaintClassification().String(), "public")
		if !flow.Allowed {
			return nil, fmt.Errorf("broker: DATA_FLOW_DENIED: unmanaged output is not authorized")
		}
	}
	if decision.RequiresApproval || req.ChallengeID != "" {
		if req.ChallengeID == "" {
			return nil, fmt.Errorf("broker: APPROVAL_REQUIRED")
		}
		_, err = b.approval.ConsumeBound(req.ChallengeID, approval.BindingInputs{
			Principal: req.Principal, ContextID: req.ContextID, Tool: req.Tool, Provider: req.Provider,
			Action: req.Action, Resource: req.Resource, CanonArgs: canon, ObjectIDs: req.ObjectHandles,
			ObjectHashes: hashes, PolicyVersion: decision.PolicyVersion, CapabilityID: decision.CapabilityID,
			CredentialAlias: req.CredentialAlias,
		})
		if err != nil {
			return nil, fmt.Errorf("broker: approval verification failed")
		}
	}
	rawID := make([]byte, 16)
	if _, err := rand.Read(rawID); err != nil {
		return nil, fmt.Errorf("broker: execution identity unavailable")
	}
	intentID := "exec_" + hex.EncodeToString(rawID)
	if err := audit.Record(ctx, &telemetry.Event{
		EventType:          telemetry.EventAuthDecision,
		Principal:          req.Principal,
		ContextID:          req.ContextID,
		Tool:               req.Tool,
		Provider:           req.Provider,
		Action:             req.Action,
		Resource:           req.Resource,
		Decision:           "ALLOWED",
		DecisionCode:       "BROKER_AUTHORIZED",
		RedactedReason:     "Independent final execution checks passed.",
		ProvenanceRef:      strings.Join(req.ObjectHandles, ","),
		ApprovalRef:        req.ChallengeID,
		PolicyVersion:      decision.PolicyVersion,
		ExecutionMode:      string(auth.ActiveMode),
		Allowed:            true,
		ProtectionBoundary: telemetry.BoundaryBroker,
	}); err != nil {
		return nil, fmt.Errorf("broker: AUDIT_UNAVAILABLE")
	}
	if err := audit.RecordIntent(ctx, intentID, req.Principal, req.Tool, req.Action, req.Resource); err != nil {
		return nil, fmt.Errorf("broker: AUDIT_UNAVAILABLE")
	}
	// Do not expose adapter error strings or raw responses in durable evidence.
	finish := func(status string) error {
		outcomeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return audit.ReconcileOutcome(outcomeCtx, intentID, status, "")
	}
	credential := ""
	if req.CredentialAlias != "" {
		credential, err = b.vault.ResolveAuthorized(req.CredentialAlias, req.Provider, req.Action)
		if err != nil {
			_ = finish("FAILED")
			return nil, fmt.Errorf("broker: credential scope or retrieval denied")
		}
	}
	if err := ctx.Err(); err != nil {
		_ = finish("FAILED")
		return nil, fmt.Errorf("broker: execution cancelled")
	}
	execCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result, err := provider.Execute(execCtx, req.Action, req.Resource, req.Args, credential)
	if err != nil || result == nil {
		_ = finish("INDETERMINATE")
		return nil, fmt.Errorf("broker: provider outcome indeterminate; do not automatically retry")
	}
	if !result.Success {
		_ = finish("FAILED")
		return nil, fmt.Errorf("broker: provider rejected execution")
	}
	if err := finish("COMPLETED"); err != nil {
		return nil, fmt.Errorf("broker: outcome evidence unavailable; do not automatically retry")
	}
	if len(result.Data) > 1<<20 || !json.Valid(result.Data) {
		return nil, fmt.Errorf("broker: invalid or oversized provider response")
	}
	decoded := decodedStrings(result.Data)
	if credential != "" && (strings.Contains(string(result.Data), credential) || strings.Contains(decoded, credential)) {
		return nil, fmt.Errorf("broker: sensitive provider response withheld")
	}
	for _, payload := range []string{string(result.Data), decoded} {
		if scan := b.scanner.Scan(payload); scan.Blocked {
			return nil, fmt.Errorf("broker: sensitive provider response withheld")
		}
	}
	result.Provider, result.Action, result.Resource = req.Provider, req.Action, req.Resource
	return result, nil
}

func decodedStrings(raw json.RawMessage) string {
	var value interface{}
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	var out strings.Builder
	var visit func(interface{})
	visit = func(v interface{}) {
		switch v := v.(type) {
		case string:
			out.WriteString(v)
			out.WriteByte('\n')
		case []interface{}:
			for _, child := range v {
				visit(child)
			}
		case map[string]interface{}:
			for key, child := range v {
				out.WriteString(key)
				out.WriteByte('\n')
				visit(child)
			}
		}
	}
	visit(value)
	return out.String()
}

// CanonicalizeDestination normalizes target URLs:
// - Verifies valid URL structure
// - Normalizes scheme (forces http or https, default https)
// - Lowercases host and strips default ports (80 for http, 443 for https)
// - Cleans path resolving duplicate slashes and relative path traversal
func CanonicalizeDestination(rawURL string) (string, error) {
	if rawURL == "" {
		return "", fmt.Errorf("empty destination URL")
	}

	parsedStr := rawURL
	if !strings.Contains(parsedStr, "://") {
		parsedStr = "https://" + parsedStr
	}

	u, err := url.Parse(parsedStr)
	if err != nil {
		return "", fmt.Errorf("invalid destination URL format: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q (only http and https allowed)", scheme)
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("missing host in destination URL")
	}

	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}

	hostPort := host
	if port != "" {
		hostPort = host + ":" + port
	}

	cleanPath := path.Clean(u.Path)
	if cleanPath == "." || cleanPath == "" {
		cleanPath = "/"
	} else if !strings.HasPrefix(cleanPath, "/") {
		cleanPath = "/" + cleanPath
	}

	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	b.WriteString(hostPort)
	b.WriteString(cleanPath)
	if u.RawQuery != "" {
		b.WriteString("?")
		b.WriteString(u.RawQuery)
	}

	return b.String(), nil
}
