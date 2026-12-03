package netgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/destination"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

// PipelineDecision records the structured outcome of the outbound network pipeline.
type PipelineDecision struct {
	Allowed        bool   `json:"allowed"`
	ReasonCode     string `json:"reason_code"` // e.g. DESTINATION_DENIED, DLP_VIOLATION, etc.
	RedactedReason string `json:"redacted_reason"`
	CorrelationID  string `json:"correlation_id"`
	StatusCode     int    `json:"status_code"`
}

// Config configures the Outbound Security Gateway.
type Config struct {
	ListenAddr         string        `json:"listen_addr"`
	ListenPort         int           `json:"listen_port"`
	AllowedHosts       []string      `json:"allowed_hosts"`
	BlockPrivateIPs    bool          `json:"block_private_ips"`
	MaxBodyBytes       int64         `json:"max_body_bytes"`
	RequestTimeout     time.Duration `json:"request_timeout"`
	EnableTLSIntercept bool          `json:"enable_tls_intercept"`
}

// DefaultConfig returns secure defaults for the outbound gateway.
func DefaultConfig() Config {
	return Config{
		ListenAddr:         "127.0.0.1",
		ListenPort:         8888,
		AllowedHosts:       []string{"api.github.com", "*.github.com"},
		BlockPrivateIPs:    true,
		MaxBodyBytes:       10 * 1024 * 1024, // 10 MB
		RequestTimeout:     30 * time.Second,
		EnableTLSIntercept: false,
	}
}

// Gateway mediates explicit application HTTP requests. It does not install a
// transparent proxy or decrypt unrelated TLS connections.
type Gateway struct {
	cfg         Config
	policyEng   *policy.Engine
	provStore   *provenance.Store
	dlpScanner  *scanner.Scanner
	approvalEng *approval.Engine
	broker      *broker.Broker
	telemetry   *telemetry.Store
	client      *http.Client
	mu          sync.RWMutex
}

// New creates an Outbound Security Gateway.
func New(
	cfg Config,
	policyEng *policy.Engine,
	provStore *provenance.Store,
	dlpScanner *scanner.Scanner,
	approvalEng *approval.Engine,
	brk *broker.Broker,
	tel *telemetry.Store,
) (*Gateway, error) {
	if cfg.EnableTLSIntercept {
		return nil, fmt.Errorf("TLS_INTERCEPTION_UNAVAILABLE: transparent encrypted-traffic interception is unsupported")
	}

	baseDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("netgateway dialer: invalid addr %q: %w", addr, err)
			}
			// Pin resolved IP address at dial time to prevent TOCTOU DNS rebinding
			ips, err := net.DefaultResolver.LookupHost(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("netgateway dialer: DNS resolution failed for %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("netgateway dialer: no destination addresses for %q", host)
			}
			var pinnedIP string
			for _, ipStr := range ips {
				ip := net.ParseIP(ipStr)
				if ip == nil || (cfg.BlockPrivateIPs && IsPrivateOrRestrictedIP(ip)) {
					return nil, fmt.Errorf("netgateway dialer: destination IP %s is restricted (SSRF protection)", ipStr)
				}
				if pinnedIP == "" {
					pinnedIP = ipStr
				}
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(pinnedIP, port))
		},
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           100,
		MaxIdleConnsPerHost:    10,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    10 * time.Second,
		ExpectContinueTimeout:  1 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false, // Strictly verified upstream TLS per invariant
		},
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return fmt.Errorf("netgateway: redirects require independent authorization")
		},
	}
	if cfg.BlockPrivateIPs {
		client = destination.Client()
	}
	if cfg.RequestTimeout > 0 && cfg.RequestTimeout <= time.Minute {
		client.Timeout = cfg.RequestTimeout
	} else {
		client.Timeout = 30 * time.Second
	}

	return &Gateway{
		cfg:         cfg,
		policyEng:   policyEng,
		provStore:   provStore,
		dlpScanner:  dlpScanner,
		approvalEng: approvalEng,
		broker:      brk,
		telemetry:   tel,
		client:      client,
	}, nil
}

// ExecuteRequest executes a mediated outbound HTTP request through the full 9-step pipeline.
func (g *Gateway) ExecuteRequest(ctx context.Context, ident identity.RuntimeIdentity, ac *identity.AuthorizationContext, req *http.Request) (*http.Response, *PipelineDecision) {
	rawID := make([]byte, 16)
	_, idErr := rand.Read(rawID)
	correlationID := "req_" + hex.EncodeToString(rawID)
	deny := func(code string) (*http.Response, *PipelineDecision) {
		return nil, &PipelineDecision{ReasonCode: code, RedactedReason: code, CorrelationID: correlationID, StatusCode: http.StatusForbidden}
	}
	if idErr != nil {
		return deny("EXECUTION_ID_UNAVAILABLE")
	}
	if req == nil || req.URL == nil || g.policyEng == nil || g.provStore == nil || g.dlpScanner == nil || g.approvalEng == nil || g.telemetry == nil {
		return deny("SECURITY_CONTROL_UNAVAILABLE")
	}

	// Step 1: Authenticated Source Check
	if ac == nil || ac.Principal == nil || ac.IsExpired() || identity.FromContext(ctx) != ac {
		return nil, &PipelineDecision{
			Allowed:        false,
			ReasonCode:     "IDENTITY_UNVERIFIED",
			RedactedReason: "Caller identity context is unverified or expired",
			CorrelationID:  correlationID,
			StatusCode:     http.StatusUnauthorized,
		}
	}
	req = req.Clone(ctx)
	// Trailers are populated after body consumption and are outside the supported
	// pre-dispatch header/body inspection contract. Reject them before any effect.
	if len(req.Trailer) != 0 {
		return deny("REQUEST_TRAILERS_UNSUPPORTED")
	}
	if g.cfg.BlockPrivateIPs {
		target, err := destination.Parse(req.URL.String())
		if err != nil {
			return deny("DESTINATION_DENIED")
		}
		if req.Host != "" && req.Host != req.URL.Host {
			return deny("DESTINATION_DENIED")
		}
		canonical, err := http.NewRequestWithContext(ctx, req.Method, target.URL, nil)
		if err != nil {
			return deny("DESTINATION_DENIED")
		}
		req.URL = canonical.URL
		req.Host = canonical.Host
	}
	if req.URL.User != nil || req.URL.Fragment != "" || req.Host != "" && req.Host != req.URL.Host || (req.URL.Scheme != "https" && g.cfg.BlockPrivateIPs) {
		return deny("DESTINATION_DENIED")
	}
	// This generic gateway does not accept caller-supplied credentials. Typed
	// provider adapters inject credentials only after independent broker checks.
	for _, header := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
		if req.Header.Get(header) != "" {
			return deny("CREDENTIAL_SCOPE_DENIED")
		}
	}
	if g.dlpScanner.Scan(req.URL.String() + "\n" + fmt.Sprint(req.Header)).Blocked {
		return deny("DLP_VIOLATION")
	}

	// Step 2: Destination Validation
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}

	// DNS is an outbound effect. Do not resolve before allowlist, capability,
	// IFC, DLP and durable intent checks. The shared production dialer performs
	// all-answer validation and numeric pinning at the actual connection boundary.

	if !IsHostAllowed(host, g.cfg.AllowedHosts) {
		return nil, &PipelineDecision{
			Allowed:        false,
			ReasonCode:     "DESTINATION_DENIED",
			RedactedReason: fmt.Sprintf("Host %q is not in the authorized outbound destination allowlist", host),
			CorrelationID:  correlationID,
			StatusCode:     http.StatusForbidden,
		}
	}

	// Step 3: Capability Authorization
	if g.policyEng != nil {
		polReq := &policy.Request{
			Principal: ac.Principal.ID,
			ContextID: ac.ID,
			Tool:      "netgateway",
			Provider:  "network",
			Action:    strings.ToLower(req.Method),
			Resource:  req.URL.Path,
		}
		dec := g.policyEng.Evaluate(polReq)
		if !dec.Allowed {
			return nil, &PipelineDecision{
				Allowed:        false,
				ReasonCode:     string(dec.Code),
				RedactedReason: fmt.Sprintf("Capability denied: %s", dec.RedactedReason),
				CorrelationID:  correlationID,
				StatusCode:     http.StatusForbidden,
			}
		}
		release, err := g.policyEng.HoldVersion(dec.PolicyVersion)
		if err != nil {
			return deny("POLICY_CHANGED")
		}
		defer release()
	}

	// Step 4: Information Flow Clearance & Context Taint Evaluation
	if ac.GetTaintClassification() > identity.ClassPublic && !g.isDestinationClearedForTaint(host, ac.GetTaintClassification()) {
		return nil, &PipelineDecision{
			Allowed:        false,
			ReasonCode:     "IFC_VIOLATION",
			RedactedReason: fmt.Sprintf("Context taint (%s) exceeds cleared destination clearance for %s", ac.GetTaintClassification(), host),
			CorrelationID:  correlationID,
			StatusCode:     http.StatusForbidden,
		}
	}

	// Step 5: Payload Inspection (DLP)
	if req.Body != nil && g.dlpScanner != nil {
		limit := g.cfg.MaxBodyBytes
		if limit <= 0 || limit > 10<<20 {
			limit = 10 << 20
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
		_ = req.Body.Close()
		if err != nil || int64(len(bodyBytes)) > limit {
			return nil, &PipelineDecision{
				Allowed:        false,
				ReasonCode:     "INSPECTION_LIMIT_EXCEEDED",
				RedactedReason: fmt.Sprintf("Payload read error: %v", err),
				CorrelationID:  correlationID,
				StatusCode:     http.StatusBadRequest,
			}
		}
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		req.ContentLength = int64(len(bodyBytes))
		req.GetBody = nil

		dlpRes := g.dlpScanner.Scan(string(bodyBytes))
		if dlpRes.Blocked {
			return nil, &PipelineDecision{
				Allowed:        false,
				ReasonCode:     "DLP_VIOLATION",
				RedactedReason: fmt.Sprintf("Deterministic DLP blocked payload: %s", dlpRes.Reason),
				CorrelationID:  correlationID,
				StatusCode:     http.StatusForbidden,
			}
		}
	}

	// Step 6: Durable Execution Intent Logging
	if g.telemetry != nil {
		if err := g.telemetry.RecordIntent(ctx, correlationID, ac.Principal.ID, "netgateway", req.Method, req.URL.String()); err != nil {
			return deny("AUDIT_UNAVAILABLE")
		}
	}
	// Step 7: Upstream Request Execution
	resp, err := g.client.Do(req.WithContext(ctx))
	if err != nil {
		if g.telemetry != nil {
			outcomeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = g.telemetry.ReconcileOutcome(outcomeCtx, correlationID, "INDETERMINATE", "upstream outcome unavailable; do not automatically retry")
		}
		return nil, &PipelineDecision{
			Allowed:        false,
			ReasonCode:     "UPSTREAM_EXECUTION_FAILED",
			RedactedReason: "Upstream outcome indeterminate; do not automatically retry",
			CorrelationID:  correlationID,
			StatusCode:     http.StatusBadGateway,
		}
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		_ = g.telemetry.ReconcileOutcome(ctx, correlationID, "FAILED", "redirect requires independent authorization")
		return deny("REDIRECT_DENIED")
	}
	limit := g.cfg.MaxBodyBytes
	if limit <= 0 || limit > 10<<20 {
		limit = 10 << 20
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	_ = resp.Body.Close()
	if readErr != nil || int64(len(responseBody)) > limit || g.dlpScanner.Scan(string(responseBody)+"\n"+fmt.Sprint(resp.Header)+"\n"+fmt.Sprint(resp.Trailer)).Blocked {
		_ = g.telemetry.ReconcileOutcome(context.Background(), correlationID, "INDETERMINATE", "response withheld")
		return deny("RESPONSE_INSPECTION_FAILED")
	}
	resp.Body = io.NopCloser(bytes.NewReader(responseBody))
	// Step 8: Outcome Recording
	if g.telemetry != nil {
		if err := g.telemetry.ReconcileOutcome(ctx, correlationID, "COMPLETED", fmt.Sprintf("HTTP %d", resp.StatusCode)); err != nil {
			resp.Body.Close()
			return deny("AUDIT_UNAVAILABLE")
		}
	}

	return resp, &PipelineDecision{
		Allowed:        true,
		ReasonCode:     "ALLOWED",
		RedactedReason: "Request mediated and executed successfully",
		CorrelationID:  correlationID,
		StatusCode:     resp.StatusCode,
	}
}

func (g *Gateway) isDestinationClearedForTaint(host string, taint identity.Classification) bool {
	// Sensitive taint can only be exported to explicit internal/approved destinations
	return taint == identity.ClassPublic
}
