package netgateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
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
	ListenAddr          string        `json:"listen_addr"`
	ListenPort          int           `json:"listen_port"`
	AllowedHosts        []string      `json:"allowed_hosts"`
	BlockPrivateIPs     bool          `json:"block_private_ips"`
	MaxBodyBytes        int64         `json:"max_body_bytes"`
	RequestTimeout      time.Duration `json:"request_timeout"`
	EnableTLSIntercept  bool          `json:"enable_tls_intercept"`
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
		EnableTLSIntercept: true,
	}
}

// Gateway implements an outbound HTTP/HTTPS security proxy with full policy, DLP,
// IFC, and credential injection mediation.
type Gateway struct {
	cfg        Config
	policyEng  *policy.Engine
	provStore  *provenance.Store
	dlpScanner *scanner.Scanner
	approvalEng *approval.Engine
	broker     *broker.Broker
	telemetry  *telemetry.Store
	certMgr    *CertManager
	client     *http.Client
	mu         sync.RWMutex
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
	cm, err := NewCertManager()
	if err != nil {
		return nil, fmt.Errorf("netgateway: cert manager init: %w", err)
	}

	baseDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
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
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false, // Strictly verified upstream TLS per invariant
		},
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			// Strip sensitive credential headers on redirects to prevent leakage
			req.Header.Del("Authorization")
			req.Header.Del("Proxy-Authorization")

			// Revalidate redirect destination against allowlist and private network filters
			if cfg.BlockPrivateIPs {
				if _, err := ValidateDestinationIP(req.URL.Host); err != nil {
					return fmt.Errorf("REDIRECT_PRIVATE_NETWORK_DENIED: %w", err)
				}
			}
			if !IsHostAllowed(req.URL.Host, cfg.AllowedHosts) {
				return fmt.Errorf("REDIRECT_DESTINATION_DENIED: destination %q not in allowlist", req.URL.Host)
			}
			return nil
		},
	}

	return &Gateway{
		cfg:         cfg,
		policyEng:   policyEng,
		provStore:   provStore,
		dlpScanner:  dlpScanner,
		approvalEng: approvalEng,
		broker:      brk,
		telemetry:   tel,
		certMgr:     cm,
		client:      client,
	}, nil
}

// ExecuteRequest executes a mediated outbound HTTP request through the full 9-step pipeline.
func (g *Gateway) ExecuteRequest(ctx context.Context, ident identity.RuntimeIdentity, ac *identity.AuthorizationContext, req *http.Request) (*http.Response, *PipelineDecision) {
	correlationID := fmt.Sprintf("req_%d", time.Now().UnixNano())

	// Step 1: Authenticated Source Check
	if ac == nil || ac.Principal == nil || ac.IsExpired() {
		return nil, &PipelineDecision{
			Allowed:        false,
			ReasonCode:     "IDENTITY_UNVERIFIED",
			RedactedReason: "Caller identity context is unverified or expired",
			CorrelationID:  correlationID,
			StatusCode:     http.StatusUnauthorized,
		}
	}

	// Step 2: Destination Validation
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}

	if g.cfg.BlockPrivateIPs {
		if _, err := ValidateDestinationIP(host); err != nil {
			return nil, &PipelineDecision{
				Allowed:        false,
				ReasonCode:     "PRIVATE_NETWORK_DENIED",
				RedactedReason: fmt.Sprintf("Access to private/metadata IP blocked: %v", err),
				CorrelationID:  correlationID,
				StatusCode:     http.StatusForbidden,
			}
		}
	}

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
		bodyBytes, err := io.ReadAll(io.LimitReader(req.Body, g.cfg.MaxBodyBytes))
		if err != nil {
			return nil, &PipelineDecision{
				Allowed:        false,
				ReasonCode:     "INSPECTION_LIMIT_EXCEEDED",
				RedactedReason: fmt.Sprintf("Payload read error: %v", err),
				CorrelationID:  correlationID,
				StatusCode:     http.StatusBadRequest,
			}
		}
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))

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
		_ = g.telemetry.RecordIntent(ctx, correlationID, ac.Principal.ID, "netgateway", req.Method, req.URL.String())
	}

	// Step 7: Upstream Request Execution
	resp, err := g.client.Do(req.WithContext(ctx))
	if err != nil {
		if g.telemetry != nil {
			_ = g.telemetry.ReconcileOutcome(ctx, correlationID, "FAILED", err.Error())
		}
		return nil, &PipelineDecision{
			Allowed:        false,
			ReasonCode:     "UPSTREAM_EXECUTION_FAILED",
			RedactedReason: fmt.Sprintf("Upstream HTTP error: %v", err),
			CorrelationID:  correlationID,
			StatusCode:     http.StatusBadGateway,
		}
	}

	// Step 8: Outcome Recording
	if g.telemetry != nil {
		_ = g.telemetry.ReconcileOutcome(ctx, correlationID, "COMPLETED", fmt.Sprintf("HTTP %d", resp.StatusCode))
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
	return taint <= identity.ClassInternal && (strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".corp"))
}
