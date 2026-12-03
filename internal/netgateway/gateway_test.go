package netgateway_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/netgateway"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func networkFixture(t *testing.T, cfg netgateway.Config, scan *scanner.Scanner) *netgateway.Gateway {
	t.Helper()
	gw, _ := networkFixtureStores(t, cfg, scan)
	return gw
}

func networkFixtureStores(t *testing.T, cfg netgateway.Config, scan *scanner.Scanner) (*netgateway.Gateway, *telemetry.Store) {
	t.Helper()
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{
		{ID: "synthetic-network", Principal: "developer", Provider: "network", Actions: []string{"post", "get"}, Resources: []string{"*"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	gw, err := netgateway.New(cfg, pol, provenance.NewStore(100), scan, approval.NewEngine(time.Minute), nil, audit)
	if err != nil {
		t.Fatal(err)
	}
	return gw, audit
}

func TestNetworkLimitsRedirectAndMissingControls(t *testing.T) {
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("x", 65)))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer upstream.Close()
	cfg := netgateway.DefaultConfig()
	cfg.BlockPrivateIPs = false
	cfg.AllowedHosts = []string{"127.0.0.1"}
	cfg.MaxBodyBytes = 64
	gw := networkFixture(t, cfg, scanner.NewScanner(scanner.DefaultConfig(), nil))
	ident := identity.RuntimeIdentity{AgentID: "synthetic", WorkspaceID: "fixture"}
	ac, err := identity.NewSessionManager().CreateSession(ident, "developer", "fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx := identity.WithAuthContext(context.Background(), ac)
	request := func(path, body string) (*http.Response, *netgateway.PipelineDecision) {
		req, err := http.NewRequest(http.MethodPost, upstream.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return gw.ExecuteRequest(ctx, ident, ac, req)
	}
	resp, dec := request("/ok", "{}")
	if !dec.Allowed || resp == nil {
		t.Fatalf("baseline connectivity failed: %v", dec)
	}
	resp.Body.Close()
	if calls.Load() != 1 {
		t.Fatal("baseline did not reach upstream")
	}
	if _, dec := request("/ok", strings.Repeat("x", 65)); dec.Allowed || calls.Load() != 1 {
		t.Fatal("oversized request transmitted or truncated")
	}
	if _, dec := request("/redirect", "{}"); dec.Allowed || calls.Load() != 2 {
		t.Fatal("redirect followed without independent authorization")
	}
	if _, dec := request("/large", "{}"); dec.Allowed || calls.Load() != 3 {
		t.Fatal("oversized response accepted")
	}
	missing, err := netgateway.New(cfg, nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, upstream.URL, strings.NewReader("{}"))
	if resp, dec := missing.ExecuteRequest(ctx, ident, ac, req); resp != nil || dec.Allowed || calls.Load() != 3 {
		t.Fatal("missing security controls reached upstream")
	}
}

func TestPrivateAndMetadataNetworkBlocked(t *testing.T) {
	targets := []string{
		"169.254.169.254:80", // AWS/GCP metadata
		"10.0.0.1:443",       // RFC 1918
		"192.168.1.1:8080",   // RFC 1918
		"127.0.0.1:8787",     // Loopback
		"localhost:8080",     // Localhost
	}

	for _, target := range targets {
		_, err := netgateway.ValidateDestinationIP(target)
		if err == nil {
			t.Errorf("SECURITY VULNERABILITY: private target %q was not blocked", target)
		}
	}
}

func TestDestinationAllowlistMatching(t *testing.T) {
	allowlist := []string{"api.github.com", "*.internal.corp", "mockapi.org"}

	if !netgateway.IsHostAllowed("api.github.com", allowlist) {
		t.Error("expected api.github.com to be allowed")
	}
	if !netgateway.IsHostAllowed("service.internal.corp", allowlist) {
		t.Error("expected wildcard *.internal.corp to match")
	}
	if netgateway.IsHostAllowed("malicious-c2.com", allowlist) {
		t.Error("expected malicious-c2.com to be blocked")
	}
}

func TestGatewayPipelineBlocksDLPPayload(t *testing.T) {
	// Create mock upstream server
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer upstream.Close()

	cfg := netgateway.DefaultConfig()
	cfg.BlockPrivateIPs = false // Allow httptest loopback port for synthetic testing
	cfg.AllowedHosts = []string{"127.0.0.1", "localhost", "*"}

	scan := scanner.NewScanner(scanner.DefaultConfig(), nil)
	gw := networkFixture(t, cfg, scan)

	sm := identity.NewSessionManager()
	ident := identity.RuntimeIdentity{AgentID: "test-agent", WorkspaceID: "d:/AegisMCP"}
	ac, _ := sm.CreateSession(ident, "developer", "Dev", time.Hour)

	// 1. Outbound request containing synthetic GitHub classic token
	// Synthetic, nonfunctional pattern fixture assembled for detector coverage.
	mockToken := "ghp_" + strings.Repeat("a", 36)
	secretPayload := []byte(`{"message":"synthetic fixture token ` + mockToken + `"}`)
	req, _ := http.NewRequestWithContext(context.Background(), "POST", upstream.URL+"/upload", bytes.NewReader(secretPayload))

	resp, dec := gw.ExecuteRequest(identity.WithAuthContext(context.Background(), ac), ident, ac, req)
	if resp != nil {
		t.Fatal("SECURITY FAILURE: request with credential was executed")
	}
	if dec.Allowed {
		t.Fatal("expected decision to be blocked")
	}
	if dec.ReasonCode != "DLP_VIOLATION" {
		t.Errorf("expected DLP_VIOLATION reason code, got %q", dec.ReasonCode)
	}
}

func TestGatewayPipelineEnforcesContextTaint(t *testing.T) {
	cfg := netgateway.DefaultConfig()
	cfg.BlockPrivateIPs = false
	cfg.AllowedHosts = []string{"*"}

	gw := networkFixture(t, cfg, scanner.NewScanner(scanner.DefaultConfig(), nil))

	sm := identity.NewSessionManager()
	ident := identity.RuntimeIdentity{AgentID: "tainted-agent", WorkspaceID: "d:/AegisMCP"}
	ac, _ := sm.CreateSession(ident, "developer", "Dev", time.Hour)

	// Elevate session taint to Confidential
	ac.ElevateTaint(identity.ClassConfidential)

	// Attempt request to public cloud endpoint
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "http://api.public-service.com/issues", bytes.NewReader([]byte(`{"clean":"text"}`)))

	_, dec := gw.ExecuteRequest(identity.WithAuthContext(context.Background(), ac), ident, ac, req)
	if dec.Allowed {
		t.Fatal("SECURITY FAILURE: tainted session was allowed to post to public destination")
	}
	if dec.ReasonCode != "IFC_VIOLATION" {
		t.Errorf("expected IFC_VIOLATION, got %q", dec.ReasonCode)
	}
}

func TestRequestTrailersCannotBypassCredentialInspection(t *testing.T) {
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	const mockSecret = "MOCK_TRAILER_NONFUNCTIONAL_TEST"
	reg := &scanner.Registry{}
	if err := reg.Register(mockSecret); err != nil {
		t.Fatal(err)
	}
	cfg := netgateway.DefaultConfig()
	cfg.BlockPrivateIPs = false
	cfg.AllowedHosts = []string{"127.0.0.1"}
	gw := networkFixture(t, cfg, scanner.NewScanner(scanner.DefaultConfig(), reg))
	ident := identity.RuntimeIdentity{AgentID: "synthetic", WorkspaceID: "fixture"}
	ac, err := identity.NewSessionManager().CreateSession(ident, "developer", "fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/trailer", strings.NewReader("{}"))
	req.Trailer = http.Header{"X-Synthetic-Trailer": []string{mockSecret}}
	req.ContentLength = -1
	resp, dec := gw.ExecuteRequest(identity.WithAuthContext(context.Background(), ac), ident, ac, req)
	if resp != nil {
		resp.Body.Close()
	}
	if dec.Allowed || calls.Load() != 0 {
		t.Fatalf("uninspected request trailers reached upstream: calls=%d decision=%+v", calls.Load(), dec)
	}
}

func TestResponseTrailerCredentialIsWithheld(t *testing.T) {
	const mockSecret = "MOCK_RESPONSE_TRAILER_NONFUNCTIONAL"
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Trailer", "X-Synthetic-Trailer")
		_, _ = io.WriteString(w, `{"ok":true}`)
		w.Header().Set("X-Synthetic-Trailer", mockSecret)
	}))
	defer upstream.Close()
	reg := &scanner.Registry{}
	if err := reg.Register(mockSecret); err != nil {
		t.Fatal(err)
	}
	cfg := netgateway.DefaultConfig()
	cfg.BlockPrivateIPs = false
	cfg.AllowedHosts = []string{"127.0.0.1"}
	gw := networkFixture(t, cfg, scanner.NewScanner(scanner.DefaultConfig(), reg))
	ident := identity.RuntimeIdentity{AgentID: "synthetic", WorkspaceID: "fixture"}
	ac, err := identity.NewSessionManager().CreateSession(ident, "developer", "fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/trailer", nil)
	resp, dec := gw.ExecuteRequest(identity.WithAuthContext(context.Background(), ac), ident, ac, req)
	if resp != nil {
		resp.Body.Close()
	}
	if dec.Allowed || resp != nil || calls.Load() != 1 {
		t.Fatal("credential-bearing response trailer escaped inspection")
	}
}

func TestLostUpstreamOutcomeRemainsIndeterminate(t *testing.T) {
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close() // Simulate accepting an operation but losing its result.
	}))
	defer upstream.Close()
	cfg := netgateway.DefaultConfig()
	cfg.BlockPrivateIPs = false
	cfg.AllowedHosts = []string{"127.0.0.1"}
	gw, audit := networkFixtureStores(t, cfg, scanner.NewScanner(scanner.DefaultConfig(), nil))
	ident := identity.RuntimeIdentity{AgentID: "synthetic", WorkspaceID: "fixture"}
	ac, err := identity.NewSessionManager().CreateSession(ident, "developer", "fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/write", strings.NewReader("{}"))
	resp, dec := gw.ExecuteRequest(identity.WithAuthContext(context.Background(), ac), ident, ac, req)
	if resp != nil || dec.Allowed || calls.Load() != 1 {
		t.Fatal("lost outcome returned success or was retried")
	}
	var outcome string
	if err := audit.DB().QueryRow("SELECT status FROM execution_intents WHERE intent_id=?", dec.CorrelationID).Scan(&outcome); err != nil || outcome != "INDETERMINATE" {
		t.Fatalf("uncertain external write marked %q: %v", outcome, err)
	}
}

func TestGatewayConcurrentIPv6LoopbackFixture(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback unavailable")
	}
	var calls atomic.Int64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); _, _ = io.WriteString(w, `{"ok":true}`) }))
	upstream.Listener.Close()
	upstream.Listener = listener
	upstream.Start()
	defer upstream.Close()
	cfg := netgateway.DefaultConfig()
	cfg.BlockPrivateIPs = false // Explicit test-only loopback permission.
	cfg.AllowedHosts = []string{"::1"}
	gw := networkFixture(t, cfg, scanner.NewScanner(scanner.DefaultConfig(), nil))
	ident := identity.RuntimeIdentity{AgentID: "synthetic", WorkspaceID: "fixture"}
	ac, err := identity.NewSessionManager().CreateSession(ident, "developer", "fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	completed := make(chan *netgateway.PipelineDecision, 10)
	for i := 0; i < 10; i++ {
		go func() {
			req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/ok", nil)
			resp, dec := gw.ExecuteRequest(identity.WithAuthContext(context.Background(), ac), ident, ac, req)
			if resp != nil {
				resp.Body.Close()
			}
			completed <- dec
		}()
	}
	for i := 0; i < 10; i++ {
		if dec := <-completed; !dec.Allowed {
			t.Errorf("concurrent IPv6 fixture denied: %+v", dec)
		}
	}
	if calls.Load() != 10 {
		t.Fatal("fixture transmission count mismatch")
	}
	// This permission is limited to the fixture configuration. Production denies ::1.
	if _, err := netgateway.ValidateDestinationIP(listener.Addr().String()); err == nil {
		t.Fatal("production destination policy accepted IPv6 loopback")
	}
}

func TestUnsupportedTLSInterceptionIsRefused(t *testing.T) {
	cfg := netgateway.DefaultConfig()
	if cfg.EnableTLSIntercept {
		t.Fatal("default configuration advertises unavailable TLS interception")
	}
	cfg.EnableTLSIntercept = true
	if gw, err := netgateway.New(cfg, nil, nil, nil, nil, nil, nil); err == nil || gw != nil || !strings.Contains(err.Error(), "TLS_INTERCEPTION_UNAVAILABLE") {
		t.Fatal("unsupported encrypted-traffic interception was silently accepted")
	}
}

func TestDeniedRequestDoesNotReachDNS(t *testing.T) {
	var resolutions atomic.Int64
	saved := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		resolutions.Add(1)
		return nil, fmt.Errorf("synthetic DNS sentinel; no packets sent")
	}}
	defer func() { net.DefaultResolver = saved }()
	cfg := netgateway.DefaultConfig()
	cfg.AllowedHosts = []string{"allowed.fixture.example"}
	gw := networkFixture(t, cfg, scanner.NewScanner(scanner.DefaultConfig(), nil))
	ident := identity.RuntimeIdentity{AgentID: "synthetic", WorkspaceID: "fixture"}
	ac, err := identity.NewSessionManager().CreateSession(ident, "developer", "fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ac.ElevateTaint(identity.ClassConfidential)
	for _, host := range []string{"forbidden.fixture.example", "allowed.fixture.example"} {
		req, _ := http.NewRequest(http.MethodPost, "https://"+host+"/write", strings.NewReader("{}"))
		resp, dec := gw.ExecuteRequest(identity.WithAuthContext(context.Background(), ac), ident, ac, req)
		if resp != nil || dec.Allowed {
			t.Fatal("denied destination/context returned success")
		}
	}
	if resolutions.Load() != 0 {
		t.Fatal("unauthorized request metadata reached DNS before security checks")
	}
}
