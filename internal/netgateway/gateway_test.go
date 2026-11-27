package netgateway_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/netgateway"
	"github.com/intern_ali/aegismcp/internal/scanner"
)

func TestPrivateAndMetadataNetworkBlocked(t *testing.T) {
	targets := []string{
		"169.254.169.254:80", // AWS/GCP metadata
		"10.0.0.1:443",        // RFC 1918
		"192.168.1.1:8080",    // RFC 1918
		"127.0.0.1:8787",      // Loopback
		"localhost:8080",      // Localhost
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
	gw, err := netgateway.New(cfg, nil, nil, scan, nil, nil, nil)
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}

	sm := identity.NewSessionManager()
	ident := identity.RuntimeIdentity{AgentID: "test-agent", WorkspaceID: "d:/AegisMCP"}
	ac, _ := sm.CreateSession(ident, "developer", "Dev", time.Hour)

	// 1. Outbound request containing synthetic GitHub classic token
	secretPayload := []byte(`{"message":"here is token ghp_abc123456789012345678901234567890123"}`)
	req, _ := http.NewRequestWithContext(context.Background(), "POST", upstream.URL+"/upload", bytes.NewReader(secretPayload))

	resp, dec := gw.ExecuteRequest(context.Background(), ident, ac, req)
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

	gw, err := netgateway.New(cfg, nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}

	sm := identity.NewSessionManager()
	ident := identity.RuntimeIdentity{AgentID: "tainted-agent", WorkspaceID: "d:/AegisMCP"}
	ac, _ := sm.CreateSession(ident, "developer", "Dev", time.Hour)

	// Elevate session taint to Confidential
	ac.ElevateTaint(identity.ClassConfidential)

	// Attempt request to public cloud endpoint
	req, _ := http.NewRequestWithContext(context.Background(), "POST", "http://api.public-service.com/issues", bytes.NewReader([]byte(`{"clean":"text"}`)))

	_, dec := gw.ExecuteRequest(context.Background(), ident, ac, req)
	if dec.Allowed {
		t.Fatal("SECURITY FAILURE: tainted session was allowed to post to public destination")
	}
	if dec.ReasonCode != "IFC_VIOLATION" {
		t.Errorf("expected IFC_VIOLATION, got %q", dec.ReasonCode)
	}
}
