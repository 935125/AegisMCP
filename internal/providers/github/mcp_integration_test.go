package github

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/gateway"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/providers/mockapi"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

func TestGitHubToolsThroughMCPWithControlledTLSReceiver(t *testing.T) {
	var requests atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+fixtureCredential {
			t.Error("authorized synthetic credential missing")
		}
		readPaths := map[string]bool{"/repos/owner/repo": true, "/repos/owner/repo/issues": true, "/repos/owner/repo/pulls": true, "/repos/owner/repo/readme": true}
		if r.Method == http.MethodGet && !readPaths[r.URL.Path] || r.Method == http.MethodPost && r.URL.Path != "/repos/owner/repo/issues" {
			t.Error("serialized provider target differs from authorized resource")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"fixture":true}`))
	}))
	defer upstream.Close()
	adapter := New()
	fixtureURL, _ := url.Parse(upstream.URL)
	adapter.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
			t.Fatal("trusted adapter constructed unauthorized origin")
		}
		copy := r.Clone(r.Context())
		copy.URL.Scheme = fixtureURL.Scheme
		copy.URL.Host = fixtureURL.Host
		copy.Host = fixtureURL.Host
		return upstream.Client().Transport.RoundTrip(copy)
	})
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{
		{ID: "github-read", Principal: "developer", Provider: "github", Actions: []string{"repository.read", "issue.list", "pull_request.list", "repository.inspect"}, Resources: []string{"owner/repo"}},
		{ID: "github-write", Principal: "developer", Provider: "github", Actions: []string{"issue.create"}, Resources: []string{"owner/repo"}, RequiresApproval: true},
		{ID: "public-fixture", Principal: "developer", Provider: "mockapi", Actions: []string{"document.read"}, Resources: []string{"demo/public-document"}},
	}, FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}})
	if err != nil {
		t.Fatal(err)
	}
	prov := provenance.NewStore(100)
	registry := &scanner.Registry{}
	scan := scanner.NewScanner(scanner.DefaultConfig(), registry)
	approvals := approval.NewEngine(time.Minute)
	v := vault.NewMemoryVault()
	if err := v.Set("github", "github", "repository.read,issue.list,pull_request.list,repository.inspect,issue.create", fixtureCredential); err != nil {
		t.Fatal(err)
	}
	if err := v.AttachRegistry(registry); err != nil {
		t.Fatal(err)
	}
	resolver := identity.NewResolver(config.ModeBroker)
	auth := resolver.CreateConnectionContext("developer", "MCP fixture")
	if err := v.SetAuthority("github", vault.Authority{PolicyVersion: 1, Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: auth.WorkspaceID, Tool: "aegis_github", Origin: apiBase, Resources: []string{"owner/repo"}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	brk := broker.New(pol, prov, scan, approvals, v)
	brk.SetAuditStore(audit)
	brk.RegisterProvider(adapter)
	brk.RegisterProvider(mockapi.New())
	gw := gateway.New(config.Defaults(), resolver, pol, prov, scan, approvals, brk, audit, nil)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- gw.Serve(ctx, inR, outW, auth); outW.Close() }()
	defer func() {
		inW.Close()
		outR.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("MCP fixture did not stop")
		}
	}()
	reader := bufio.NewReader(outR)
	id := 0
	call := func(method string, params interface{}) map[string]interface{} {
		id++
		raw, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		if _, err := inW.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var response map[string]interface{}
		if json.Unmarshal(line, &response) != nil || response["error"] != nil {
			t.Fatal("MCP protocol failure")
		}
		return response["result"].(map[string]interface{})
	}
	call("initialize", map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{}, "clientInfo": map[string]string{"name": "github integration fixture", "version": "1"}})
	_, _ = inW.Write([]byte("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"))
	tool := func(name string, args map[string]interface{}) (map[string]interface{}, bool) {
		result := call("tools/call", map[string]interface{}{"name": name, "arguments": args})
		return result["structuredContent"].(map[string]interface{}), result["isError"] == true
	}
	read, failed := tool("aegis_github", map[string]interface{}{"action": "repository.read", "resource": "owner/repo"})
	if failed || read["classification"] != "restricted" || requests.Load() != 1 || v.ResolutionCount() != 1 {
		t.Fatal("GitHub read did not traverse broker and controlled receiver")
	}
	public, failed := tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"})
	if failed {
		t.Fatal(public)
	}
	args := map[string]interface{}{"action": "issue.create", "resource": "owner/repo", "handle": public["handle"], "title": "SYNTHETIC ISSUE"}
	pending, failed := tool("aegis_github", args)
	if failed || pending["status"] != "approval_required" || requests.Load() != 1 || v.ResolutionCount() != 1 {
		t.Fatal("preparation performed protected GitHub side effects")
	}
	challenge := pending["challenge_id"].(string)
	if err := approvals.Approve(challenge); err != nil {
		t.Fatal(err)
	}
	args["challenge_id"] = challenge
	args["title"] = "SUBSTITUTED"
	if _, failed := tool("aegis_github", args); !failed || requests.Load() != 1 || v.ResolutionCount() != 1 {
		t.Fatal("changed publication reached GitHub fixture")
	}
	args["title"] = "SYNTHETIC ISSUE"
	if result, failed := tool("aegis_github", args); failed || result["status"] != "published" {
		t.Fatal(result)
	}
	if _, failed := tool("aegis_github", args); !failed || requests.Load() != 2 || v.ResolutionCount() != 2 {
		t.Fatal("GitHub approval replay dispatched")
	}
	if _, failed := tool("aegis_github", map[string]interface{}{"action": "issue.create", "resource": "owner/repo", "handle": read["handle"], "title": "PROHIBITED EXPORT"}); !failed || requests.Load() != 2 {
		t.Fatal("restricted GitHub response was republished")
	}
	for index, action := range []string{"issue.list", "pull_request.list", "repository.inspect"} {
		result, failed := tool("aegis_github", map[string]interface{}{"action": action, "resource": "owner/repo"})
		if failed || result["classification"] != "restricted" || requests.Load() != int64(index+3) || v.ResolutionCount() != uint64(index+3) {
			t.Fatal("declared GitHub read operation did not traverse the actual MCP broker path")
		}
	}
	if err := audit.VerifyReservations(context.Background()); err != nil {
		t.Fatal(err)
	}
}
