package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/providers/mockapi"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

type countedMock struct {
	*mockapi.Provider
	calls       atomic.Int32
	credentials *vault.Vault
	upstream    *httptest.Server
}

func (p *countedMock) Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	p.calls.Add(1)
	if action == "issue.create" && p.upstream != nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.upstream.URL, strings.NewReader(string(args)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		resp, err := p.upstream.Client().Do(req)
		if err != nil {
			return nil, err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("synthetic upstream rejected request")
		}
	}
	return p.Provider.Execute(ctx, action, resource, args, credential)
}

func gatewayFixture(t testing.TB) (*Gateway, *identity.AuthorizationContext, *countedMock, *approval.Engine) {
	t.Helper()
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}, Capabilities: []policy.Capability{
		{ID: "synthetic-reader", Principal: "developer", Provider: "mockapi", Actions: []string{"document.read", "document.transform"}, Resources: []string{"demo/*"}},
		{ID: "synthetic-writer", Principal: "developer", Provider: "mockapi", Actions: []string{"issue.create"}, Resources: []string{"demo/*"}, RequiresApproval: true},
		{ID: "synthetic-status", Principal: "developer", Provider: "aegis", Actions: []string{"status.read", "capabilities.list", "explain.block", "audit.query"}, Resources: []string{"*"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	prov := provenance.NewStore(100)
	scan := scanner.NewScanner(scanner.DefaultConfig(), nil)
	appr := approval.NewEngine(time.Minute)
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	credentials := vault.NewMemoryVault()
	if err := credentials.Set("mockapi-demo", "mockapi", "issue.create", "mock-synthetic-test-credential-never-production"); err != nil {
		t.Fatal(err)
	}
	brk := broker.New(pol, prov, scan, appr, credentials)
	brk.SetAuditStore(audit)
	provider := &countedMock{Provider: mockapi.New(), credentials: credentials}
	brk.RegisterProvider(provider)
	resolver := identity.NewResolver(config.ModeBroker)
	auth := resolver.CreateConnectionContext("developer", "synthetic MCP client")
	if err := credentials.SetAuthority("mockapi-demo", vault.Authority{PolicyVersion: 1, Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: auth.WorkspaceID, Tool: "aegis_publish_issue", Origin: "mock://mockapi", Resources: []string{"demo/repo", "demo/public-issues"}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	gw := New(config.Defaults(), resolver, pol, prov, scan, appr, brk, audit, nil)
	gw.SetExecutionMutex(&sync.Mutex{})
	return gw, auth, provider, appr
}

type wireResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *jsonRPCError   `json:"error"`
}
type protocolClient struct {
	t      testing.TB
	input  *io.PipeWriter
	output *bufio.Reader
	next   int
}

func (c *protocolClient) notify(method string) {
	c.t.Helper()
	data, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "method": method})
	if _, err := c.input.Write(append(data, '\n')); err != nil {
		c.t.Fatal(err)
	}
}
func (c *protocolClient) request(method string, params interface{}) wireResponse {
	c.t.Helper()
	c.next++
	data, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": c.next, "method": method, "params": params})
	if _, err := c.input.Write(append(data, '\n')); err != nil {
		c.t.Fatal(err)
	}
	line, err := c.output.ReadBytes('\n')
	if err != nil {
		c.t.Fatal(err)
	}
	var response wireResponse
	if json.Unmarshal(line, &response) != nil {
		c.t.Fatalf("invalid MCP stdout: %q", line)
	}
	return response
}
func (c *protocolClient) tool(name string, args interface{}) (map[string]interface{}, bool) {
	c.t.Helper()
	response := c.request("tools/call", map[string]interface{}{"name": name, "arguments": args})
	if response.Error != nil {
		c.t.Fatalf("protocol failure: %v", response.Error)
	}
	var result struct {
		Content           []map[string]string    `json:"content"`
		StructuredContent map[string]interface{} `json:"structuredContent"`
		IsError           bool                   `json:"isError"`
	}
	if json.Unmarshal(response.Result, &result) != nil || len(result.Content) != 1 || result.Content[0]["type"] != "text" || result.StructuredContent == nil {
		c.t.Fatalf("invalid MCP tool envelope: %s", response.Result)
	}
	return result.StructuredContent, result.IsError
}

func liveClient(t testing.TB, gw *Gateway, auth *identity.AuthorizationContext) *protocolClient {
	t.Helper()
	inputR, inputW := io.Pipe()
	outputR, outputW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	done := make(chan error, 1)
	go func() { done <- gw.Serve(ctx, inputR, outputW, auth); outputW.Close() }()
	t.Cleanup(func() {
		inputW.Close()
		outputR.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("gateway did not stop after disconnect")
		}
	})
	return &protocolClient{t: t, input: inputW, output: bufio.NewReader(outputR)}
}

// This is a warm stdio gateway status round trip with real framing/schema/
// policy checks. It excludes IPC HTTP bridge, provider execution and SQLite
// writes, so it cannot be interpreted as full protected execution overhead.
func BenchmarkMCPStatusRoundTrip(b *testing.B) {
	gw, auth, _, _ := gatewayFixture(b)
	client := liveClient(b, gw, auth)
	response := client.request("initialize", map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{}, "clientInfo": map[string]string{"name": "synthetic transport benchmark", "version": "1"}})
	if response.Error != nil {
		b.Fatal(response.Error)
	}
	client.notify("notifications/initialized")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, failed := client.tool("aegis_security_status", map[string]interface{}{}); failed {
			b.Fatal("status request failed")
		}
	}
}

func TestMCPClientManagedFlowApprovalReplayAndExposure(t *testing.T) {
	gw, auth, provider, approvals := gatewayFixture(t)
	client := liveClient(t, gw, auth)
	if response := client.request("tools/list", map[string]interface{}{}); response.Error == nil {
		t.Fatal("discovery allowed before initialize")
	}
	initialize := client.request("initialize", map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{}, "clientInfo": map[string]string{"name": "independent synthetic MCP client", "version": "1"}})
	if initialize.Error != nil {
		t.Fatal(initialize.Error)
	}
	client.notify("notifications/initialized")
	if response := client.request("tools/list", map[string]interface{}{}); response.Error != nil {
		t.Fatal(response.Error)
	}
	// A caller cannot choose the trusted source classification.
	if _, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/confidential-document", "classification": "public"}); !failed {
		t.Fatal("caller source downgrade accepted")
	}
	if provider.calls.Load() != 0 {
		t.Fatal("source downgrade reached provider")
	}
	pub, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/public-document"})
	if failed {
		t.Fatal(pub)
	}
	handle := pub["handle"].(string)
	if _, exists := pub["content"]; exists {
		t.Fatal("handle-only read leaked content")
	}
	args := map[string]interface{}{"handle": handle, "destination": "demo/public-issues"}
	challenge, failed := client.tool("aegis_publish_issue", args)
	if failed {
		t.Fatal(challenge)
	}
	challengeID := challenge["challenge_id"].(string)
	if provider.calls.Load() != 1 {
		t.Fatal("unapproved publication reached provider")
	}
	if provider.credentials.ResolutionCount() != 0 {
		t.Fatal("unapproved publication retrieved a credential")
	}
	if err := approvals.Approve(challengeID); err != nil {
		t.Fatal(err)
	} // separate human-control fixture
	args["challenge_id"] = challengeID
	if result, failed := client.tool("aegis_publish_issue", args); failed || result["status"] != "published" {
		t.Fatalf("approved exact operation failed: %#v", result)
	}
	if _, failed := client.tool("aegis_publish_issue", args); !failed {
		t.Fatal("approval replay accepted")
	}
	if provider.calls.Load() != 2 {
		t.Fatal("approval replay reached provider")
	}
	if provider.credentials.ResolutionCount() != 1 {
		t.Fatal("approval replay retrieved a credential")
	}
	secret, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/confidential-document", "expose_raw": false})
	if failed {
		t.Fatal(secret)
	}
	if auth.GetTaintClassification() != identity.ClassPublic {
		t.Fatal("handle-only read incorrectly counted raw exposure")
	}
	derived, failed := client.tool("aegis_transform_document", map[string]interface{}{"handles": []string{secret["handle"].(string)}, "operation": "redact", "options": map[string]interface{}{"redact": []string{"SYNTHETIC"}}})
	if failed {
		t.Fatal(derived)
	}
	if derived["classification"] != "confidential" {
		t.Fatal("redaction downgraded classification")
	}
	before := provider.calls.Load()
	if _, failed := client.tool("aegis_publish_issue", map[string]interface{}{"handle": derived["handle"], "destination": "demo/public-issues"}); !failed {
		t.Fatal("confidential derivative exported")
	}
	if provider.calls.Load() != before {
		t.Fatal("IFC denial reached provider")
	}
	if provider.credentials.ResolutionCount() != 1 {
		t.Fatal("IFC denial retrieved a credential")
	}
	raw, failed := client.tool("aegis_read_document", map[string]interface{}{"resource": "demo/confidential-document", "expose_raw": true})
	if failed || raw["content"] == nil {
		t.Fatal(raw)
	}
	if auth.GetTaintClassification() != identity.ClassConfidential {
		t.Fatal("raw exposure was not tracked")
	}
	before = provider.calls.Load()
	if _, failed := client.tool("aegis_publish_issue", map[string]interface{}{"content": "paraphrased synthetic content", "destination": "demo/public-issues", "session_id": "invented-clean-context"}); !failed {
		t.Fatal("caller context reset bypassed exposure")
	}
	if provider.calls.Load() != before {
		t.Fatal("contaminated raw transfer reached provider")
	}
	if provider.credentials.ResolutionCount() != 1 {
		t.Fatal("contaminated raw transfer retrieved a credential")
	}
	t.Log("stdio MCP client verified discovery, public managed read/publication, human-bound approval, replay denial, confidential transformation, zero provider side effects on blocked transfers and context exposure")
}

func TestBoundedFramesAndRequestIdentifiers(t *testing.T) {
	gw, auth, _, _ := gatewayFixture(t)
	gw.maxPayload = 256
	var output strings.Builder
	if err := gw.Serve(context.Background(), strings.NewReader(strings.Repeat("x", 257)+"\n"), &output, auth); err == nil {
		t.Fatal("oversized frame did not close transport")
	}
	gw, auth, _, _ = gatewayFixture(t)
	output.Reset()
	input := `{"jsonrpc":"2.0","id":9007199254740993,"method":"ping"}` + "\n" + `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"aegis_read_document","arguments":{"resource":"demo/public-document"}}}` + "\n" + `{"jsonrpc":"2.0","id":null,"method":"ping"}` + "\n"
	if err := gw.Serve(context.Background(), strings.NewReader(input), &output, auth); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"id":9007199254740993`) || !strings.Contains(lines[1], `"id":null`) {
		t.Fatalf("identifier or notification response contract violated: %s", output.String())
	}
}

func TestCancellationIsReadWhileToolIsRunning(t *testing.T) {
	gw, auth, _, _ := gatewayFixture(t)
	snapshot := gw.policyEng.ActiveSnapshot()
	caps := append(snapshot.Caps, policy.Capability{ID: "synthetic-blocking-worker", Principal: "developer", Provider: "blocking", Actions: []string{"wait"}, Resources: []string{"blocking/*"}})
	if err := gw.policyEng.Reload(&policy.PolicyFile{Version: 2, Default: "deny", Capabilities: caps, FlowRules: snapshot.FlowRules}); err != nil {
		t.Fatal(err)
	}
	mgr := proxy.NewManager(gw.provStore)
	mgr.SetGuards(gw.policyEng, gw.dlpScanner)
	mgr.SetAuditStore(gw.audit)
	started := make(chan struct{})
	if err := mgr.RegisterWorker("blocking", []proxy.MCPToolSchema{{Name: "wait", InputSchema: json.RawMessage(`{"type":"object"}`)}}, []string{"wait"}, &proxy.SyntheticWorkerExecutor{Handler: func(ctx context.Context, _ string, _ json.RawMessage) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}); err != nil {
		t.Fatal(err)
	}
	gw.proxyMgr = mgr
	client := liveClient(t, gw, auth)
	if r := client.request("initialize", map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{}, "clientInfo": map[string]string{"name": "cancellation fixture", "version": "1"}}); r.Error != nil {
		t.Fatal(r.Error)
	}
	client.notify("notifications/initialized")
	if _, err := io.WriteString(client.input, `{"jsonrpc":"2.0","id":999,"method":"tools/call","params":{"name":"blocking__wait","arguments":{}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker was not started")
	}
	if _, err := io.WriteString(client.input, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":999}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := client.output.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(line), `"isError":true`) || !strings.Contains(string(line), `"id":999`) {
		t.Fatalf("unexpected cancelled result %s", line)
	}
	if r := client.request("ping", map[string]interface{}{}); r.Error != nil {
		t.Fatal("transport unusable after cancellation")
	}
}
