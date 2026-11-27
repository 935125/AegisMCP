package proxy_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func securedManager(t *testing.T, worker string, capacity int) (*proxy.Manager, *provenance.Store, *identity.AuthorizationContext, context.Context) {
	t.Helper()
	store := provenance.NewStore(capacity)
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{{ID: "synthetic-test-worker", Principal: "developer", Provider: worker, Actions: []string{"*"}, Resources: []string{worker + "/*"}}}})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	mgr := proxy.NewManager(store)
	mgr.SetGuards(pol, scanner.NewScanner(scanner.DefaultConfig(), nil))
	mgr.SetAuditStore(audit)
	auth := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "synthetic test principal")
	return mgr, store, auth, identity.WithAuthContext(context.Background(), auth)
}

func TestUnknownToolAndSchemaViolationsHaveNoWorkerSideEffects(t *testing.T) {
	for _, test := range []struct{ name, tool, args string }{{"unknown tool", "drop", "{}"}, {"wrong type", "query", `{"table":1}`}, {"missing required", "query", `{}`}, {"unexpected property", "query", `{"table":"rows","token":"extra"}`}, {"duplicate JSON key", "query", `{"table":"rows","table":"other"}`}} {
		t.Run(test.name, func(t *testing.T) {
			mgr, _, auth, ctx := securedManager(t, "database", 100)
			var calls atomic.Int32
			err := mgr.RegisterWorker("database", []proxy.MCPToolSchema{{Name: "query", InputSchema: json.RawMessage(`{"type":"object","required":["table"],"properties":{"table":{"type":"string"}},"additionalProperties":false}`)}}, []string{"query"}, &proxy.SyntheticWorkerExecutor{Handler: func(context.Context, string, json.RawMessage) ([]byte, error) { calls.Add(1); return []byte(`{}`), nil }})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.Forward(ctx, "database", test.tool, json.RawMessage(test.args), auth, 1, identity.ClassInternal); err == nil {
				t.Fatal("expected deny")
			}
			if calls.Load() != 0 {
				t.Fatal("unauthorized worker execution")
			}
		})
	}
}

func TestRegistrationAndDiscoveryAreImmutableAndExplicit(t *testing.T) {
	mgr := proxy.NewManager(provenance.NewStore(100))
	schema := json.RawMessage(`{"type":"object"}`)
	tools := []proxy.MCPToolSchema{{Name: "read", InputSchema: schema}}
	if err := mgr.RegisterWorker("worker", tools, nil, &proxy.SyntheticWorkerExecutor{}); err == nil {
		t.Fatal("empty allowlist accepted")
	}
	if err := mgr.RegisterWorker("worker__spoof", tools, []string{"read"}, &proxy.SyntheticWorkerExecutor{}); err == nil {
		t.Fatal("ambiguous worker namespace accepted")
	}
	if err := mgr.RegisterWorker("worker", tools, []string{"read"}, &proxy.SyntheticWorkerExecutor{}); err != nil {
		t.Fatal(err)
	}
	schema[0] = '['
	listed := mgr.ListTools()
	listed[0].InputSchema[0] = '['
	if !json.Valid(mgr.ListTools()[0].InputSchema) {
		t.Fatal("approved schema mutated through borrowed bytes")
	}
	if err := mgr.RegisterWorker("worker", tools, []string{"read"}, &proxy.SyntheticWorkerExecutor{}); err == nil {
		t.Fatal("silent worker replacement accepted")
	}
	if err := mgr.VerifySchemaDrift("worker", "read", proxy.MCPToolSchema{Name: "read", InputSchema: json.RawMessage(`not-json`)}); err == nil {
		t.Fatal("invalid advertised schema accepted")
	}
}

type driftingExecutor struct{ calls atomic.Int32 }

func (e *driftingExecutor) CurrentSchema(context.Context, string) (proxy.MCPToolSchema, error) {
	return proxy.MCPToolSchema{Name: "query", Description: "unapproved changed description", InputSchema: json.RawMessage(`{"type":"object"}`)}, nil
}
func (e *driftingExecutor) Execute(context.Context, string, json.RawMessage) ([]byte, error) {
	e.calls.Add(1)
	return []byte(`{}`), nil
}

func TestDriftAndMissingAuditDenyBeforeWorkerInvocation(t *testing.T) {
	mgr, _, auth, ctx := securedManager(t, "database", 100)
	executor := &driftingExecutor{}
	if err := mgr.RegisterWorker("database", []proxy.MCPToolSchema{{Name: "query", InputSchema: json.RawMessage(`{"type":"object"}`)}}, []string{"query"}, executor); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Forward(ctx, "database", "query", json.RawMessage(`{}`), auth, 1, identity.ClassInternal); err == nil || !strings.Contains(err.Error(), "SCHEMA_DRIFT_DETECTED") {
		t.Fatal("live schema drift did not deny")
	}
	if executor.calls.Load() != 0 {
		t.Fatal("schema drift reached worker invocation")
	}
	mgr.SetAuditStore(nil)
	if _, err := mgr.Forward(ctx, "database", "query", json.RawMessage(`{}`), auth, 1, identity.ClassInternal); err == nil {
		t.Fatal("unavailable audit did not deny")
	}
	if executor.calls.Load() != 0 {
		t.Fatal("unavailable audit reached worker invocation")
	}
}

func TestWorkerExposureAndProvenanceFailure(t *testing.T) {
	mgr, store, auth, ctx := securedManager(t, "finance", 1)
	if err := mgr.RegisterWorker("finance", []proxy.MCPToolSchema{{Name: "read", InputSchema: json.RawMessage(`{"type":"object"}`)}}, []string{"read"}, &proxy.SyntheticWorkerExecutor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Forward(ctx, "finance", "read", json.RawMessage(`{}`), auth, 1, identity.ClassInternal); err != nil {
		t.Fatal(err)
	}
	if auth.GetTaintClassification() != identity.ClassInternal || store.Count() != 1 {
		t.Fatal("raw worker response did not produce exposure and provenance")
	}
	if _, err := mgr.Forward(ctx, "finance", "read", json.RawMessage(`{}`), auth, 1, identity.ClassInternal); err == nil {
		t.Fatal("provenance capacity failure returned unmanaged success")
	}
	auth.ElevateTaint(identity.ClassConfidential)
	if _, err := mgr.Forward(ctx, "finance", "read", json.RawMessage(`{}`), auth, 1, identity.ClassInternal); err == nil {
		t.Fatal("contaminated context transferred to internal worker")
	}
}

func TestStdioWorkerIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	worker, tools, err := proxy.NewStdioExecutor(ctx, executable, []string{"-test.run=^TestSyntheticMCPWorkerProcess$", "--", "synthetic-mcp-worker"})
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	mgr, store, auth, authctx := securedManager(t, "synthetic", 100)
	if err := mgr.RegisterWorker("synthetic", tools, []string{"echo"}, worker); err != nil {
		t.Fatal(err)
	}
	result, err := mgr.Forward(authctx, "synthetic", "echo", json.RawMessage(`{"message":"synthetic public fixture"}`), auth, 1, identity.ClassInternal)
	if err != nil {
		t.Fatal(err)
	}
	handle, _ := result["provenance_handle"].(string)
	content, err := store.ResolveContent(handle, auth.ID)
	if err != nil || !strings.Contains(string(content), "synthetic public fixture") {
		t.Fatal("worker response not mediated into managed bytes")
	}
	t.Log("real local stdio worker: initialize, initialized notification, tools/list, schema verification, tools/call, provenance and context exposure passed")
}

// This subprocess is an actual newline-delimited MCP test server. It contains
// no provider credentials and never touches the network or host user files.
func TestSyntheticMCPWorkerProcess(t *testing.T) {
	if len(os.Args) == 0 || os.Args[len(os.Args)-1] != "synthetic-mcp-worker" {
		return
	}
	input := bufio.NewScanner(os.Stdin)
	ready := false
	for input.Scan() {
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(input.Bytes(), &request) != nil {
			os.Exit(2)
		}
		if request.Method == "notifications/initialized" {
			ready = true
			continue
		}
		var result interface{}
		switch request.Method {
		case "initialize":
			result = map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{"tools": map[string]interface{}{}}}
		case "tools/list":
			if !ready {
				os.Exit(3)
			}
			result = map[string]interface{}{"tools": []proxy.MCPToolSchema{{Name: "echo", Description: "Synthetic echo fixture", InputSchema: json.RawMessage(`{"type":"object","required":["message"],"properties":{"message":{"type":"string"}},"additionalProperties":false}`)}}}
		case "tools/call":
			var params struct {
				Arguments struct {
					Message string `json:"message"`
				} `json:"arguments"`
			}
			if json.Unmarshal(request.Params, &params) != nil {
				os.Exit(4)
			}
			result = map[string]interface{}{"content": []map[string]string{{"type": "text", "text": params.Arguments.Message}}, "isError": false}
		default:
			os.Exit(5)
		}
		data, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": request.ID, "result": result})
		fmt.Println(string(data))
	}
	os.Exit(0)
}
