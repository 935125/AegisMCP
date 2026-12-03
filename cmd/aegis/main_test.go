package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/isolation"
	"github.com/intern_ali/aegismcp/internal/localipc"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func serviceFixture(t *testing.T) (*config.Config, func()) {
	return configuredServiceFixture(t, nil)
}

func configuredServiceFixture(t *testing.T, configure func(*config.Config)) (*config.Config, func()) {
	t.Helper()
	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	cfg.PolicyFile = filepath.Join(cfg.DataDir, "policy.yaml")
	cfg.DatabasePath = filepath.Join(cfg.DataDir, "audit.db")
	cfg.Demo.Enabled = true
	if configure != nil {
		configure(cfg)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ManagementPort = listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- daemonWithWorker(ctx, cfg, &isolation.IsolationInfo{Platform: "synthetic-test"}, newTestDemoWorker)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(baseURL(cfg) + "/api/v1/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		select {
		case err := <-done:
			cancel()
			t.Fatalf("daemon startup: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("daemon startup timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("daemon stop: %v", err)
			}
		case <-time.After(7 * time.Second):
			t.Error("daemon failed to stop")
		}
	}
	return cfg, stop
}

type liveClient struct {
	input     *io.PipeWriter
	output    *io.PipeReader
	cancel    context.CancelFunc
	responses chan map[string]interface{}
	done      chan error
	id        int
}

func connect(t *testing.T, cfg *config.Config) *liveClient {
	t.Helper()
	token, err := os.ReadFile(filepath.Join(cfg.DataDir, "agent.token"))
	if err != nil {
		t.Fatal(err)
	}
	in, writer := io.Pipe()
	reader, out := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	c := &liveClient{input: writer, output: reader, cancel: cancel, responses: make(chan map[string]interface{}, 16), done: make(chan error, 1)}
	go func() { c.done <- localipc.Bridge(ctx, baseURL(cfg), string(token), in, out); out.Close() }()
	go func() {
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 2<<20)
		for scanner.Scan() {
			var msg map[string]interface{}
			if json.Unmarshal(scanner.Bytes(), &msg) == nil {
				c.responses <- msg
			}
		}
		close(c.responses)
	}()
	result := c.call(t, "initialize", map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{}, "clientInfo": map[string]interface{}{"name": "aegis-live-regression", "version": "1"}})
	if result["error"] != nil {
		t.Fatalf("initialize error: %v", result)
	}
	c.send(t, map[string]interface{}{"jsonrpc": "2.0", "method": "notifications/initialized"})
	return c
}
func (c *liveClient) send(t *testing.T, msg interface{}) {
	t.Helper()
	data, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.input.Write(append(data, '\n')); err != nil {
		t.Fatal(err)
	}
}
func (c *liveClient) call(t *testing.T, method string, params interface{}) map[string]interface{} {
	t.Helper()
	c.id++
	c.send(t, map[string]interface{}{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	select {
	case reply, ok := <-c.responses:
		if !ok {
			t.Fatal("bridge disconnected")
		}
		return reply
	case <-time.After(5 * time.Second):
		t.Fatal("MCP response timeout")
	}
	return nil
}
func (c *liveClient) tool(t *testing.T, name string, args interface{}) map[string]interface{} {
	t.Helper()
	reply := c.call(t, "tools/call", map[string]interface{}{"name": name, "arguments": args})
	if reply["error"] != nil {
		t.Fatalf("unexpected protocol error: %v", reply)
	}
	result, ok := reply["result"].(map[string]interface{})
	if !ok {
		t.Fatal("missing tool result")
	}
	return result
}
func (c *liveClient) close(t *testing.T) {
	t.Helper()
	c.input.Close()
	c.cancel()
	c.output.Close()
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		t.Error("bridge shutdown timeout")
	}
}
func structured(t *testing.T, result map[string]interface{}) map[string]interface{} {
	t.Helper()
	if result["isError"] == true {
		t.Fatalf("unexpected tool denial: %v", result)
	}
	data, ok := result["structuredContent"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing structured MCP content: %v", result)
	}
	return data
}

func TestDaemonEndToEnd(t *testing.T) {
	cfg, stop := serviceFixture(t)
	stopped := false
	defer func() {
		if !stopped {
			stop()
		}
	}()
	if err := daemon(context.Background(), cfg, &isolation.IsolationInfo{}); err == nil {
		t.Fatal("duplicate service started")
	}
	client := connect(t, cfg)
	defer client.close(t)
	tools := client.call(t, "tools/list", map[string]interface{}{})
	if tools["error"] != nil {
		t.Fatal("tool discovery failed")
	}
	public := structured(t, client.tool(t, "aegis_read_document", map[string]interface{}{"resource": "demo/public-document"}))
	handle := public["handle"].(string)
	pending := structured(t, client.tool(t, "aegis_publish_issue", map[string]interface{}{"handle": handle, "destination": "demo/repo"}))
	challenge := pending["challenge_id"].(string)
	admin, err := os.ReadFile(filepath.Join(cfg.DataDir, "mgmt.token"))
	if err != nil {
		t.Fatal(err)
	}
	human := func(path string, body []byte) map[string]interface{} {
		t.Helper()
		req, err := http.NewRequest("POST", baseURL(cfg)+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+string(admin))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var result map[string]interface{}
		json.NewDecoder(resp.Body).Decode(&result)
		if resp.StatusCode != 200 {
			t.Fatalf("human control plane status=%d", resp.StatusCode)
		}
		return result
	}
	human("/api/v1/approvals/"+challenge+"/approve", nil)
	published := structured(t, client.tool(t, "aegis_publish_issue", map[string]interface{}{"handle": handle, "destination": "demo/repo", "challenge_id": challenge}))
	if published["status"] != "published" {
		t.Fatal("approved write did not execute")
	}
	if replay := client.tool(t, "aegis_publish_issue", map[string]interface{}{"handle": handle, "destination": "demo/repo", "challenge_id": challenge}); replay["isError"] != true {
		t.Fatal("approval replay accepted")
	}
	confidential := structured(t, client.tool(t, "aegis_read_document", map[string]interface{}{"resource": "demo/confidential-document"}))
	protected := confidential["handle"].(string)
	derived := structured(t, client.tool(t, "aegis_transform_document", map[string]interface{}{"handles": []string{protected}, "operation": "redact", "options": map[string]interface{}{"redact": []string{"Synthetic"}}}))
	if denied := client.tool(t, "aegis_publish_issue", map[string]interface{}{"handle": derived["handle"], "destination": "demo/repo"}); denied["isError"] != true {
		t.Fatal("confidential derivative exported")
	}
	worker := structured(t, client.tool(t, "database__query", map[string]interface{}{"table": "synthetic_records"}))
	if worker["worker"] != "database" || worker["provenance_handle"] == "" {
		t.Fatal("real synthetic worker was not mediated")
	}
	// A raw read contaminates the shared trusted context across reconnects.
	structured(t, client.tool(t, "aegis_read_document", map[string]interface{}{"resource": "demo/confidential-document", "expose_raw": true}))
	second := connect(t, cfg)
	if denied := second.tool(t, "aegis_publish_issue", map[string]interface{}{"content": "unmanaged paraphrase", "destination": "demo/repo", "session_id": "invented"}); denied["isError"] != true {
		t.Fatal("reconnect or context substitution cleared exposure")
	}
	second.close(t)
	// Management must observe the same graph used by every MCP connection.
	graphReq, err := http.NewRequest(http.MethodGet, baseURL(cfg)+"/api/v1/graph", nil)
	if err != nil {
		t.Fatal(err)
	}
	graphReq.Header.Set("Authorization", "Bearer "+string(admin))
	graphResp, err := http.DefaultClient.Do(graphReq)
	if err != nil {
		t.Fatal(err)
	}
	var liveGraph struct {
		Nodes []pipeline.GraphNode `json:"nodes"`
		Edges []pipeline.GraphEdge `json:"edges"`
	}
	decodeErr := json.NewDecoder(graphResp.Body).Decode(&liveGraph)
	graphResp.Body.Close()
	if decodeErr != nil || graphResp.StatusCode != http.StatusOK || len(liveGraph.Nodes) == 0 || len(liveGraph.Edges) == 0 {
		t.Fatal("management is disconnected from production graph")
	}
	proposal, _ := json.Marshal(map[string]string{"yaml": "version: 2\ndefault: deny\ncapabilities: []\n"})
	report := human("/api/v1/replay", proposal)
	if report["total_events"].(float64) == 0 {
		t.Fatal("historical replay has no evidence")
	}
	client.close(t)
	client.cancel = func() {}
	client.done <- nil
	stop()
	stopped = true
	audit, err := telemetry.Open(cfg.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	events, err := audit.Query(context.Background(), 1000, 0, "", "")
	if err != nil {
		audit.Close()
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("audit lost on restart")
	}
	if ok, err := audit.VerifyIntegrity(context.Background()); err != nil || !ok {
		t.Fatal("audit integrity failed")
	}
	recoveredGraph := pipeline.NewSecurityGraph(5000)
	if err := recoveredGraph.AttachStore(audit.DB()); err != nil {
		t.Fatal(err)
	}
	nodes, edges := recoveredGraph.Query(200)
	if len(nodes) < len(liveGraph.Nodes) || len(edges) == 0 {
		t.Fatal("production graph lost committed evidence across shutdown")
	}
	audit.Close()
	resolver := identity.NewResolver(cfg.Mode)
	restart, err := durableContext(cfg.DataDir, resolver)
	if err != nil || restart.GetTaintClassification() != identity.ClassRestricted {
		t.Fatal("restart cleared exposure checkpoint")
	}
	t.Logf("Live daemon + authenticated bridge: discovery, public read, exact human approval, synthetic write, replay denial, confidential transform denial, reconnect exposure denial, replay, shutdown, persisted audit (%d events) verified", len(events))
}

func TestInvalidConfigurationFailsClosed(t *testing.T) {
	if _, err := config.Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing explicit config silently defaulted")
	}
	for _, mode := range []config.ExecutionMode{"unsafe", ""} {
		cfg := config.Defaults()
		cfg.Mode = mode
		if cfg.Validate() == nil {
			t.Fatal("invalid mode accepted")
		}
	}
	cfg := config.Defaults()
	cfg.ManagementAddr = "0.0.0.0"
	if cfg.Validate() == nil {
		t.Fatal("public control plane accepted")
	}
	if err := run(context.Background(), "daemon", []string{"--mode", "enforce"}); err == nil || !strings.Contains(err.Error(), "ISOLATION_UNAVAILABLE") {
		t.Fatal(fmt.Sprintf("enforce did not fail closed: %v", err))
	}
}
