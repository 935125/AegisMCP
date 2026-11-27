package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/intern_ali/aegismcp/internal/proxy"
)

// This pin is trusted application configuration. Discovery from the worker is
// compared against it on every forwarding operation, never auto-approved.
func syntheticWorkerSchema() proxy.MCPToolSchema {
	return proxy.MCPToolSchema{Name: "query", Description: "Synthetic local records fixture", InputSchema: json.RawMessage(`{"type":"object","properties":{"table":{"type":"string","enum":["synthetic_records"]}},"required":["table"],"additionalProperties":false}`)}
}

type demoWorkerFactory func(context.Context) (proxy.WorkerExecutor, func(), error)

func newDemoWorker(ctx context.Context) (proxy.WorkerExecutor, func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, nil, fmt.Errorf("synthetic worker executable unavailable")
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The process lifecycle uses the daemon context, while its initial handshake
	// has a separate deadline. NewStdioExecutor's context is its process lifetime.
	worker, _, err := proxy.NewStdioExecutor(ctx, executable, []string{"synthetic-worker"})
	if err != nil {
		return nil, nil, err
	}
	current, err := worker.CurrentSchema(startup, "query")
	if err != nil || proxy.ComputeSchemaHash(current) != proxy.ComputeSchemaHash(syntheticWorkerSchema()) {
		worker.Close()
		return nil, nil, fmt.Errorf("synthetic worker does not match trusted schema pin")
	}
	return worker, func() { _ = worker.Close() }, nil
}

// serveSyntheticWorker is a separate, credential-free MCP process serving only
// public test fixtures. Assignment of INTERNAL provenance is a trusted gateway
// policy choice, not a classification claim accepted from this process.
func serveSyntheticWorker(ctx context.Context, input io.Reader, output io.Writer) error {
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 4096), 64*1024)
	initialized, ready := false, false
	write := func(id json.RawMessage, result interface{}, code int, message string) error {
		response := map[string]interface{}{"jsonrpc": "2.0", "id": id}
		if code != 0 {
			response["error"] = map[string]interface{}{"code": code, "message": message}
		} else {
			response["result"] = result
		}
		data, err := json.Marshal(response)
		if err != nil {
			return err
		}
		_, err = output.Write(append(data, '\n'))
		return err
	}
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var request struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if json.Unmarshal(scan.Bytes(), &request) != nil {
			if err := write(nil, nil, -32700, "invalid JSON"); err != nil {
				return err
			}
			continue
		}
		if request.JSONRPC != "2.0" || request.Method == "" {
			if err := write(request.ID, nil, -32600, "invalid request"); err != nil {
				return err
			}
			continue
		}
		if len(request.ID) == 0 {
			if request.Method == "notifications/initialized" && initialized {
				ready = true
			}
			continue
		}
		var result interface{}
		code, message := 0, ""
		switch request.Method {
		case "initialize":
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if initialized || json.Unmarshal(request.Params, &params) != nil || params.ProtocolVersion != "2025-11-25" {
				code, message = -32602, "unsupported or repeated initialization"
				break
			}
			initialized = true
			result = map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{"tools": map[string]interface{}{}}, "serverInfo": map[string]string{"name": "AegisMCP synthetic worker", "version": "1"}}
		case "ping":
			result = map[string]interface{}{}
		case "tools/list":
			if !ready {
				code, message = -32600, "initialization incomplete"
				break
			}
			result = map[string]interface{}{"tools": []proxy.MCPToolSchema{syntheticWorkerSchema()}}
		case "tools/call":
			if !ready {
				code, message = -32600, "initialization incomplete"
				break
			}
			var params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if json.Unmarshal(request.Params, &params) != nil || params.Name != "query" || proxy.ValidateArguments(syntheticWorkerSchema().InputSchema, params.Arguments) != nil {
				code, message = -32602, "unsupported fixture operation"
				break
			}
			fixture := map[string]interface{}{"synthetic": true, "rows": []map[string]interface{}{{"id": 101, "title": "Synthetic internal strategy"}}}
			text, _ := json.Marshal(fixture)
			result = map[string]interface{}{"content": []map[string]string{{"type": "text", "text": string(text)}}, "structuredContent": fixture, "isError": false}
		default:
			code, message = -32601, "unknown method"
		}
		if err := write(request.ID, result, code, message); err != nil {
			return err
		}
	}
	return scan.Err()
}
