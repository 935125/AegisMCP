package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// StdioExecutor connects a trusted, explicitly registered executable to the MCP
// worker interface. It implements the legacy 2025-11-25 handshake and performs
// live tool discovery. Workers receive a minimal environment, no service tokens
// or vault credentials. This is process supervision, not OS sandbox isolation.
type StdioExecutor struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	in     io.WriteCloser
	frames chan json.RawMessage
	done   chan struct{}
	nextID int64
	closed atomic.Bool
}

// NewStdioExecutor starts an administrator-selected absolute executable. The
// returned schemas are untrusted discovery data and must be explicitly approved
// by RegisterWorker before any forwarding is enabled.
func NewStdioExecutor(ctx context.Context, executable string, args []string) (*StdioExecutor, []MCPToolSchema, error) {
	initialization, cancelInitialization := context.WithTimeout(ctx, 5*time.Second)
	defer cancelInitialization()
	if !filepath.IsAbs(executable) {
		return nil, nil, fmt.Errorf("proxy: worker executable must be absolute")
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = []string{}
	// Windows process startup requires SystemRoot for ordinary Go executables.
	// Do not inherit the caller environment: it can contain unrelated secrets.
	for _, key := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP"} {
		if value := os.Getenv(key); value != "" {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Stderr = io.Discard
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, nil, fmt.Errorf("proxy: worker startup failed")
	}
	e := &StdioExecutor{cmd: cmd, in: in, frames: make(chan json.RawMessage, 1), done: make(chan struct{})}
	go func() {
		defer close(e.frames)
		scan := bufio.NewScanner(out)
		scan.Buffer(make([]byte, 4096), (1<<20)+1)
		for scan.Scan() {
			frame := append(json.RawMessage(nil), scan.Bytes()...)
			select {
			case e.frames <- frame:
			case <-ctx.Done():
				return
			case <-e.done:
				return
			}
		}
	}()
	go func() { _ = cmd.Wait(); close(e.done) }()
	initArgs := map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{}, "clientInfo": map[string]string{"name": "AegisMCP controlled worker bridge", "version": "3.0"}}
	result, err := e.request(initialization, "initialize", initArgs)
	if err != nil {
		e.Close()
		return nil, nil, err
	}
	var initialized struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
	}
	if json.Unmarshal(result, &initialized) != nil || initialized.ProtocolVersion != "2025-11-25" || initialized.Capabilities["tools"] == nil {
		e.Close()
		return nil, nil, fmt.Errorf("proxy: incompatible worker initialization")
	}
	if _, err := fmt.Fprintln(e.in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
		e.Close()
		return nil, nil, fmt.Errorf("proxy: worker initialization failed")
	}
	tools, err := e.listTools(initialization)
	if err != nil {
		e.Close()
		return nil, nil, err
	}
	return e, tools, nil
}

func (e *StdioExecutor) request(ctx context.Context, method string, params interface{}) (json.RawMessage, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed.Load() {
		return nil, fmt.Errorf("proxy: worker is closed")
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("proxy: worker request cancelled")
	}
	// Cancellation must interrupt a blocked pipe write as well as response
	// waiting. A downstream process can stop reading stdin after discovery.
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = e.cmd.Process.Kill()
		_ = e.in.Close()
	})
	defer stopCancellation()
	e.nextID++
	data, err := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": e.nextID, "method": method, "params": params})
	if err != nil {
		return nil, fmt.Errorf("proxy: worker request encoding failed")
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("proxy: worker request exceeds limit")
	}
	if _, err := e.in.Write(append(data, '\n')); err != nil {
		return nil, fmt.Errorf("proxy: worker disconnected")
	}
	for {
		select {
		case <-ctx.Done():
			e.closed.Store(true)
			_ = e.cmd.Process.Kill()
			_ = e.in.Close()
			return nil, fmt.Errorf("proxy: worker request cancelled")
		case frame, ok := <-e.frames:
			if !ok {
				return nil, fmt.Errorf("proxy: invalid, oversized or disconnected worker response")
			}
			var response struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Result  json.RawMessage `json:"result"`
				Error   json.RawMessage `json:"error"`
				Method  string          `json:"method"`
			}
			if json.Unmarshal(frame, &response) != nil || response.JSONRPC != "2.0" {
				return nil, fmt.Errorf("proxy: malformed worker response")
			}
			if response.Method != "" && len(response.ID) == 0 {
				continue
			} // untrusted notifications never change permissions
			if string(response.ID) != fmt.Sprint(e.nextID) || len(response.Error) > 0 || len(response.Result) == 0 {
				return nil, fmt.Errorf("proxy: worker response identity or result invalid")
			}
			return response.Result, nil
		}
	}
}

func (e *StdioExecutor) listTools(ctx context.Context) ([]MCPToolSchema, error) {
	data, err := e.request(ctx, "tools/list", map[string]interface{}{})
	if err != nil {
		return nil, err
	}
	var result struct {
		Tools      []MCPToolSchema `json:"tools"`
		NextCursor string          `json:"nextCursor"`
	}
	if json.Unmarshal(data, &result) != nil || result.Tools == nil || result.NextCursor != "" || len(result.Tools) > 128 {
		return nil, fmt.Errorf("proxy: unsupported worker discovery response")
	}
	return result.Tools, nil
}

func (e *StdioExecutor) CurrentSchema(ctx context.Context, tool string) (MCPToolSchema, error) {
	tools, err := e.listTools(ctx)
	if err != nil {
		return MCPToolSchema{}, err
	}
	var match *MCPToolSchema
	for _, schema := range tools {
		if schema.Name == tool {
			if match != nil {
				return MCPToolSchema{}, fmt.Errorf("proxy: duplicate advertised worker tool")
			}
			copy := schema
			match = &copy
		}
	}
	if match == nil {
		return MCPToolSchema{}, fmt.Errorf("proxy: approved tool disappeared")
	}
	return *match, nil
}

func (e *StdioExecutor) Execute(ctx context.Context, tool string, args json.RawMessage) ([]byte, error) {
	result, err := e.request(ctx, "tools/call", map[string]interface{}{"name": tool, "arguments": args})
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent map[string]interface{} `json:"structuredContent"`
		IsError           bool                   `json:"isError"`
	}
	if json.Unmarshal(result, &envelope) != nil || envelope.Content == nil || envelope.IsError {
		return nil, fmt.Errorf("proxy: invalid or failed worker tool result")
	}
	for _, content := range envelope.Content {
		if content.Type != "text" {
			return nil, fmt.Errorf("proxy: unsupported worker content type")
		}
	}
	// Keep the complete text envelope as managed bytes; hidden text content must
	// not evade scanning simply because structuredContent is also present.
	return result, nil
}

func (e *StdioExecutor) Close() error {
	// A request can hold mu while blocked in a pipe write. Shutdown must
	// interrupt that I/O before waiting for request serialization.
	if e.closed.CompareAndSwap(false, true) {
		_ = e.in.Close()
		_ = e.cmd.Process.Kill()
	}
	return nil
}
