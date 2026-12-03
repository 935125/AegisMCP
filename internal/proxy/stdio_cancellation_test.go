package proxy_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/proxy"
)

func TestStdioCancellationInterruptsBlockedWrite(t *testing.T) {
	lifetime, stop := context.WithCancel(context.Background())
	defer stop()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	worker, _, err := proxy.NewStdioExecutor(lifetime, executable, []string{"-test.run=^TestNonReadingWorkerFixture$", "--", "synthetic-nonreader"})
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	args, _ := json.Marshal(map[string]string{"message": strings.Repeat("x", 512<<10)})
	finished := make(chan error, 1)
	go func() { _, err := worker.Execute(ctx, "echo", args); finished <- err }()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("non-reading worker returned success")
		}
	case <-time.After(2 * time.Second):
		stop() // Reap the owned fixture before reporting a regression failure.
		<-finished
		t.Fatal("request deadline did not interrupt blocked worker pipe write")
	}
}

func TestConcurrentCloseInterruptsBlockedWorkerRequest(t *testing.T) {
	lifetime, stop := context.WithCancel(context.Background())
	defer stop()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	worker, _, err := proxy.NewStdioExecutor(lifetime, executable, []string{"-test.run=^TestNonReadingWorkerFixture$", "--", "synthetic-nonreader"})
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	args, _ := json.Marshal(map[string]string{"message": strings.Repeat("x", 512<<10)})
	finished := make(chan error, 1)
	go func() { _, err := worker.Execute(context.Background(), "echo", args); finished <- err }()
	select {
	case <-finished:
		t.Fatal("fixture should block without reading")
	case <-time.After(50 * time.Millisecond):
	}
	closed := make(chan struct{})
	go func() { _ = worker.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		stop()
		<-closed
		<-finished
		t.Fatal("Close waited on the blocked request mutex instead of interrupting the owned worker")
	}
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("closed worker request succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("closed worker request did not finish")
	}
}

func TestNonReadingWorkerFixture(t *testing.T) {
	if os.Args[len(os.Args)-1] != "synthetic-nonreader" {
		return
	}
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(input.Bytes(), &request) != nil {
			os.Exit(2)
		}
		if request.Method == "notifications/initialized" {
			continue
		}
		var result interface{}
		switch request.Method {
		case "initialize":
			result = map[string]interface{}{"protocolVersion": "2025-11-25", "capabilities": map[string]interface{}{"tools": map[string]interface{}{}}}
		case "tools/list":
			result = map[string]interface{}{"tools": []map[string]interface{}{{"name": "echo", "inputSchema": map[string]string{"type": "object"}}}}
		default:
			os.Exit(3)
		}
		data, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": request.ID, "result": result})
		fmt.Println(string(data))
		if request.Method == "tools/list" {
			// Stay alive while deliberately never reading the next request.
			time.Sleep(30 * time.Second)
			os.Exit(0)
		}
	}
	os.Exit(0)
}
