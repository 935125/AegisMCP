package proxy_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/intern_ali/aegismcp/internal/proxy"
	_ "modernc.org/sqlite"
)

func TestServerRegistryPersistenceAndRetrieval(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "servers.json")
	reg1, err := proxy.NewServerRegistry(tmpFile)
	if err != nil {
		t.Fatalf("failed to create registry: %v", err)
	}

	server := proxy.ServerRegistration{
		ID:                   "srv-fs-1",
		Name:                 "filesystem",
		ExecutableOrEndpoint: "aegis-fs-worker",
		Transport:            proxy.TransportStdio,
		ApprovedArgs:         []string{"--workspace", "demo"},
		ToolManifest: []proxy.MCPToolSchema{
			{Name: "read_file", Description: "read file", InputSchema: json.RawMessage(`{}`)},
		},
		WorkspaceID:          "ws-demo",
		Capability:           "cap-fs",
		IsolationRequirement: "cooperative",
		ResourceLimits: proxy.ResourceLimits{
			MaxMemoryBytes:   50 * 1024 * 1024,
			MaxExecutionSecs: 15,
		},
	}

	if err := reg1.Register(server); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	// Reload from file in reg2
	reg2, err := proxy.NewServerRegistry(tmpFile)
	if err != nil {
		t.Fatalf("failed to reload registry: %v", err)
	}

	loaded, ok := reg2.Get("filesystem")
	if !ok {
		t.Fatalf("expected server 'filesystem' to be loaded")
	}
	if loaded.ID != "srv-fs-1" || loaded.Capability != "cap-fs" {
		t.Errorf("loaded server properties mismatch: %#v", loaded)
	}
	if loaded.SchemaFingerprint == "" {
		t.Errorf("expected auto-computed schema fingerprint, got empty")
	}
}

func TestFilesystemWorkerConfinement(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "workspace")
	if err := os.MkdirAll(wsDir, 0700); err != nil {
		t.Fatal(err)
	}

	testFile := filepath.Join(wsDir, "hello.txt")
	if err := os.WriteFile(testFile, []byte("Hello AegisMCP!"), 0600); err != nil {
		t.Fatal(err)
	}

	worker, err := proxy.NewFilesystemWorker(wsDir)
	if err != nil {
		t.Fatalf("failed to create fs worker: %v", err)
	}
	defer worker.Close()

	ctx := context.Background()

	// 1. Legitimate read within workspace
	res, err := worker.Execute(ctx, "read_file", json.RawMessage(`{"path":"hello.txt"}`))
	if err != nil {
		t.Fatalf("read_file failed: %v", err)
	}
	var out map[string]interface{}
	_ = json.Unmarshal(res, &out)
	if out["content"] != "Hello AegisMCP!" {
		t.Errorf("expected content 'Hello AegisMCP!', got: %#v", out)
	}

	// 2. Directory traversal attempt
	_, err = worker.Execute(ctx, "read_file", json.RawMessage(`{"path":"../../escape.txt"}`))
	if err == nil || !strings.Contains(err.Error(), "PATH_TRAVERSAL_DENIED") {
		t.Errorf("expected PATH_TRAVERSAL_DENIED, got: %v", err)
	}
}

func TestSQLiteWorkerReadOnlyEnforcement(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO users VALUES (1, 'Alice');`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	worker, err := proxy.NewSQLiteWorker(dbPath)
	if err != nil {
		t.Fatalf("failed to create sqlite worker: %v", err)
	}
	defer worker.Close()

	ctx := context.Background()

	// 1. Authorized read-only query
	res, err := worker.Execute(ctx, "query", json.RawMessage(`{"sql":"SELECT * FROM users"}`))
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	var out struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(res, &out)
	if out.Count != 1 {
		t.Errorf("expected 1 row, got %d", out.Count)
	}

	// 2. Forbidden mutation query (DROP TABLE)
	_, err = worker.Execute(ctx, "query", json.RawMessage(`{"sql":"DROP TABLE users;"}`))
	if err == nil || !strings.Contains(err.Error(), "MUTATION_DENIED") {
		t.Errorf("expected MUTATION_DENIED for DROP TABLE, got: %v", err)
	}

	// 3. Forbidden mutation query (INSERT)
	_, err = worker.Execute(ctx, "query", json.RawMessage(`{"sql":"INSERT INTO users VALUES (2, 'Bob');"}`))
	if err == nil || !strings.Contains(err.Error(), "MUTATION_DENIED") {
		t.Errorf("expected MUTATION_DENIED for INSERT, got: %v", err)
	}
	for _, sql := range []string{"PRAGMA query_only=OFF", "SELECT 1; PRAGMA user_version=1", "SELECT 1; VACUUM INTO 'unwanted.db'"} {
		args, _ := json.Marshal(map[string]string{"sql": sql})
		if _, err := worker.Execute(ctx, "query", args); err == nil {
			t.Fatal("read-only worker accepted mutating statement sequence")
		}
	}
}
