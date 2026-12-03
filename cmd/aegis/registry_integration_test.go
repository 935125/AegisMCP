package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"gopkg.in/yaml.v3"
)

func TestDaemonActivatesPersistedFilesystemAndSQLiteWorkers(t *testing.T) {
	cfg, stop := configuredServiceFixture(t, func(cfg *config.Config) {
		root := filepath.Join(cfg.DataDir, "dedicated-workspace")
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "document.txt"), []byte("SYNTHETIC REGISTERED DOCUMENT"), 0600); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(root, "fixture.db")
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE fixture(value TEXT); INSERT INTO fixture VALUES('SYNTHETIC ROW')`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		pf := defaultPolicy()
		for _, name := range []string{"documents", "sqlfixture"} {
			pf.Capabilities = append(pf.Capabilities, policy.Capability{ID: "cap-" + name, Principal: "developer", Provider: name, Actions: []string{"*"}, Resources: []string{name + "/*"}})
		}
		data, err := yaml.Marshal(pf)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.PolicyFile, data, 0600); err != nil {
			t.Fatal(err)
		}
		registry, err := proxy.NewServerRegistry(filepath.Join(cfg.DataDir, "mcp-servers.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range []struct{ name, kind, path string }{{"documents", "filesystem", root}, {"sqlfixture", "sqlite", dbPath}} {
			registration, err := proxy.NewLocalRegistration(item.name, item.kind, item.path, cfg.WorkspaceID, "cap-"+item.name)
			if err != nil {
				t.Fatal(err)
			}
			if err := registry.Register(registration); err != nil {
				t.Fatal(err)
			}
		}
	})
	defer stop()
	client := connect(t, cfg)
	defer client.close(t)
	tools := client.call(t, "tools/list", map[string]interface{}{})
	if tools["error"] != nil {
		t.Fatal("persisted worker discovery failed")
	}
	files := structured(t, client.tool(t, "documents__read_file", map[string]interface{}{"path": "document.txt"}))
	if files["classification"] != "restricted" || files["provenance_handle"] == "" {
		t.Fatal("filesystem response lacks conservative provenance")
	}
	listing := structured(t, client.tool(t, "documents__list_directory", map[string]interface{}{"path": "."}))
	if listing["classification"] != "restricted" {
		t.Fatal("directory listing lacks conservative provenance")
	}
	result := structured(t, client.tool(t, "sqlfixture__query", map[string]interface{}{"sql": "SELECT value FROM fixture"}))
	if result["classification"] != "restricted" {
		t.Fatal("SQLite response classification missing")
	}
	if denied := client.tool(t, "documents__read_file", map[string]interface{}{"path": "../../mgmt.token"}); denied["isError"] != true {
		t.Fatal("registered filesystem escaped its root")
	}
}
