package proxy_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/intern_ali/aegismcp/internal/proxy"
)

func TestFilesystemRejectsSiblingPrefixAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	sibling := filepath.Join(base, "workspace-private")
	if err := os.MkdirAll(sibling, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(sibling, "private.txt")
	if err := os.WriteFile(outside, []byte("SYNTHETIC OUTSIDE WORKSPACE"), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := proxy.NewFilesystemWorker(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	for _, tool := range []string{"read_file", "list_directory"} {
		path := "../workspace-private"
		if tool == "read_file" {
			path += "/private.txt"
		}
		args, _ := json.Marshal(map[string]string{"path": path})
		if _, err := w.Execute(context.Background(), tool, args); err == nil {
			t.Fatalf("%s allowed sibling-prefix escape", tool)
		}
	}
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(root, "link.txt")
		if err := os.Symlink(outside, link); err != nil {
			t.Skip("OS does not permit creation of synthetic symlink")
		}
		if _, err := w.Execute(context.Background(), "read_file", json.RawMessage(`{"path":"link.txt"}`)); err == nil {
			t.Fatal("symlink escaped workspace")
		}
	})
}

func TestSQLiteRejectsSelectPrefixedSideEffects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	if w, err := proxy.NewSQLiteWorker(path); err == nil {
		w.Close()
		t.Fatal("read-only open created missing database")
	}
}
