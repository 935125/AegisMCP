//go:build windows

package proxy_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/proxy"
)

func TestFilesystemRejectsWindowsJunctionEscape(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "fixture.txt"), []byte("SYNTHETIC OUTSIDE ROOT"), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := proxy.NewFilesystemWorker(root)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	link := filepath.Join(root, "junction")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:AEGIS_TEST_LINK -Target $env:AEGIS_TEST_TARGET | Out-Null")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "AEGIS_TEST_LINK=" + link, "AEGIS_TEST_TARGET=" + outside}
	if err := cmd.Run(); err != nil {
		t.Skip("native junction creation unavailable to test account; no elevation requested")
	}
	if _, err := os.ReadFile(filepath.Join(link, "fixture.txt")); err != nil {
		t.Fatal("junction baseline did not reach controlled outside fixture")
	}
	if _, err := w.Execute(context.Background(), "read_file", json.RawMessage(`{"path":"junction/fixture.txt"}`)); err == nil {
		t.Fatal("junction escaped workspace root")
	}
}
