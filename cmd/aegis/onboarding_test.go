package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/isolation"
	"github.com/intern_ali/aegismcp/internal/vault"
	"gopkg.in/yaml.v3"
)

func TestDaemonRejectsSharedStateOnDifferentPort(t *testing.T) {
	cfg, stop := serviceFixture(t)
	defer stop()
	for _, separateData := range []bool{false, true} {
		other := *cfg
		if separateData {
			other.DataDir = t.TempDir()
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		other.ManagementPort = listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = daemonWithWorker(ctx, &other, &isolation.IsolationInfo{Platform: "synthetic-test"}, newTestDemoWorker)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "state unavailable") {
			t.Fatalf("shared state was not exclusively locked: %v", err)
		}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := storeCredential([]string{"--config", configPath, "fixture", "github", "repository.read"}, nil); err == nil || !strings.Contains(err.Error(), "stop the daemon") {
		t.Fatal("offline credential modification did not honor runtime lock")
	}
}

func TestCredentialCLIRejectsSecretArgumentWithoutEcho(t *testing.T) {
	const secret = "MOCK_STDIN_FIXTURE_NEVER_REAL"
	err := storeCredential([]string{"fixture", "github", "repository.read", secret}, nil)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("legacy argv secret accepted or echoed")
	}
}

func TestCredentialCLIProvisionsSelectedVaultFromStdin(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("disk vault requires Windows DPAPI")
	}
	cfg, stop := serviceFixture(t)
	stop()
	cfg.Demo.Enabled = false
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	const secret = "MOCK_STDIN_FIXTURE_NEVER_REAL"
	if err := storeCredential([]string{"--config", configPath, "fixture", "github", "repository.read"}, strings.NewReader(secret+"\r\n")); err != nil {
		t.Fatal(err)
	}
	v, err := vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	meta, err := v.GetMetadata("fixture")
	if err != nil || meta.Provider != "github" || !meta.Available {
		t.Fatal("selected vault was not provisioned")
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("provisioning resolved a credential")
	}
}

func TestAgentVaultOfflineRotationAndRevocation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("DPAPI requires Windows")
	}
	cfg, stop := serviceFixture(t)
	stop()
	cfg.Demo.Enabled = false
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--config", path, "fixture", "github", "repository.read"}
	if err := storeCredential(args, strings.NewReader("MOCK_ROTATION_INITIAL_NONFUNCTIONAL")); err != nil {
		t.Fatal(err)
	}
	v, err := vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := v.GetMetadata("fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := storeCredentialMode(args, strings.NewReader("MOCK_ROTATION_REPLACEMENT_NONFUNCTIONAL"), true); err != nil {
		t.Fatal(err)
	}
	v, err = vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := v.GetMetadata("fixture")
	if err != nil || second.Version <= first.Version {
		t.Fatal("rotation did not persist a newer version")
	}
	bad := append([]string(nil), args...)
	bad[len(bad)-1] = "issue.create"
	if err := storeCredentialMode(bad, strings.NewReader("MOCK_SCOPE_SUBSTITUTION_NONFUNCTIONAL"), true); err == nil {
		t.Fatal("rotation expanded scope")
	}
	if err := revokeCredential([]string{"--config", path, "fixture"}); err != nil {
		t.Fatal(err)
	}
	v, err = vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	rows := v.Inventory()
	if len(rows) != 1 || !rows[0].Revoked || rows[0].Version <= second.Version {
		t.Fatal("revocation did not persist")
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("lifecycle command resolved a secret")
	}
}

func TestBrokerModeDoesNotInterceptUnmediatedHTTPClient(t *testing.T) {
	_, stop := serviceFixture(t)
	defer stop()
	// This negative control proves the declared boundary: an unrelated client
	// still reaches its own loopback receiver. It must never imply OS isolation.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer upstream.Close()
	response, err := (&http.Client{Timeout: time.Second}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatal("unmediated network negative control failed")
	}
}
