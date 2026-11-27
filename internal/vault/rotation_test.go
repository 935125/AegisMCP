package vault_test

import (
	"testing"

	"github.com/intern_ali/aegismcp/internal/vault"
)

func TestBrokerManagerRotationAndScope(t *testing.T) {
	v := vault.NewMemoryVault()
	_ = v.Set("github", "github", "api.github.com", "ghp_initial_mock_token_fixture_1234567890")

	bm := vault.NewBrokerManager(v)

	// 1. Valid resolution matching scope
	sec, err := bm.ResolveOpaqueHandle("aegis_vault_github", "api.github.com", "developer", "aegis_publish_issue")
	if err != nil {
		t.Fatalf("ResolveOpaqueHandle failed: %v", err)
	}
	if sec != "ghp_initial_mock_token_fixture_1234567890" {
		t.Errorf("secret mismatch: got %q", sec)
	}

	// 2. Scope mismatch rejected
	_, err = bm.ResolveOpaqueHandle("aegis_vault_github", "malicious-destination.com", "developer", "aegis_publish_issue")
	if err == nil {
		t.Fatal("SECURITY FAILURE: credential injected into out-of-scope destination")
	}

	// 3. Rotation
	newSecret := "ghp_rotated_mock_token_fixture_0987654321"
	if err := bm.Rotate("github", newSecret); err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	secRotated, _ := bm.ResolveOpaqueHandle("aegis_vault_github", "api.github.com", "developer", "aegis_publish_issue")
	if secRotated != newSecret {
		t.Errorf("rotated secret mismatch: got %q, want %q", secRotated, newSecret)
	}

	// 4. Revocation
	if err := bm.Revoke("github", "Token suspected compromised"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	_, err = bm.ResolveOpaqueHandle("aegis_vault_github", "api.github.com", "developer", "aegis_publish_issue")
	if err == nil {
		t.Fatal("SECURITY FAILURE: revoked credential was resolved")
	}

	// 5. Usage history verified
	history := bm.UsageHistory()
	if len(history) < 3 {
		t.Errorf("expected at least 3 usage events in history, got %d", len(history))
	}
}
