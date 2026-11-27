// Package vault implements credential storage, rotation, revocation, and usage tracking for AegisMCP 4.0.
package vault

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// UsageEvent records an auditable credential injection event.
type UsageEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Alias      string    `json:"alias"`
	Principal  string    `json:"principal"`
	TargetHost string    `json:"target_host"`
	Tool       string    `json:"tool"`
	Success    bool      `json:"success"`
	Reason     string    `json:"reason,omitempty"`
}

// BrokerManager extends the credential vault with rotation, revocation, and scoped injection.
type BrokerManager struct {
	mu           sync.RWMutex
	vault        *Vault
	revocations  map[string]string // alias -> reason
	usageHistory []UsageEvent
}

// NewBrokerManager creates a BrokerManager wrapping a Vault.
func NewBrokerManager(v *Vault) *BrokerManager {
	return &BrokerManager{
		vault:        v,
		revocations:  make(map[string]string),
		usageHistory: make([]UsageEvent, 0),
	}
}

// Rotate updates a credential secret in the vault, setting its rotation status.
func (bm *BrokerManager) Rotate(alias, newSecret string) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	if _, revoked := bm.revocations[alias]; revoked {
		return fmt.Errorf("CREDENTIAL_REVOKED: cannot rotate revoked credential %q", alias)
	}

	meta, err := bm.vault.GetMetadata(alias)
	if err != nil {
		return err
	}

	// Update secret in vault
	if err := bm.vault.Set(alias, meta.Provider, meta.Scope, newSecret); err != nil {
		return fmt.Errorf("vault: rotate secret: %w", err)
	}

	return nil
}

// Revoke permanently revokes a credential alias.
func (bm *BrokerManager) Revoke(alias, reason string) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	if reason == "" {
		reason = "Administrative credential revocation"
	}
	bm.revocations[alias] = reason
	return nil
}

// IsRevoked checks if a credential alias has been revoked.
func (bm *BrokerManager) IsRevoked(alias string) (bool, string) {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	reason, ok := bm.revocations[alias]
	return ok, reason
}

// ResolveOpaqueHandle resolves an opaque reference (e.g. "aegis_vault_github") for an authorized target host.
func (bm *BrokerManager) ResolveOpaqueHandle(handle, targetHost, principal, tool string) (string, error) {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	alias := strings.TrimPrefix(handle, "aegis_vault_")
	now := time.Now().UTC()

	// 1. Check revocation
	if reason, revoked := bm.revocations[alias]; revoked {
		bm.recordUsage(UsageEvent{
			Timestamp:  now,
			Alias:      alias,
			Principal:  principal,
			TargetHost: targetHost,
			Tool:       tool,
			Success:    false,
			Reason:     "CREDENTIAL_REVOKED: " + reason,
		})
		return "", fmt.Errorf("CREDENTIAL_REVOKED: credential %q has been revoked (%s)", alias, reason)
	}

	// 2. Metadata and scope check
	meta, err := bm.vault.GetMetadata(alias)
	if err != nil {
		bm.recordUsage(UsageEvent{
			Timestamp:  now,
			Alias:      alias,
			Principal:  principal,
			TargetHost: targetHost,
			Tool:       tool,
			Success:    false,
			Reason:     "CREDENTIAL_NOT_FOUND",
		})
		return "", fmt.Errorf("CREDENTIAL_NOT_FOUND: %w", err)
	}

	// 3. Destination host vs scope check
	if meta.Scope != "*" && meta.Scope != targetHost && !strings.HasSuffix(targetHost, "."+meta.Scope) {
		bm.recordUsage(UsageEvent{
			Timestamp:  now,
			Alias:      alias,
			Principal:  principal,
			TargetHost: targetHost,
			Tool:       tool,
			Success:    false,
			Reason:     "CREDENTIAL_SCOPE_MISMATCH",
		})
		return "", fmt.Errorf("CREDENTIAL_SCOPE_MISMATCH: credential %q is scoped to %q, cannot inject into %q", alias, meta.Scope, targetHost)
	}

	// 4. Retrieve secret safely
	secret, err := bm.vault.ResolveSecret(alias)
	if err != nil {
		return "", fmt.Errorf("vault: retrieve secret: %w", err)
	}

	bm.recordUsage(UsageEvent{
		Timestamp:  now,
		Alias:      alias,
		Principal:  principal,
		TargetHost: targetHost,
		Tool:       tool,
		Success:    true,
	})

	return secret, nil
}

func (bm *BrokerManager) recordUsage(ev UsageEvent) {
	bm.usageHistory = append(bm.usageHistory, ev)
}

// UsageHistory returns a copy of the credential usage log.
func (bm *BrokerManager) UsageHistory() []UsageEvent {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	out := make([]UsageEvent, len(bm.usageHistory))
	copy(out, bm.usageHistory)
	return out
}
