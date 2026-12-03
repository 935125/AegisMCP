// Package vault implements credential storage, rotation, revocation, and usage tracking for AegisMCP 4.0.
package vault

import (
	"fmt"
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
	if err := bm.vault.Remove(alias); err != nil {
		return fmt.Errorf("vault: durable revocation failed: %w", err)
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

// ResolveOpaqueHandle is retained only to refuse the legacy credential path.
// Caller-supplied principal/tool/host strings cannot establish broker authority.
// Use broker.Execute for independently verified operation-bound execution.
func (bm *BrokerManager) ResolveOpaqueHandle(handle, targetHost, principal, tool string) (string, error) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.recordUsage(UsageEvent{Timestamp: time.Now().UTC(), Success: false, Reason: "BROKER_AUTHORITY_REQUIRED"})
	return "", fmt.Errorf("BROKER_AUTHORITY_REQUIRED: legacy opaque-handle resolution is unsupported")
}
func (bm *BrokerManager) recordUsage(ev UsageEvent) {
	if len(bm.usageHistory) >= 1024 {
		copy(bm.usageHistory, bm.usageHistory[1:])
		bm.usageHistory = bm.usageHistory[:1023]
	}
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
