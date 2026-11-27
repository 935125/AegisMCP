// Package vault implements the AegisMCP credential vault.
//
// On Windows, production credentials are protected using the Data Protection
// API (DPAPI) scoped to the current user. An in-memory vault is used for
// automated tests to ensure no real credentials are required.
//
// SECURITY: Secret values are NEVER logged, returned via MCP tools, or
// injected into worker environment variables. Only metadata is exposed.
package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/dpapi"
)

// CredentialMetadata describes a stored credential without exposing its value.
type CredentialMetadata struct {
	Alias          string    `json:"alias"`
	Provider       string    `json:"provider"`
	Scope          string    `json:"scope"`
	CreatedAt      time.Time `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	RotationStatus string    `json:"rotation_status"`
	Available      bool      `json:"available"`
}

// entry is the internal encrypted storage record.
type entry struct {
	Alias        string    `json:"alias"`
	Provider     string    `json:"provider"`
	Scope        string    `json:"scope"`
	CreatedAt    time.Time `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	EncryptedB64 string    `json:"encrypted_b64"` // DPAPI-encrypted base64 value
}

// Vault manages credential storage and retrieval.
type Vault struct {
	mu      sync.RWMutex
	entries map[string]*entry // keyed by alias
	dataDir string
	memMode bool // true in test mode (no DPAPI, no disk)
	memSecrets map[string]string // alias -> plaintext (test only)
}

// NewVault creates a disk-backed, DPAPI-encrypted vault in the given data directory.
func NewVault(dataDir string) (*Vault, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("vault: create data dir: %w", err)
	}
	v := &Vault{
		entries: make(map[string]*entry),
		dataDir: dataDir,
	}
	if err := v.load(); err != nil {
		return nil, err
	}
	return v, nil
}

// NewMemoryVault creates a fully in-memory vault for deterministic tests.
// NEVER use in production — values are not encrypted at rest.
func NewMemoryVault() *Vault {
	return &Vault{
		entries:    make(map[string]*entry),
		memMode:    true,
		memSecrets: make(map[string]string),
	}
}

// Set stores a credential securely.
// On Windows production paths, the value is DPAPI-encrypted before writing to disk.
// On test/memory paths, it is stored in memory only.
// secretValue is intentionally not logged or returned.
func (v *Vault) Set(alias, provider, scope, secretValue string) error {
	if alias == "" || provider == "" {
		return fmt.Errorf("vault: alias and provider are required")
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()

	if v.memMode {
		v.entries[alias] = &entry{
			Alias:     alias,
			Provider:  provider,
			Scope:     scope,
			CreatedAt: now,
		}
		v.memSecrets[alias] = secretValue
		return nil
	}

	// DPAPI encrypt the secret value.
	encrypted, err := dpapi.Encrypt([]byte(secretValue))
	if err != nil {
		return fmt.Errorf("vault: DPAPI encrypt failed for alias %q: %w", alias, err)
	}

	e := &entry{
		Alias:        alias,
		Provider:     provider,
		Scope:        scope,
		CreatedAt:    now,
		EncryptedB64: encrypted,
	}
	v.entries[alias] = e
	return v.save()
}

// ResolveSecret retrieves the plaintext secret value for the given alias.
// This method must only be called by the Trusted Broker after independent
// authorization re-verification. It MUST NOT be accessible via any MCP tool.
func (v *Vault) ResolveSecret(alias string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	e, ok := v.entries[alias]
	if !ok {
		return "", fmt.Errorf("vault: alias %q not found", alias)
	}

	if v.memMode {
		secret, ok := v.memSecrets[alias]
		if !ok {
			return "", fmt.Errorf("vault: alias %q has no secret in memory vault", alias)
		}
		now := time.Now()
		e.LastUsedAt = &now
		return secret, nil
	}

	// DPAPI decrypt.
	plaintext, err := dpapi.Decrypt(e.EncryptedB64)
	if err != nil {
		return "", fmt.Errorf("vault: DPAPI decrypt failed for alias %q: %w", alias, err)
	}
	now := time.Now()
	e.LastUsedAt = &now
	_ = v.save()
	return string(plaintext), nil
}

// Metadata returns credential metadata (never secret values) for display.
func (v *Vault) Metadata() []CredentialMetadata {
	v.mu.RLock()
	defer v.mu.RUnlock()
	result := make([]CredentialMetadata, 0, len(v.entries))
	for _, e := range v.entries {
		result = append(result, CredentialMetadata{
			Alias:          e.Alias,
			Provider:       e.Provider,
			Scope:          e.Scope,
			CreatedAt:      e.CreatedAt,
			LastUsedAt:     e.LastUsedAt,
			RotationStatus: "unknown",
			Available:      true,
		})
	}
	return result
}

// Remove deletes a credential by alias.
func (v *Vault) Remove(alias string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.entries[alias]; !ok {
		return fmt.Errorf("vault: alias %q not found", alias)
	}
	delete(v.entries, alias)
	if v.memMode {
		delete(v.memSecrets, alias)
		return nil
	}
	return v.save()
}

// vaultFilePath returns the path of the encrypted vault index file.
func (v *Vault) vaultFilePath() string {
	return filepath.Join(v.dataDir, "vault.json")
}

// save persists the entry index (without plaintext secrets) to disk.
// Called under lock.
func (v *Vault) save() error {
	entries := make([]*entry, 0, len(v.entries))
	for _, e := range v.entries {
		entries = append(entries, e)
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("vault: marshal: %w", err)
	}
	tmp := v.vaultFilePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("vault: write temp: %w", err)
	}
	return os.Rename(tmp, v.vaultFilePath())
}

// load reads existing vault entries from disk.
func (v *Vault) load() error {
	data, err := os.ReadFile(v.vaultFilePath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vault: read: %w", err)
	}
	var entries []*entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("vault: parse: %w", err)
	}
	for _, e := range entries {
		v.entries[e.Alias] = e
	}
	return nil
}
