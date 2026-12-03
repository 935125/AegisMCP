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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/dpapi"
	"github.com/intern_ali/aegismcp/internal/localipc"
	"github.com/intern_ali/aegismcp/internal/scanner"
)

// CredentialMetadata describes a stored credential without exposing its value.
type CredentialMetadata struct {
	GrantPolicyVersion int        `json:"grant_policy_version,omitempty"`
	CapabilityID       string     `json:"capability_id,omitempty"`
	Principal          string     `json:"principal,omitempty"`
	Tool               string     `json:"tool,omitempty"`
	GrantID            string     `json:"grant_id,omitempty"`
	MaxUses            int        `json:"max_uses"`
	Alias              string     `json:"alias"`
	Provider           string     `json:"provider"`
	Scope              string     `json:"scope"`
	CreatedAt          time.Time  `json:"created_at"`
	LastUsedAt         *time.Time `json:"last_used_at,omitempty"`
	RotationStatus     string     `json:"rotation_status"`
	Available          bool       `json:"available"`
	Version            uint64     `json:"version"`
	WorkspaceID        string     `json:"workspace_id,omitempty"`
	Origin             string     `json:"origin,omitempty"`
	AuthorityExpiresAt *time.Time `json:"authority_expires_at,omitempty"`
	Revoked            bool       `json:"revoked"`
	Resources          []string   `json:"resources,omitempty"`
}

// Inventory includes local revocation tombstones for authenticated human
// administration. It never resolves or returns credential material.
func (v *Vault) Inventory() []CredentialMetadata {
	v.mu.RLock()
	defer v.mu.RUnlock()
	result := make([]CredentialMetadata, 0, len(v.entries))
	for _, e := range v.entries {
		m := CredentialMetadata{Alias: e.Alias, Provider: e.Provider, Scope: e.Scope, CreatedAt: e.CreatedAt, Version: entryVersion(e), Revoked: e.Revoked, Available: !e.Revoked, RotationStatus: "not recorded"}
		if e.LastUsedAt != nil {
			at := *e.LastUsedAt
			m.LastUsedAt = &at
		}
		if e.Authority != nil {
			a := e.Authority
			m.GrantPolicyVersion = a.PolicyVersion
			m.CapabilityID = a.CapabilityID
			m.Principal = a.Principal
			m.Tool = a.Tool
			m.GrantID = a.GrantID
			m.MaxUses = a.MaxUses
			m.WorkspaceID = a.WorkspaceID
			m.Origin = a.Origin
			m.Resources = append([]string(nil), a.Resources...)
			expiry := a.ExpiresAt
			m.AuthorityExpiresAt = &expiry
		}
		result = append(result, m)
	}
	return result
}

// entry is the internal encrypted storage record.
type entry struct {
	Alias        string     `json:"alias"`
	Provider     string     `json:"provider"`
	Scope        string     `json:"scope"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	EncryptedB64 string     `json:"encrypted_b64"` // DPAPI-encrypted base64 value
	Version      uint64     `json:"version"`
	Revoked      bool       `json:"revoked,omitempty"`
	Authority    *Authority `json:"authority,omitempty"`
}

// Vault manages credential storage and retrieval.
type Vault struct {
	mu          sync.RWMutex
	entries     map[string]*entry // keyed by alias
	dataDir     string
	memMode     bool              // true in test mode (no DPAPI, no disk)
	memSecrets  map[string]string // alias -> plaintext (test only)
	resolutions uint64            // successful resolutions; contains no secret material
	registry    *scanner.Registry
}

func (v *Vault) StorageMode() string {
	if v == nil {
		return "unavailable"
	}
	if v.memMode {
		return "synthetic-memory"
	}
	return "DPAPI"
}

// NewVault creates a disk-backed, DPAPI-encrypted vault in the given data directory.
func NewVault(dataDir string) (*Vault, error) {
	// Existing credential state must already be private. Hardening an exposed
	// index cannot establish that its authority metadata was never modified.
	_, statErr := os.Lstat(filepath.Join(dataDir, "vault.json"))
	var permissionErr error
	if statErr == nil {
		permissionErr = localipc.CheckPrivateDir(dataDir)
	} else if os.IsNotExist(statErr) {
		permissionErr = localipc.EnsurePrivateDir(dataDir)
	} else {
		return nil, fmt.Errorf("vault: state unavailable")
	}
	if permissionErr != nil {
		return nil, fmt.Errorf("vault: private credential state required: %w", permissionErr)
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

// AttachRegistry performs trusted startup initialization before accepting agent
// requests. It enrolls decrypted secrets in the in-process DLP matcher, never in
// telemetry or process environments. This is distinct from execution retrieval.
func (v *Vault) AttachRegistry(registry *scanner.Registry) error {
	if registry == nil {
		return fmt.Errorf("vault: DLP registry unavailable")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for alias, e := range v.entries {
		if e.Revoked {
			continue
		}
		value := ""
		if v.memMode {
			value = v.memSecrets[alias]
		} else {
			plain, err := dpapi.Decrypt(e.EncryptedB64)
			if err != nil {
				return fmt.Errorf("vault: startup DLP enrollment decryption failed")
			}
			value = string(plain)
		}
		if len(value) == 0 || len(value) > 64<<10 {
			return fmt.Errorf("vault: invalid startup credential value")
		}
		if e.Provider == "canary" {
			if err := registry.RegisterCanary(value); err != nil {
				return fmt.Errorf("vault: startup canary DLP enrollment failed: %w", err)
			}
		} else {
			if err := registry.Register(value); err != nil {
				return fmt.Errorf("vault: startup DLP enrollment failed: %w", err)
			}
		}
	}
	v.registry = registry
	return nil
}

// RegisterCanary generates a synthetic high-entropy canary secret in the vault
// and immediately enrolls it into the DLP registry if attached.
func (v *Vault) RegisterCanary(alias string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("vault: canary random generation failed: %w", err)
	}
	canaryValue := "aegis_canary_" + hex.EncodeToString(raw)

	if alias == "" {
		alias = "canary_" + hex.EncodeToString(raw[:8])
	}
	if !safeName(alias) {
		return "", fmt.Errorf("vault: invalid canary alias %q", alias)
	}

	now := time.Now().UTC()
	if v.memMode {
		v.memSecrets[alias] = canaryValue
		v.entries[alias] = &entry{
			Alias:     alias,
			Provider:  "canary",
			Scope:     "audit.canary",
			CreatedAt: now,
		}
	} else {
		enc, err := dpapi.Encrypt([]byte(canaryValue))
		if err != nil {
			return "", fmt.Errorf("vault: canary encryption failed: %w", err)
		}
		v.entries[alias] = &entry{
			Alias:        alias,
			Provider:     "canary",
			Scope:        "audit.canary",
			CreatedAt:    now,
			EncryptedB64: enc,
		}
		if err := v.save(); err != nil {
			delete(v.entries, alias)
			return "", err
		}
	}

	if v.registry != nil {
		if err := v.registry.RegisterCanary(canaryValue); err != nil {
			return "", fmt.Errorf("vault: failed to enroll canary into DLP registry: %w", err)
		}
	}

	return canaryValue, nil
}

// Canaries returns the list of active canary aliases.
func (v *Vault) Canaries() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()

	var list []string
	for alias, e := range v.entries {
		if e.Provider == "canary" {
			list = append(list, alias)
		}
	}
	return list
}

// Set stores a credential securely.
// On Windows production paths, the value is DPAPI-encrypted before writing to disk.
// On test/memory paths, it is stored in memory only.
// secretValue is intentionally not logged or returned.
func (v *Vault) Set(alias, provider, scope, secretValue string) error {
	if !safeName(alias) || !safeName(provider) || len(scope) > 4096 || len(secretValue) == 0 || len(secretValue) > 64<<10 {
		return fmt.Errorf("vault: invalid or unbounded credential configuration")
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	version := uint64(1)
	var authority *Authority
	if old := v.entries[alias]; old != nil {
		version = entryVersion(old) + 1
		if old.Provider == provider && old.Scope == scope && !old.Revoked {
			authority = old.Authority
		}
		if version == 0 {
			return fmt.Errorf("vault: credential version exhausted")
		}
	}
	// Enroll before commit so an enrollment failure cannot install an unscanned
	// credential. Failed persistence may retain an extra DLP match conservatively.
	if v.registry != nil {
		if err := v.registry.Register(secretValue); err != nil {
			return fmt.Errorf("vault: DLP enrollment failed")
		}
	}

	if v.memMode {
		v.entries[alias] = &entry{
			Alias:     alias,
			Provider:  provider,
			Scope:     scope,
			CreatedAt: now,
			Version:   version,
			Authority: authority,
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
		Version:      version,
		Authority:    authority,
	}
	old, exists := v.entries[alias]
	v.entries[alias] = e
	if err := v.save(); err != nil {
		if exists {
			v.entries[alias] = old
		} else {
			delete(v.entries, alias)
		}
		return err
	}
	return nil
}

// Legacy retrieval APIs cannot express complete operation authority. Keep their
// signatures for source compatibility, but fail closed without touching storage.
// Trusted execution must use ResolveForUse after broker reservation and intent.
func (v *Vault) ResolveSecret(alias string) (string, error) {
	return "", fmt.Errorf("BROKER_AUTHORITY_REQUIRED: complete operation authority required")
}
func (v *Vault) ResolveAuthorized(alias, provider, action string) (string, error) {
	return "", fmt.Errorf("BROKER_AUTHORITY_REQUIRED: complete operation authority required")
}
func (v *Vault) ResolveAuthorizedVersion(alias, provider, action string, version uint64) (string, error) {
	return "", fmt.Errorf("BROKER_AUTHORITY_REQUIRED: complete operation authority required")
}

// ResolutionCount exposes only a count for security side-effect verification.
func (v *Vault) ResolutionCount() uint64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.resolutions
}

func (v *Vault) resolveLocked(alias string) (string, error) {

	e, ok := v.entries[alias]
	if !ok || e.Revoked {
		return "", fmt.Errorf("vault: alias %q not found", alias)
	}

	if v.memMode {
		secret, ok := v.memSecrets[alias]
		if !ok {
			return "", fmt.Errorf("vault: alias %q has no secret in memory vault", alias)
		}
		now := time.Now()
		e.LastUsedAt = &now
		v.resolutions++
		return secret, nil
	}

	// DPAPI decrypt.
	plaintext, err := dpapi.Decrypt(e.EncryptedB64)
	if err != nil {
		return "", fmt.Errorf("vault: DPAPI decrypt failed for alias %q: %w", alias, err)
	}
	defer clear(plaintext)
	now := time.Now()
	previous := e.LastUsedAt
	e.LastUsedAt = &now
	if err := v.save(); err != nil {
		e.LastUsedAt = previous
		return "", fmt.Errorf("vault: credential usage persistence unavailable")
	}
	v.resolutions++
	return string(plaintext), nil
}

// Metadata returns credential metadata (never secret values) for display.
func (v *Vault) Metadata() []CredentialMetadata {
	v.mu.RLock()
	defer v.mu.RUnlock()
	result := make([]CredentialMetadata, 0, len(v.entries))
	for _, e := range v.entries {
		if e.Revoked {
			continue
		}
		var used *time.Time
		if e.LastUsedAt != nil {
			at := *e.LastUsedAt
			used = &at
		}
		result = append(result, CredentialMetadata{
			Alias:          e.Alias,
			Provider:       e.Provider,
			Scope:          e.Scope,
			CreatedAt:      e.CreatedAt,
			LastUsedAt:     used,
			RotationStatus: "unknown",
			Available:      true,
			Version:        entryVersion(e),
		})
	}
	return result
}

func entryVersion(e *entry) uint64 {
	if e.Version == 0 {
		return 1
	}
	return e.Version
}

// GetMetadata retrieves metadata for a specific credential alias.
func (v *Vault) GetMetadata(alias string) (*CredentialMetadata, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	e, ok := v.entries[alias]
	if !ok || e.Revoked {
		return nil, fmt.Errorf("vault: alias %q not found", alias)
	}
	var used *time.Time
	if e.LastUsedAt != nil {
		at := *e.LastUsedAt
		used = &at
	}
	return &CredentialMetadata{
		Alias:          e.Alias,
		Provider:       e.Provider,
		Scope:          e.Scope,
		CreatedAt:      e.CreatedAt,
		LastUsedAt:     used,
		RotationStatus: "current",
		Available:      true,
		Version:        entryVersion(e),
	}, nil
}

// Remove deletes a credential by alias.
func (v *Vault) Remove(alias string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.entries[alias]; !ok {
		return fmt.Errorf("vault: alias %q not found", alias)
	}
	old := v.entries[alias]
	if old.Revoked {
		return fmt.Errorf("vault: alias already revoked")
	}
	copy := *old
	copy.Revoked = true
	copy.EncryptedB64 = ""
	copy.Version = entryVersion(old) + 1
	if copy.Version == 0 {
		return fmt.Errorf("vault: credential version exhausted")
	}
	v.entries[alias] = &copy
	if v.memMode {
		delete(v.memSecrets, alias)
		return nil
	}
	if err := v.save(); err != nil {
		v.entries[alias] = old
		return err
	}
	return nil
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
	if len(data) > 8<<20 {
		return fmt.Errorf("vault: credential index capacity exceeded")
	}
	file, err := os.CreateTemp(v.dataDir, ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("vault: private temporary file unavailable")
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("vault: write temp: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("vault: persistence sync failed")
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("vault: persistence close failed")
	}
	return os.Rename(tmp, v.vaultFilePath())
}

// load reads existing vault entries from disk.
func (v *Vault) load() error {
	file, err := localipc.OpenPrivateFile(v.vaultFilePath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vault: read: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (8<<20)+1))
	if err != nil || len(data) > 8<<20 {
		return fmt.Errorf("vault: credential index exceeds limit or cannot be read")
	}
	var entries []*entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("vault: parse: %w", err)
	}
	if len(entries) > 1024 {
		return fmt.Errorf("vault: credential index capacity exceeded")
	}
	for _, e := range entries {
		if e != nil && e.Authority != nil {
			a := e.Authority
			if a.MaxUses < 0 || a.MaxUses > 10000 || len(a.GrantID) > 64 || (a.MaxUses > 0 && a.GrantID == "") || a.PolicyVersion < 0 || len(a.CapabilityID) > 256 {
				return fmt.Errorf("vault: invalid persisted grant constraints")
			}
		}
		if e == nil || !safeName(e.Alias) || !safeName(e.Provider) || (!e.Revoked && e.EncryptedB64 == "") || len(e.EncryptedB64) > 128<<10 || len(e.Scope) > 4096 {
			return fmt.Errorf("vault: invalid credential index entry")
		}
		if _, duplicate := v.entries[e.Alias]; duplicate {
			return fmt.Errorf("vault: duplicate credential alias")
		}
		v.entries[e.Alias] = e
	}
	return nil
}

func safeName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return value != "." && value != ".."
}
