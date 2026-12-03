package vault

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Authority is installed by authenticated human administration. Empty or
// policy-unbound authority never grants broker use. Resources are exact.
type Authority struct {
	PolicyVersion int       `json:"policy_version,omitempty"`
	CapabilityID  string    `json:"capability_id,omitempty"`
	GrantID       string    `json:"grant_id,omitempty"`
	MaxUses       int       `json:"max_uses,omitempty"`
	Principal     string    `json:"principal"`
	ContextID     string    `json:"context_id"`
	WorkspaceID   string    `json:"workspace_id"`
	Tool          string    `json:"tool"`
	Origin        string    `json:"origin"`
	Resources     []string  `json:"resources"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type CredentialUse struct {
	CapabilityID                                                                       string
	Principal, ContextID, WorkspaceID, Tool, Provider, Action, Origin, Resource, Scope string
	Version                                                                            uint64
	ExecutionID, ArgsDigest                                                            string
	PolicyVersion                                                                      int
	ExpiresAt                                                                          time.Time
}

func (v *Vault) SetAuthority(alias string, grant Authority) error {
	if grant.MaxUses < 0 || grant.MaxUses > 10000 {
		return fmt.Errorf("vault: authority usage limit invalid")
	}
	if grant.PolicyVersion <= 0 || len(grant.CapabilityID) > 256 {
		return fmt.Errorf("vault: policy binding invalid")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("vault: authority nonce unavailable")
	}
	grant.GrantID = "grant_" + hex.EncodeToString(nonce)
	if grant.Principal == "" || grant.ContextID == "" || grant.WorkspaceID == "" || grant.Tool == "" || grant.Origin == "" || len(grant.Resources) == 0 || len(grant.Resources) > 128 || !grant.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("vault: complete unexpired credential authority required")
	}
	if len(grant.Principal) > 256 || len(grant.ContextID) > 128 || len(grant.WorkspaceID) > 256 || len(grant.Tool) > 256 || len(grant.Origin) > 512 {
		return fmt.Errorf("vault: authority metadata exceeds limits")
	}
	for _, resource := range grant.Resources {
		if resource == "" || resource == "*" || len(resource) > 1024 {
			return fmt.Errorf("vault: exact resource required")
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	e := v.entries[alias]
	if e == nil || e.Revoked {
		return fmt.Errorf("vault: credential unavailable")
	}
	copy := *e
	grant.Resources = append([]string(nil), grant.Resources...)
	copy.Authority = &grant
	copy.Version = entryVersion(e) + 1
	if copy.Version == 0 {
		return fmt.Errorf("vault: credential version exhausted")
	}
	v.entries[alias] = &copy
	if !v.memMode {
		if err := v.save(); err != nil {
			v.entries[alias] = e
			return fmt.Errorf("vault: authority persistence failed")
		}
	}
	return nil
}

// GrantTerms returns nonsecret constraints from the same validated version.
// The broker enforces uses in its existing durable reservation transaction.
func (v *Vault) GrantTerms(alias string, use CredentialUse) (string, int, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.validateUseLocked(alias, use); err != nil {
		return "", 0, err
	}
	a := v.entries[alias].Authority
	if a.GrantID == "" {
		return fmt.Sprintf("legacy:%s:%d", alias, use.Version), a.MaxUses, nil
	}
	return a.GrantID, a.MaxUses, nil
}

func (v *Vault) AuthorityDeadline(alias string, version uint64) (time.Time, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	e := v.entries[alias]
	if e == nil || e.Revoked || entryVersion(e) != version || e.Authority == nil || !e.Authority.ExpiresAt.After(time.Now()) {
		return time.Time{}, fmt.Errorf("vault: current authority unavailable")
	}
	return e.Authority.ExpiresAt, nil
}

// RevokeGrant invalidates the selected current grant without deleting its
// encrypted credential. A rotated/replaced grant ID cannot revoke a successor.
func (v *Vault) RevokeGrant(id string) error {
	if id == "" {
		return fmt.Errorf("vault: grant identity required")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for alias, e := range v.entries {
		if e.Revoked || e.Authority == nil || e.Authority.GrantID != id {
			continue
		}
		copy := *e
		copy.Authority = nil
		copy.Version = entryVersion(e) + 1
		if copy.Version == 0 {
			return fmt.Errorf("vault: version exhausted")
		}
		v.entries[alias] = &copy
		if !v.memMode {
			if err := v.save(); err != nil {
				v.entries[alias] = e
				return fmt.Errorf("vault: grant revocation persistence failed")
			}
		}
		return nil
	}
	return fmt.Errorf("vault: current grant not found")
}

func (v *Vault) ResolveForUse(alias string, use CredentialUse) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.validateUseLocked(alias, use); err != nil {
		return "", err
	}
	return v.resolveLocked(alias)
}

// AuthorizeUse checks authority without decrypting or counting a lookup.
func (v *Vault) AuthorizeUse(alias string, use CredentialUse) error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.validateUseLocked(alias, use)
}

// HoldUse defines revocation's dispatch boundary: administrative mutations wait
// for already admitted bounded operations; later admissions see the new version.
// It must be acquired after retrieval, never around a call needing the write lock.
func (v *Vault) HoldUse(alias string, use CredentialUse) (func(), error) {
	v.mu.RLock()
	if err := v.validateUseLocked(alias, use); err != nil {
		v.mu.RUnlock()
		return nil, err
	}
	return v.mu.RUnlock, nil
}
func (v *Vault) validateUseLocked(alias string, use CredentialUse) error {
	if use.Principal == "" || use.ContextID == "" || use.WorkspaceID == "" || use.Tool == "" || use.Provider == "" || use.Action == "" || use.Origin == "" || use.Resource == "" || use.Scope == "" {
		return fmt.Errorf("vault: complete trusted execution identity required")
	}
	digest, err := hex.DecodeString(use.ArgsDigest)
	if err != nil || len(digest) != 32 {
		return fmt.Errorf("vault: canonical operation digest invalid")
	}
	e := v.entries[alias]
	if e == nil || e.Revoked || e.Authority == nil || use.Version == 0 || use.Version != entryVersion(e) || e.Provider != use.Provider || use.ExecutionID == "" || len(use.ArgsDigest) != 64 || use.PolicyVersion <= 0 || !use.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("vault: credential authority denied")
	}
	a := e.Authority
	if a.PolicyVersion <= 0 || a.PolicyVersion != use.PolicyVersion {
		return fmt.Errorf("vault: obsolete grant policy binding")
	}
	if a.CapabilityID != "" && a.CapabilityID != use.CapabilityID {
		return fmt.Errorf("vault: credential capability binding denied")
	}
	if a.Principal != use.Principal || a.ContextID != use.ContextID || a.WorkspaceID != use.WorkspaceID || a.Tool != use.Tool || a.Origin != use.Origin || !a.ExpiresAt.After(time.Now()) || use.ExpiresAt.After(a.ExpiresAt) {
		return fmt.Errorf("vault: credential authority mismatch or expired")
	}
	found := false
	for _, r := range a.Resources {
		if r == use.Resource {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("vault: credential resource denied")
	}
	if use.Scope != use.Action || !scopeAllows(e.Scope, use.Scope) {
		return fmt.Errorf("vault: credential scope denied")
	}
	return nil
}

func scopeAllows(scope, action string) bool {
	// Action names, including '*', are explicit existing vault semantics.
	for _, s := range strings.FieldsFunc(scope, func(r rune) bool { return r == ',' || r == ' ' }) {
		if s == action || s == "*" {
			return true
		}
	}
	return false
}
