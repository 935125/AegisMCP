package vault

import (
	"fmt"
	"strings"
	"time"
)

// Authority is installed by authenticated human administration. Empty or legacy
// authority never grants broker use. Resources are exact, not wildcard patterns.
type Authority struct {
	Principal   string    `json:"principal"`
	ContextID   string    `json:"context_id"`
	WorkspaceID string    `json:"workspace_id"`
	Tool        string    `json:"tool"`
	Origin      string    `json:"origin"`
	Resources   []string  `json:"resources"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type CredentialUse struct {
	Principal, ContextID, WorkspaceID, Tool, Provider, Action, Origin, Resource, Scope string
	Version                                                                            uint64
	ExecutionID, ArgsDigest                                                            string
	PolicyVersion                                                                      int
	ExpiresAt                                                                          time.Time
}

func (v *Vault) SetAuthority(alias string, grant Authority) error {
	if grant.Principal == "" || grant.ContextID == "" || grant.WorkspaceID == "" || grant.Tool == "" || grant.Origin == "" || len(grant.Resources) == 0 || len(grant.Resources) > 128 || !grant.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("vault: complete unexpired credential authority required")
	}
	for _, resource := range grant.Resources {
		if resource == "" || resource == "*" {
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
	e := v.entries[alias]
	if e == nil || e.Revoked || e.Authority == nil || use.Version == 0 || use.Version != entryVersion(e) || e.Provider != use.Provider || use.ExecutionID == "" || len(use.ArgsDigest) != 64 || use.PolicyVersion <= 0 || !use.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("vault: credential authority denied")
	}
	a := e.Authority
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
