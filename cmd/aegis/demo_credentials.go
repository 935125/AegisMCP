package main

import (
	"fmt"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/vault"
)

const syntheticCredentialScope = "document.read,issue.create,document.publish"

func initializeSyntheticCredential(v *vault.Vault) error {
	for _, m := range v.Inventory() {
		if m.Alias != "mockapi-demo" || m.Provider != "mockapi" {
			return fmt.Errorf("synthetic persistence requires a dedicated mock-only vault; existing credentials were not modified")
		}
	}
	for _, m := range v.Inventory() {
		if m.Alias == "mockapi-demo" {
			if m.Provider != "mockapi" || m.Scope != syntheticCredentialScope {
				return fmt.Errorf("synthetic credential metadata mismatch; refusing replacement")
			}
			return nil // Includes revocation tombstones: never resurrect them.
		}
	}
	return v.Set("mockapi-demo", "mockapi", syntheticCredentialScope, "mock-token-not-real-do-not-use")
}

func initializeSyntheticAuthority(v *vault.Vault, ac *identity.AuthorizationContext, persisted bool, policyVersion int) error {
	for _, m := range v.Inventory() {
		if m.Alias == "mockapi-demo" {
			if m.Revoked || (persisted && m.Version > 1) {
				return nil
			}
			return v.SetAuthority("mockapi-demo", vault.Authority{PolicyVersion: policyVersion, Principal: ac.Principal.ID, ContextID: ac.ID, WorkspaceID: ac.WorkspaceID, Tool: "aegis_publish_issue", Origin: "mock://mockapi", Resources: []string{"demo/repo", "demo/public-issues"}, ExpiresAt: ac.ExpiresAt})
		}
	}
	return fmt.Errorf("synthetic credential unavailable")
}
