package broker_test

import (
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/vault"
)

func TestCredentialAuthorityRejectsSubstitutionBeforeLookup(t *testing.T) {
	for _, change := range []string{"workspace", "tool", "origin", "resource", "grant-principal", "grant-context", "grant-expiry", "unbound-credential"} {
		t.Run(change, func(t *testing.T) {
			h := setup(t, true)
			if change == "grant-expiry" {
				if err := h.v.SetAuthority(h.req.CredentialAlias, vault.Authority{PolicyVersion: 1, Principal: h.ac.Principal.ID, ContextID: h.ac.ID, WorkspaceID: h.ac.WorkspaceID, Tool: h.req.Tool, Origin: "mock://fixture", Resources: []string{h.req.Resource}, ExpiresAt: time.Now().Add(10 * time.Millisecond)}); err != nil {
					t.Fatal(err)
				}
			}
			h.req.ChallengeID = h.approve(t)
			switch change {
			case "workspace":
				h.req.WorkspaceID = "different-workspace"
			case "tool":
				h.req.Tool = "another-tool"
			case "origin":
				h.p.origin = "mock://another-origin"
			case "resource":
				h.req.Resource = "demo/another-resource"
			case "grant-principal", "grant-context":
				grant := vault.Authority{PolicyVersion: 1, Principal: h.ac.Principal.ID, ContextID: h.ac.ID, WorkspaceID: h.ac.WorkspaceID, Tool: h.req.Tool, Origin: "mock://fixture", Resources: []string{h.req.Resource}, ExpiresAt: time.Now().Add(time.Hour)}
				if change == "grant-principal" {
					grant.Principal = "other"
				} else {
					grant.ContextID = "other"
				}
				if err := h.v.SetAuthority(h.req.CredentialAlias, grant); err != nil {
					t.Fatal(err)
				}
			case "grant-expiry":
				time.Sleep(20 * time.Millisecond)
			case "unbound-credential":
				if err := h.v.Remove(h.req.CredentialAlias); err != nil {
					t.Fatal(err)
				}
				if err := h.v.Set(h.req.CredentialAlias, h.req.Provider, h.req.Action, mockCredential); err != nil {
					t.Fatal(err)
				}
			}
			h.assertBlocked(t, h.ctx, &h.req)
		})
	}
}

func TestBrokerRejectsUnsupportedOrRestrictedDescriptorBeforeLookup(t *testing.T) {
	for _, origin := range []string{"http://api.github.com", "https://127.0.0.1", "https://api.github.com:8443", "https://api.github.com@localhost"} {
		t.Run(origin, func(t *testing.T) {
			h := setup(t, false)
			h.p.origin = origin
			h.assertBlocked(t, h.ctx, &h.req)
		})
	}
}
