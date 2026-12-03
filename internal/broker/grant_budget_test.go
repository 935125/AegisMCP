package broker_test

import (
	"context"
	"encoding/json"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/vault"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAgentVaultGrantPolicyAndCapabilityBindingBeforeEffects(t *testing.T) {
	for _, mismatch := range []string{"policy", "capability"} {
		t.Run(mismatch, func(t *testing.T) {
			h := setup(t, false)
			grant := vault.Authority{PolicyVersion: 1, CapabilityID: "fixture-write", Principal: h.ac.Principal.ID, ContextID: h.ac.ID, WorkspaceID: h.ac.WorkspaceID, Tool: h.req.Tool, Origin: "mock://fixture", Resources: []string{h.req.Resource}, ExpiresAt: time.Now().Add(time.Hour), MaxUses: 1}
			if mismatch == "capability" {
				grant.CapabilityID = "other-capability"
			}
			if err := h.v.SetAuthority(h.req.CredentialAlias, grant); err != nil {
				t.Fatal(err)
			}
			if mismatch == "policy" {
				if err := h.pol.Reload(&policy.PolicyFile{Version: 2, Default: "deny", Capabilities: []policy.Capability{{ID: "fixture-write", Principal: "developer", Provider: "fixture", Actions: []string{"issue.create"}, Resources: []string{"demo/*"}}}, FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}}); err != nil {
					t.Fatal(err)
				}
			}
			h.assertBlocked(t, h.ctx, &h.req)
			grant.PolicyVersion = h.pol.ActiveSnapshot().Version
			grant.CapabilityID = "fixture-write"
			if err := h.v.SetAuthority(h.req.CredentialAlias, grant); err != nil {
				t.Fatal(err)
			}
			if _, err := h.b.Execute(h.ctx, &h.req); err != nil {
				t.Fatal("human renewal did not restore current authorized operation:", err)
			}
			if h.v.ResolutionCount() != 1 || h.p.calls.Load() != 1 {
				t.Fatal("unexpected protected effects after renewal")
			}
		})
	}
}

type leaseObservedProvider struct {
	*fixtureProvider
	entered chan struct{}
	release chan struct{}
}

type deadlineObservedProvider struct {
	*fixtureProvider
	deadline time.Time
}

func (p *deadlineObservedProvider) Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	p.deadline, _ = ctx.Deadline()
	return p.fixtureProvider.Execute(ctx, action, resource, args, credential)
}

func TestAgentVaultProviderContextCannotOutliveGrant(t *testing.T) {
	h := setup(t, false)
	installLimitedGrant(t, h, 1, 2*time.Second)
	p := &deadlineObservedProvider{fixtureProvider: h.p}
	h.b.RegisterProvider(p)
	expires := h.v.Inventory()[0].AuthorityExpiresAt
	if expires == nil {
		t.Fatal("missing authority expiry")
	}
	if _, err := h.b.Execute(h.ctx, &h.req); err != nil {
		t.Fatal(err)
	}
	if p.deadline.IsZero() || p.deadline.After(*expires) {
		t.Fatal("provider context exceeded credential authority lifetime")
	}
}

func (p *leaseObservedProvider) Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	close(p.entered)
	select {
	case <-p.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return p.fixtureProvider.Execute(ctx, action, resource, args, credential)
}

func TestAgentVaultRevocationWaitsForAdmittedDispatchLease(t *testing.T) {
	h := setup(t, false)
	id := installLimitedGrant(t, h, 2, time.Hour)
	p := &leaseObservedProvider{fixtureProvider: h.p, entered: make(chan struct{}), release: make(chan struct{})}
	h.b.RegisterProvider(p)
	done := make(chan error, 1)
	go func() { _, err := h.b.Execute(h.ctx, &h.req); done <- err }()
	select {
	case <-p.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("fixture never reached admitted dispatch")
	}
	revoked := make(chan error, 1)
	go func() { revoked <- h.v.RevokeGrant(id) }()
	select {
	case <-revoked:
		close(p.release)
		<-done
		t.Fatal("revocation crossed the admitted dispatch lease")
	case <-time.After(20 * time.Millisecond):
	}
	close(p.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Execute(h.ctx, &h.req); err == nil {
		t.Fatal("post-revocation execution admitted")
	}
	if h.p.calls.Load() != 1 || h.v.ResolutionCount() != 1 {
		t.Fatal("post-revocation request added protected effects")
	}
}

func installLimitedGrant(t *testing.T, h *harness, limit int, ttl time.Duration) string {
	t.Helper()
	err := h.v.SetAuthority(h.req.CredentialAlias, vault.Authority{PolicyVersion: 1, Principal: h.ac.Principal.ID, ContextID: h.ac.ID, WorkspaceID: h.ac.WorkspaceID, Tool: h.req.Tool, Origin: "mock://fixture", Resources: []string{h.req.Resource}, ExpiresAt: time.Now().Add(ttl), MaxUses: limit})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range h.v.Inventory() {
		if m.Alias == h.req.CredentialAlias {
			return m.GrantID
		}
	}
	t.Fatal("grant missing")
	return ""
}

func TestAgentVaultConcurrentGrantBudgetUsesOneDurableCounter(t *testing.T) {
	h := setup(t, false)
	id := installLimitedGrant(t, h, 2, time.Hour)
	var successes atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := h.req
			if _, err := h.b.Execute(h.ctx, &req); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 2 || h.p.calls.Load() != 2 || h.v.ResolutionCount() != 2 {
		t.Fatal("finite grant budget did not bound actual credential and provider effects")
	}
	used, err := h.audit.GrantUsage(h.ctx, id)
	if err != nil || used != 2 {
		t.Fatal("durable usage counter disagrees with admitted operations")
	}
}

func TestAgentVaultShortAuthorityBoundsExecutionLease(t *testing.T) {
	h := setup(t, false)
	installLimitedGrant(t, h, 1, 2*time.Second)
	if _, err := h.b.Execute(h.ctx, &h.req); err != nil {
		t.Fatal("unexpired short authority was incorrectly rejected instead of bounding the operation lease")
	}
	if h.p.calls.Load() != 1 || h.v.ResolutionCount() != 1 {
		t.Fatal("authorized short grant did not execute exactly once")
	}
}

func TestAgentVaultRotationCannotResetGrantBudget(t *testing.T) {
	h := setup(t, false)
	id := installLimitedGrant(t, h, 1, time.Hour)
	if _, err := h.b.Execute(h.ctx, &h.req); err != nil {
		t.Fatal(err)
	}
	if err := h.v.Set(h.req.CredentialAlias, "fixture", "issue.create", "MOCK_ROTATED_GRANT_NONFUNCTIONAL"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Execute(h.ctx, &h.req); err == nil || !strings.Contains(err.Error(), "GRANT_EXHAUSTED") {
		t.Fatal("rotation resurrected exhausted grant")
	}
	used, err := h.audit.GrantUsage(h.ctx, id)
	if err != nil || used != 1 || h.p.calls.Load() != 1 || h.v.ResolutionCount() != 1 {
		t.Fatal("exhausted rotated authority caused a protected effect")
	}
}

func TestAgentVaultGrantOnlyRevocationPreservesEncryptedCredential(t *testing.T) {
	h := setup(t, false)
	id := installLimitedGrant(t, h, 2, time.Hour)
	if err := h.v.RevokeGrant(id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Execute(h.ctx, &h.req); err == nil {
		t.Fatal("revoked grant executed")
	}
	meta, err := h.v.GetMetadata(h.req.CredentialAlias)
	if err != nil || !meta.Available {
		t.Fatal("grant revocation unexpectedly deleted credential")
	}
	if h.p.calls.Load() != 0 || h.v.ResolutionCount() != 0 {
		t.Fatal("revoked authority caused protected effects")
	}
}
