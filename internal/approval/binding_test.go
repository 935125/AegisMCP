package approval_test

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
)

func boundFixture(t *testing.T) (*approval.Engine, *approval.Challenge, approval.BindingInputs) {
	t.Helper()
	e := approval.NewEngine(time.Minute)
	c, err := e.Create("developer", "context", "publish", "fixture", "issue.create", "demo/test", json.RawMessage(`{"title":"fixture","body":"synthetic public content"}`), []string{"data_fixture"}, []string{"sha256-fixture"}, 1, "cap", "fixture-credential")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Approve(c.ID); err != nil {
		t.Fatal(err)
	}
	return e, c, approval.BindingInputs{Principal: c.Principal, ContextID: c.ContextID, Tool: c.Tool, Provider: c.Provider, Action: c.Action, Resource: c.Resource, CanonArgs: c.CanonArgs, ObjectIDs: append([]string(nil), c.ObjectIDs...), ObjectHashes: append([]string(nil), c.ObjectHashes...), PolicyVersion: c.PolicyVersion, CapabilityID: c.CapabilityID, CredentialAlias: c.CredentialAlias}
}

func TestBoundApprovalRejectsEveryModifiedSecurityField(t *testing.T) {
	mutations := []struct {
		name   string
		change func(*approval.BindingInputs)
	}{
		{"principal", func(b *approval.BindingInputs) { b.Principal = "other" }},
		{"context", func(b *approval.BindingInputs) { b.ContextID = "other" }},
		{"tool", func(b *approval.BindingInputs) { b.Tool = "other" }},
		{"provider", func(b *approval.BindingInputs) { b.Provider = "other" }},
		{"action", func(b *approval.BindingInputs) { b.Action = "other" }},
		{"resource", func(b *approval.BindingInputs) { b.Resource = "other" }},
		{"arguments", func(b *approval.BindingInputs) { b.CanonArgs = `{"body":"changed"}` }},
		{"objects", func(b *approval.BindingInputs) { b.ObjectIDs = []string{"other"} }},
		{"hashes", func(b *approval.BindingInputs) { b.ObjectHashes = []string{"other"} }},
		{"policy", func(b *approval.BindingInputs) { b.PolicyVersion = 2 }},
		{"capability", func(b *approval.BindingInputs) { b.CapabilityID = "other" }},
		{"credential", func(b *approval.BindingInputs) { b.CredentialAlias = "other" }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			e, c, b := boundFixture(t)
			changed := b
			m.change(&changed)
			if _, err := e.ConsumeBound(c.ID, changed); err == nil {
				t.Fatal("modified binding accepted")
			}
			if _, err := e.ConsumeBound(c.ID, b); err != nil {
				t.Fatalf("mismatch consumed valid approval: %v", err)
			}
		})
	}
}

func TestApprovalReturnedValuesCannotChangeStoredAuthorization(t *testing.T) {
	e, c, b := boundFixture(t)
	c.Principal = "attacker"
	c.ObjectIDs[0] = "other"
	c.ObjectHashes[0] = "other"
	c.Status = approval.StatusConsumed
	read, err := e.Get(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	read.CanonArgs = `{"body":"attacker"}`
	read.Status = approval.StatusDenied
	list := e.List()
	list[0].PolicyVersion = 99
	list[0].ObjectHashes[0] = "other"
	if _, err := e.ConsumeBound(c.ID, b); err != nil {
		t.Fatalf("returned pointer mutated stored challenge: %v", err)
	}
}

func TestConcurrentBoundApprovalIsConsumedOnce(t *testing.T) {
	e, c, b := boundFixture(t)
	var successes atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.ConsumeBound(c.ID, b); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("consumptions=%d", successes.Load())
	}
}

func TestHumanCanRevokeApprovedChallenge(t *testing.T) {
	e, c, b := boundFixture(t)
	if err := e.Deny(c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ConsumeBound(c.ID, b); err == nil {
		t.Fatal("revoked approval accepted")
	}
}

func TestCanonicalArgumentsRejectAmbiguityAndPreserveNumbers(t *testing.T) {
	for _, raw := range []string{`{"x":1,"x":2}`, `{"x":{"a":1,"a":2}}`, `{} {}`, `[]`, strings.Repeat(`{"a":`, 65) + `0` + strings.Repeat(`}`, 65)} {
		if _, err := approval.CanonicalArgs(json.RawMessage(raw)); err == nil {
			t.Fatal("ambiguous or unbounded JSON accepted")
		}
	}
	canonical, err := approval.CanonicalArgs(json.RawMessage(` { "z": 9007199254740993, "a": "fixture" } `))
	if err != nil {
		t.Fatal(err)
	}
	if canonical != `{"a":"fixture","z":9007199254740993}` {
		t.Fatalf("precision/order changed: %s", canonical)
	}
}

func FuzzCanonicalArguments(f *testing.F) {
	for _, seed := range []string{`{}`, `{"body":"fixture"}`, `{"a":1,"a":2}`, `{"nested":[1,null,"x"]}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		canonical, err := approval.CanonicalArgs(json.RawMessage(input))
		if err != nil {
			return
		}
		again, err := approval.CanonicalArgs(json.RawMessage(canonical))
		if err != nil || again != canonical {
			t.Fatal("canonicalization not stable")
		}
	})
}
