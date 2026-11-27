package identity

import (
	"sync"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
)

func TestUnknownCallerContextCannotResetExposure(t *testing.T) {
	resolver := NewResolver(config.ModeBroker)
	context := resolver.CreateConnectionContext("developer", "synthetic test")
	context.ElevateTaint(ClassConfidential)
	if _, err := resolver.Resolve("agent-invented-clean-context"); err == nil {
		t.Fatal("invented context created trusted state")
	}
	resolved, err := resolver.Resolve(context.ID)
	if err != nil || resolved.GetTaintClassification() != ClassConfidential {
		t.Fatal("trusted context exposure lost")
	}
	context.ExpiresAt = time.Now().Add(-time.Second)
	if _, err := resolver.Resolve(context.ID); err == nil {
		t.Fatal("expired context was accepted")
	}
}

func TestMissingTrustedPrincipalCannotBecomeDeveloper(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("missing principal silently received developer identity")
		}
	}()
	NewResolver(config.ModeBroker).CreateConnectionContext("", "unverified caller")
}

func TestClassificationJoinAndConcurrentExposureAreMonotonic(t *testing.T) {
	for left := ClassPublic; left <= ClassRestricted; left++ {
		for right := ClassPublic; right <= ClassRestricted; right++ {
			join := Join(left, right)
			if join < left || join < right || join != Join(right, left) || Join(join, left) != join {
				t.Fatal("lattice join invariant violated")
			}
		}
	}
	context := &AuthorizationContext{}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			context.ElevateTaint(Classification(i % 4))
			_ = context.GetTaintClassification()
		}(i)
	}
	wg.Wait()
	if context.GetTaintClassification() != ClassRestricted {
		t.Fatal("exposure high-water mark lost in concurrent elevation")
	}
	class, err := ParseClassification("agent-supplied-unknown-class")
	if err == nil || class == ClassPublic {
		t.Fatal("unknown classification defaulted to public")
	}
}
