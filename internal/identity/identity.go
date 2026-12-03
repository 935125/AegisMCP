// Package identity resolves and validates the trusted principal and
// application-level authorization context for each gateway request.
//
// SECURITY INVARIANT: Session context and taint classifications must be bound
// to trusted transport connections. Callers and agents must NEVER be allowed
// to reset or downgrade their taint state by providing arbitrary session IDs.
package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
)

// Principal represents a verified caller identity.
type Principal struct {
	ID   string
	Name string
	Tags []string
}

// Classification represents the AegisMCP data sensitivity lattice.
// A higher numeric value means strictly more sensitive.
//
// PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < RESTRICTED (3) < SECRET (4)
type Classification uint8

const (
	ClassPublic       Classification = 0
	ClassInternal     Classification = 1
	ClassConfidential Classification = 2
	ClassRestricted   Classification = 3
	ClassSecret       Classification = 4 // Non-exportable credential objects only
)

// String returns the canonical classification name.
func (c Classification) String() string {
	switch c {
	case ClassPublic:
		return "public"
	case ClassInternal:
		return "internal"
	case ClassConfidential:
		return "confidential"
	case ClassRestricted:
		return "restricted"
	case ClassSecret:
		return "secret"
	default:
		return "unknown"
	}
}

// ParseClassification converts a string label to a Classification value.
func ParseClassification(s string) (Classification, error) {
	switch s {
	case "public":
		return ClassPublic, nil
	case "internal":
		return ClassInternal, nil
	case "confidential":
		return ClassConfidential, nil
	case "restricted":
		return ClassRestricted, nil
	case "secret":
		return ClassSecret, nil
	default:
		return ClassSecret, fmt.Errorf("identity: unknown classification %q", s)
	}
}

// Join computes the least upper bound (join) of two classifications in the lattice:
// Join(c1, c2) = max(c1, c2).
func Join(c1, c2 Classification) Classification {
	if c1 > c2 {
		return c1
	}
	return c2
}

// AuthorizationContext is a transport-scoped security context that accumulates
// exposure and taint state across the entire lifecycle of an agent session.
type AuthorizationContext struct {
	mu sync.RWMutex

	ID          string
	WorkspaceID string
	Principal   *Principal
	CreatedAt   time.Time
	ExpiresAt   time.Time

	// TaintClassification tracks the high-water classification of data that has
	// been exposed raw to the model prompt/context window.
	// See docs/LINEAGE_LOSS_AND_CONTEXT_EXPOSURE.md.
	TaintClassification Classification

	// ActiveMode is the execution mode under which this context was created.
	ActiveMode config.ExecutionMode
}

// ElevateTaint atomically raises the context taint classification to at least c.
// Taint is monotonic: once elevated, it cannot be lowered except by authorized declassification.
func (a *AuthorizationContext) ElevateTaint(c Classification) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c > a.TaintClassification {
		a.TaintClassification = c
	}
}

// GetTaintClassification returns the current taint high-water mark.
func (a *AuthorizationContext) GetTaintClassification() Classification {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.TaintClassification
}

// IsExpired reports whether this context has passed its expiry time.
func (a *AuthorizationContext) IsExpired() bool {
	return !a.ExpiresAt.IsZero() && time.Now().After(a.ExpiresAt)
}

// contextKey is the internal type for context.Context keys.
type contextKey struct{ name string }

var authCtxKey = &contextKey{"auth_context"}

// WithAuthContext attaches an AuthorizationContext to the Go context.
func WithAuthContext(ctx context.Context, ac *AuthorizationContext) context.Context {
	return context.WithValue(ctx, authCtxKey, ac)
}

// FromContext retrieves the AuthorizationContext from the Go context.
// Returns nil if none is set.
func FromContext(ctx context.Context) *AuthorizationContext {
	v := ctx.Value(authCtxKey)
	if v == nil {
		return nil
	}
	ac, _ := v.(*AuthorizationContext)
	return ac
}

// Resolver creates and manages trusted AuthorizationContexts bound to connections.
type Resolver struct {
	mode config.ExecutionMode
	mu   sync.RWMutex
	ctxs map[string]*AuthorizationContext
}

// NewResolver creates a Resolver for the given execution mode.
func NewResolver(mode config.ExecutionMode) *Resolver {
	return &Resolver{
		mode: mode,
		ctxs: make(map[string]*AuthorizationContext),
	}
}

// CreateConnectionContext creates a brand new trusted AuthorizationContext bound to
// an application or connection lifecycle. The returned ID is cryptographically random.
func (r *Resolver) CreateConnectionContext(principalID, principalName string) *AuthorizationContext {
	if principalID == "" {
		panic("identity: trusted principal is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		panic("identity: secure context generation unavailable")
	}
	id := "ctx_" + hex.EncodeToString(raw)

	ac := &AuthorizationContext{
		ID:          id,
		WorkspaceID: "workspace-default",
		Principal: &Principal{
			ID:   principalID,
			Name: principalName,
			Tags: []string{"local", "trusted-transport"},
		},
		CreatedAt:           time.Now(),
		ExpiresAt:           time.Now().Add(24 * time.Hour),
		TaintClassification: ClassPublic,
		ActiveMode:          r.mode,
	}
	r.ctxs[id] = ac
	return ac
}

// Resolve retrieves an existing AuthorizationContext by ID.
// If not found, it returns an error instead of silently creating an untainted context.
func (r *Resolver) Resolve(sessionID string) (*AuthorizationContext, error) {
	if sessionID == "" {
		return nil, fmt.Errorf("identity: empty session ID")
	}
	r.mu.RLock()
	ac, ok := r.ctxs[sessionID]
	r.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("identity: session %q not found or expired; context creation is restricted to transport initiation", sessionID)
	}
	if ac.IsExpired() {
		r.mu.Lock()
		delete(r.ctxs, sessionID)
		r.mu.Unlock()
		return nil, fmt.Errorf("identity: session %q expired", sessionID)
	}
	return ac, nil
}
