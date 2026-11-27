// Package identity resolves and validates the trusted principal and
// application-level authorization context for each gateway request.
package identity

import (
	"context"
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

// AuthorizationContext is a request-scoped security context that accumulates
// taint state across the lifecycle of a session or task.
type AuthorizationContext struct {
	mu sync.RWMutex

	ID        string
	Principal *Principal
	CreatedAt time.Time
	ExpiresAt time.Time

	// TaintClassification is the high-water classification of data that has
	// been exposed raw to the LLM context window in this session.
	// See ADR-003 in docs/DECISIONS.md.
	TaintClassification Classification

	// ActiveMode is the execution mode under which this context was created.
	ActiveMode config.ExecutionMode
}

// Classification represents the AegisMCP data sensitivity lattice.
// A higher numeric value means more sensitive.
type Classification uint8

const (
	ClassPublic       Classification = 0
	ClassInternal     Classification = 1
	ClassConfidential Classification = 2
	ClassRestricted   Classification = 3
	ClassSecret       Classification = 4 // non-exportable credential objects only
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
		return ClassPublic, fmt.Errorf("identity: unknown classification %q", s)
	}
}

// ElevateTaint atomically raises the context taint classification to at least c.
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

// Resolver creates and validates AuthorizationContexts.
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

// Resolve creates or retrieves the AuthorizationContext for a session ID.
// For the initial implementation, any non-empty session ID resolves to a
// developer principal. Future phases extend this with real authentication.
func (r *Resolver) Resolve(sessionID string) (*AuthorizationContext, error) {
	if sessionID == "" {
		return nil, fmt.Errorf("identity: empty session ID")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ac, ok := r.ctxs[sessionID]; ok {
		if ac.IsExpired() {
			delete(r.ctxs, sessionID)
			return nil, fmt.Errorf("identity: session %q expired", sessionID)
		}
		return ac, nil
	}
	ac := &AuthorizationContext{
		ID: sessionID,
		Principal: &Principal{
			ID:   "developer",
			Name: "Developer (default)",
			Tags: []string{"local"},
		},
		CreatedAt:           time.Now(),
		ExpiresAt:           time.Now().Add(8 * time.Hour),
		TaintClassification: ClassPublic,
		ActiveMode:          r.mode,
	}
	r.ctxs[sessionID] = ac
	return ac, nil
}
