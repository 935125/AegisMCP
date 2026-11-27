// Package provenance implements the Directed Acyclic Graph (DAG) provenance
// store and provenance-aware Information Flow Control for AegisMCP.
package provenance

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

// ---- Provenance Object ----------------------------------------------------

// Object is a gateway-managed data object with tracked lineage.
type Object struct {
	ID           string
	ContextID    string
	Classification identity.Classification
	Source       string   // e.g. "filesystem.read", "api.response"
	Parents      []string // parent object IDs
	ContentHash  string   // SHA-256 of the content (hex)
	CreatedAt    time.Time
	ExpiresAt    time.Time
	PolicyVersion int
}

// IsExpired returns true if the object handle has expired.
func (o *Object) IsExpired() bool {
	return !o.ExpiresAt.IsZero() && time.Now().After(o.ExpiresAt)
}

// ---- Store ----------------------------------------------------------------

// Store manages the in-memory provenance DAG and handle lifecycle.
// A later phase persists this to SQLite as well.
type Store struct {
	mu      sync.RWMutex
	objects map[string]*Object
	maxSize int
}

// NewStore creates a new provenance Store with a bounded object capacity.
func NewStore(maxObjects int) *Store {
	if maxObjects <= 0 {
		maxObjects = 10_000
	}
	return &Store{
		objects: make(map[string]*Object, 256),
		maxSize: maxObjects,
	}
}

// Register creates a new provenance-tracked object and returns its opaque handle.
// The handle is a cryptographically random 128-bit hex string ("data_<32-hex>").
func (s *Store) Register(
	contextID string,
	class identity.Classification,
	source string,
	parents []string,
	content []byte,
	ttl time.Duration,
	policyVersion int,
) (*Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.objects) >= s.maxSize {
		return nil, fmt.Errorf("provenance: object store capacity exceeded (%d)", s.maxSize)
	}

	// Generate opaque handle.
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("provenance: failed to generate handle: %w", err)
	}
	id := "data_" + hex.EncodeToString(raw)

	// Compute content hash.
	sum := sha256.Sum256(content)
	contentHash := "sha256-" + hex.EncodeToString(sum[:])

	// Classify: inherit the most restrictive parent classification.
	effectiveClass := class
	for _, pid := range parents {
		if p, ok := s.objects[pid]; ok {
			if p.Classification > effectiveClass {
				effectiveClass = p.Classification
			}
		}
	}

	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = time.Now().Add(ttl)
	}

	obj := &Object{
		ID:             id,
		ContextID:      contextID,
		Classification: effectiveClass,
		Source:         source,
		Parents:        parents,
		ContentHash:    contentHash,
		CreatedAt:      time.Now(),
		ExpiresAt:      expiresAt,
		PolicyVersion:  policyVersion,
	}
	s.objects[id] = obj
	return obj, nil
}

// Resolve retrieves an object by handle, enforcing context ownership and expiry.
func (s *Store) Resolve(id, contextID string) (*Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	obj, ok := s.objects[id]
	if !ok {
		return nil, fmt.Errorf("provenance: unknown handle %q", id)
	}
	// Cross-context access restriction.
	if obj.ContextID != contextID {
		return nil, fmt.Errorf("provenance: handle %q is not accessible from context %q", id, contextID)
	}
	if obj.IsExpired() {
		return nil, fmt.Errorf("provenance: handle %q has expired", id)
	}
	return obj, nil
}

// Ancestors returns all ancestor objects of obj via BFS traversal.
func (s *Store) Ancestors(id string) ([]*Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	visited := make(map[string]bool)
	queue := []string{id}
	var result []*Object

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true
		obj, ok := s.objects[cur]
		if !ok {
			continue
		}
		result = append(result, obj)
		queue = append(queue, obj.Parents...)
	}
	return result, nil
}

// EvaluateTransfer checks whether exporting an object to a destination
// classification is permitted by the object's lineage.
// Credentials (ClassSecret) can never be exported.
func (s *Store) EvaluateTransfer(handle, contextID, destClassStr string) error {
	obj, err := s.Resolve(handle, contextID)
	if err != nil {
		return err
	}

	// Secret objects are never exportable.
	if obj.Classification == identity.ClassSecret {
		return fmt.Errorf("provenance: credential objects are non-exportable (ClassSecret)")
	}

	// Destination classification lookup.
	destClass, err := identity.ParseClassification(destClassStr)
	if err != nil {
		return fmt.Errorf("provenance: invalid destination classification: %w", err)
	}

	// If the source classification is more sensitive than the destination,
	// the flow is blocked (data would be downgraded).
	if obj.Classification > destClass {
		return fmt.Errorf(
			"provenance: information flow denied — object %q (%s) cannot be transferred to a %s destination",
			handle, obj.Classification, destClassStr,
		)
	}
	return nil
}

// Expire removes expired objects to bound memory growth.
func (s *Store) Expire() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for id, obj := range s.objects {
		if obj.IsExpired() {
			delete(s.objects, id)
			removed++
		}
	}
	return removed
}

// Count returns the current number of live objects.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.objects)
}
