// Package provenance implements the Directed Acyclic Graph (DAG) provenance
// store, trusted transformation engine, and Information Flow Control (IFC) for AegisMCP.
//
// SECURITY INVARIANTS:
// 1. Every managed object has a cryptographically secure 128-bit opaque handle ("data_*").
// 2. Monotonic classification inheritance: Join of parent classifications = max(parent classifications).
// 3. Transformations preserve lineage and cannot unilaterally lower classification (redaction != declassification).
// 4. Declassification is refused until an exact authorization verifier exists.
// 5. Cyclic provenance references are strictly rejected (DAG invariant).
package provenance

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

// TransformationType identifies a trusted managed data transformation.
type TransformationType string

const (
	TransformDirectRead   TransformationType = "DIRECT_READ"
	TransformConcat       TransformationType = "CONCATENATION"
	TransformProject      TransformationType = "FIELD_PROJECTION"
	TransformRedact       TransformationType = "REDACTION"
	TransformFilter       TransformationType = "FILTER"
	TransformMetadata     TransformationType = "METADATA_EXTRACT"
	TransformSummarize    TransformationType = "SUMMARIZE"
	TransformDeclassified TransformationType = "AUTHORIZED_DECLASSIFY"
)

// Object is a gateway-managed data object with tracked provenance lineage.
type Object struct {
	ID                   string                  `json:"id"`
	ContextID            string                  `json:"context_id"`
	Classification       identity.Classification `json:"classification"`
	SourceClassification identity.Classification `json:"source_classification"`
	Source               string                  `json:"source"`
	Parents              []string                `json:"parents"`
	Transformation       TransformationType      `json:"transformation"`
	ContentHash          string                  `json:"content_hash"`
	CreatedAt            time.Time               `json:"created_at"`
	ExpiresAt            time.Time               `json:"expires_at"`
	PolicyVersion        int                     `json:"policy_version"`
	LineageVerified      bool                    `json:"lineage_verified"`
}

// IsExpired returns true if the object handle has passed its expiry deadline.
func (o *Object) IsExpired() bool {
	return o == nil || o.ExpiresAt.IsZero() || !time.Now().Before(o.ExpiresAt)
}

// Store manages the provenance DAG, handle lifecycle, and optional SQLite persistence.
type Store struct {
	mu           sync.RWMutex
	objects      map[string]*Object
	content      map[string][]byte
	depth        map[string]int
	contentBytes int
	blobs        map[string][]byte
	blobRefs     map[string]int
	maxSize      int
	db           *sql.DB
	ownedDB      bool
}

// NewStore creates a provenance Store with a bounded capacity.
func NewStore(maxObjects int) *Store {
	if maxObjects <= 0 {
		maxObjects = 10_000
	}
	return &Store{
		objects:  make(map[string]*Object, 256),
		content:  make(map[string][]byte),
		depth:    make(map[string]int),
		blobs:    make(map[string][]byte),
		blobRefs: make(map[string]int),
		maxSize:  maxObjects,
	}
}

// SetDB enables durable SQLite persistence for provenance objects.
func (s *Store) SetDB(db *sql.DB) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setDBLocked(db)
}

// Register creates a new provenance-tracked object and returns its opaque handle.
func (s *Store) Register(
	contextID string,
	class identity.Classification,
	source string,
	parents []string,
	content []byte,
	ttl time.Duration,
	policyVersion int,
) (*Object, error) {
	return s.registerWithTransform(contextID, class, source, parents, TransformDirectRead, content, ttl, policyVersion)
}

// Transform executes a trusted transformation on parent objects, computing the
// classification lattice join: Join = max(parent classifications).
// Redaction does NOT automatically lower classification without explicit declassification.
func (s *Store) Transform(
	parentHandles []string,
	transform TransformationType,
	contextID string,
	transformedBytes []byte,
	ttl time.Duration,
	policyVersion int,
) (*Object, error) {
	if len(parentHandles) == 0 || !allowedTransform(transform) || transform == TransformDirectRead {
		return nil, fmt.Errorf("provenance: unsupported transformation or missing parents")
	}

	s.mu.RLock()
	var effectiveClass identity.Classification = identity.ClassPublic
	for _, pid := range parentHandles {
		parent, ok := s.objects[pid]
		if !ok {
			s.mu.RUnlock()
			return nil, fmt.Errorf("provenance: parent handle %q not found", pid)
		}
		if parent.ContextID != contextID {
			s.mu.RUnlock()
			return nil, fmt.Errorf("provenance: cannot transform parent %q from another context", pid)
		}
		if parent.IsExpired() || !parent.LineageVerified {
			s.mu.RUnlock()
			return nil, fmt.Errorf("provenance: expired or unverified parent")
		}
		effectiveClass = identity.Join(effectiveClass, parent.Classification)
	}
	s.mu.RUnlock()

	return s.registerWithTransform(contextID, effectiveClass, fmt.Sprintf("transform:%s", transform), parentHandles, transform, transformedBytes, ttl, policyVersion)
}

// Declassify fails closed because a caller boolean is not verified policy or
// human authorization. No source/destination-bound downgrade is supported yet.
func (s *Store) Declassify(
	handle, contextID string,
	targetClass identity.Classification,
	justification string,
	policyAllowed bool,
	policyVersion int,
) (*Object, error) {
	// A caller boolean cannot establish exact policy/destination binding,
	// independent human authorization, or durable declassification evidence.
	return nil, fmt.Errorf("UNAUTHORIZED_DECLASSIFICATION: verified declassification authorization is unavailable")
}

func (s *Store) registerWithTransform(
	contextID string,
	class identity.Classification,
	source string,
	parents []string,
	transform TransformationType,
	content []byte,
	ttl time.Duration,
	policyVersion int,
) (*Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(contextID) == "" || strings.TrimSpace(source) == "" || len(contextID) > 256 || len(source) > 4096 || class > identity.ClassSecret || policyVersion <= 0 || ttl <= 0 || len(content) > maxContentBytes || len(parents) > maxParents || !allowedTransform(transform) {
		return nil, fmt.Errorf("provenance: invalid or oversized object registration")
	}

	if len(s.objects) >= s.maxSize {
		s.expireLocked()
		if len(s.objects) >= s.maxSize {
			return nil, fmt.Errorf("provenance: object store capacity exceeded (%d)", s.maxSize)
		}
	}

	// Generate opaque 128-bit handle ("data_<32-hex>").
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("provenance: failed to generate handle: %w", err)
	}
	id := "data_" + hex.EncodeToString(raw)
	if _, exists := s.objects[id]; exists {
		return nil, fmt.Errorf("provenance: handle collision")
	}

	sum := sha256.Sum256(content)
	contentHash := "sha256-" + hex.EncodeToString(sum[:])
	shared, exists := s.blobs[contentHash]
	if exists && !bytes.Equal(shared, content) {
		return nil, fmt.Errorf("provenance: content hash collision")
	}
	if !exists && s.contentBytes+len(content) > maxTotalContentBytes {
		s.expireLocked()
		if s.contentBytes+len(content) > maxTotalContentBytes {
			return nil, fmt.Errorf("provenance: aggregate content memory limit exceeded")
		}
	}

	// Validate all parents under the same lock as registration; never ignore
	// missing provenance or allow cross-owner and expired derivations.
	effectiveClass := class
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	depth := 1
	seen := make(map[string]bool)
	for _, pid := range parents {
		p, err := s.resolveLocked(pid, contextID)
		if err != nil {
			return nil, err
		}
		if seen[pid] {
			return nil, fmt.Errorf("provenance: duplicate parent")
		}
		seen[pid] = true
		effectiveClass = identity.Join(effectiveClass, p.Classification)
		if s.depth[pid]+1 > depth {
			depth = s.depth[pid] + 1
		}
		if p.ExpiresAt.Before(expiresAt) {
			expiresAt = p.ExpiresAt
		}
	}
	if depth > maxLineageDepth {
		return nil, fmt.Errorf("provenance: maximum lineage depth exceeded")
	}

	obj := &Object{
		ID:                   id,
		ContextID:            contextID,
		Classification:       effectiveClass,
		SourceClassification: class,
		Source:               source,
		Parents:              append([]string{}, parents...),
		Transformation:       transform,
		ContentHash:          contentHash,
		CreatedAt:            now,
		ExpiresAt:            expiresAt,
		PolicyVersion:        policyVersion,
		LineageVerified:      true,
	}
	var copyContent []byte
	if exists {
		copyContent = shared
	} else {
		copyContent = append([]byte{}, content...)
	}

	// Optional SQLite persistence
	if s.db != nil {
		encrypted, err := encryptObject(obj, copyContent)
		if err != nil {
			return nil, fmt.Errorf("provenance: encrypt durable object: %w", err)
		}
		parentsJSON, err := json.Marshal(obj.Parents)
		if err != nil {
			return nil, fmt.Errorf("provenance: encode parents: %w", err)
		}
		_, err = s.db.Exec(`
		INSERT INTO provenance_objects
		(id, context_id, classification, source, parents_json, transformation, content_hash, created_at, expires_at, policy_version, source_classification, content_blob, lineage_verified)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
			obj.ID, obj.ContextID, int(obj.Classification), obj.Source, string(parentsJSON),
			string(obj.Transformation), obj.ContentHash, obj.CreatedAt.Format(time.RFC3339Nano),
			obj.ExpiresAt.Format(time.RFC3339Nano), obj.PolicyVersion, int(obj.SourceClassification), []byte(encrypted))
		if err != nil {
			return nil, fmt.Errorf("provenance: durable registration failed: %w", err)
		}
	}
	s.objects[id], s.content[id], s.depth[id] = obj, copyContent, depth
	if !exists {
		s.blobs[contentHash] = copyContent
		s.contentBytes += len(copyContent)
	}
	s.blobRefs[contentHash]++
	return cloneObject(obj), nil
}

// Resolve retrieves an object by handle, verifying ownership and expiry.
func (s *Store) Resolve(id, contextID string) (*Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	obj, err := s.resolveLocked(id, contextID)
	if err != nil {
		return nil, err
	}
	return cloneObject(obj), nil
}

func (s *Store) resolveLocked(id, contextID string) (*Object, error) {
	obj, ok := s.objects[id]
	if !ok {
		return nil, fmt.Errorf("provenance: unknown handle %q", id)
	}
	if contextID == "" || obj.ContextID != contextID {
		return nil, fmt.Errorf("provenance: handle %q is not accessible from context %q", id, contextID)
	}
	if obj.IsExpired() || !obj.LineageVerified || obj.Classification > identity.ClassSecret {
		return nil, fmt.Errorf("provenance: handle %q is expired or unverified", id)
	}
	return obj, nil
}

// Ancestors returns all ancestor objects via BFS traversal, preventing cycles.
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
			continue // prevent cycles
		}
		visited[cur] = true
		obj, ok := s.objects[cur]
		if !ok || !obj.LineageVerified {
			return nil, fmt.Errorf("provenance: unknown or invalid lineage reference")
		}
		result = append(result, cloneObject(obj))
		queue = append(queue, obj.Parents...)
	}
	return result, nil
}

// EvaluateTransfer checks whether exporting an object to a destination classification is allowed.
// Secret objects (credentials) can NEVER be exported under any circumstance.
func (s *Store) EvaluateTransfer(handle, contextID, destClassStr string) error {
	obj, err := s.Resolve(handle, contextID)
	if err != nil {
		return err
	}

	if obj.Classification == identity.ClassSecret {
		return fmt.Errorf("provenance: credential objects are non-exportable (ClassSecret)")
	}

	destClass, err := identity.ParseClassification(destClassStr)
	if err != nil {
		return fmt.Errorf("provenance: invalid destination classification: %w", err)
	}
	if destClass == identity.ClassSecret {
		return fmt.Errorf("provenance: credential classification is not a valid export destination")
	}

	if obj.Classification > destClass {
		return fmt.Errorf(
			"provenance: information flow denied — object %q (%s) cannot be transferred to a %s destination",
			handle, obj.Classification, destClassStr,
		)
	}
	return nil
}

// Count returns the number of active objects in memory.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for _, object := range s.objects {
		if !object.IsExpired() {
			count++
		}
	}
	return count
}
