package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	maxParents           = 64
	maxContentBytes      = 1024 * 1024
	maxTotalContentBytes = 32 * 1024 * 1024
	maxLineageDepth      = 128
)

func cloneObject(o *Object) *Object {
	copy := *o
	copy.Parents = append([]string{}, o.Parents...)
	return &copy
}

func hashContent(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256-" + hex.EncodeToString(sum[:])
}

func validID(id string) bool {
	if len(id) != len("data_")+32 || !strings.HasPrefix(id, "data_") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(id, "data_"))
	return err == nil
}

func allowedTransform(t TransformationType) bool {
	switch t {
	case TransformDirectRead, TransformConcat, TransformProject, TransformRedact, TransformFilter, TransformMetadata, TransformSummarize:
		return true
	default:
		return false
	}
}

// ResolveContent checks ownership, expiry and content integrity under a single
// read lock, then returns a private immutable snapshot for provider execution.
func (s *Store) ResolveContent(id, contextID string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, err := s.resolveLocked(id, contextID)
	if err != nil {
		return nil, err
	}
	body, ok := s.content[id]
	if !ok || hashContent(body) != o.ContentHash {
		return nil, fmt.Errorf("provenance: object content is unavailable or invalid")
	}
	return append([]byte{}, body...), nil
}

// ValidateContent rejects pairing unrelated outbound data with a managed handle.
func (s *Store) ValidateContent(id, contextID string, content []byte) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, err := s.resolveLocked(id, contextID)
	if err != nil {
		return err
	}
	if len(content) > maxContentBytes || hashContent(content) != o.ContentHash {
		return fmt.Errorf("provenance: managed content substitution denied")
	}
	return nil
}

// AncestorsForContext is the agent-facing lineage lookup. Ancestors is reserved
// for the separately authenticated human management interface.
func (s *Store) AncestorsForContext(id, contextID string) ([]*Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, err := s.resolveLocked(id, contextID); err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	queue := []string{id}
	var result []*Object
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur] {
			continue
		}
		seen[cur] = true
		o, err := s.resolveLocked(cur, contextID)
		if err != nil {
			return nil, err
		}
		result = append(result, cloneObject(o))
		queue = append(queue, o.Parents...)
	}
	return result, nil
}

// Expire removes expired nodes only after durable deletion succeeds. Children
// inherit the earliest parent expiry, preserving every live lineage reference.
func (s *Store) Expire() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expireLocked()
}

func (s *Store) expireLocked() int {
	var expired []string
	// A single cutoff is necessary for closed-subgraph deletion. Checking a
	// different time per node could retain a child just before expiry and
	// delete its parent just after the same deadline, corrupting durable lineage.
	cutoff := time.Now()
	for id, o := range s.objects {
		if o.ExpiresAt.IsZero() || !cutoff.Before(o.ExpiresAt) {
			expired = append(expired, id)
		}
	}
	if len(expired) == 0 {
		return 0
	}
	if s.db != nil {
		tx, err := s.db.Begin()
		if err != nil {
			return 0
		}
		defer tx.Rollback()
		for _, id := range expired {
			if _, err := tx.Exec(`DELETE FROM provenance_objects WHERE id = ?`, id); err != nil {
				return 0
			}
		}
		if err := tx.Commit(); err != nil {
			return 0
		}
	}
	for _, id := range expired {
		hash := s.objects[id].ContentHash
		s.blobRefs[hash]--
		if s.blobRefs[hash] == 0 {
			s.contentBytes -= len(s.blobs[hash])
			delete(s.blobRefs, hash)
			delete(s.blobs, hash)
		}
		delete(s.objects, id)
		delete(s.content, id)
		delete(s.depth, id)
	}
	return len(expired)
}
