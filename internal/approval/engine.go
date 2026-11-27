// Package approval implements request-bound human approval challenges for
// sensitive operations in AegisMCP.
package approval

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// ---- Challenge Types -------------------------------------------------------

// Status of an approval challenge.
type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusDenied   Status = "denied"
	StatusExpired  Status = "expired"
	StatusConsumed Status = "consumed" // one-time consumption completed
)

// Challenge is a request-bound approval challenge.
type Challenge struct {
	ID            string    `json:"id"`
	Nonce         string    `json:"nonce"`
	BindingDigest string    `json:"binding_digest"` // SHA-256 hex of canonical binding
	Status        Status    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
	DeniedAt      *time.Time `json:"denied_at,omitempty"`

	// Displayable fields for the human reviewing the approval.
	Principal      string `json:"principal"`
	ContextID      string `json:"context_id"`
	Tool           string `json:"tool"`
	Provider       string `json:"provider"`
	Action         string `json:"action"`
	Resource       string `json:"resource"`
	CanonArgs      string `json:"canon_args"`       // canonical JSON of approved arguments
	ObjectIDs      []string `json:"object_ids"`     // provenance handle references
	ObjectHashes   []string `json:"object_hashes"`  // content hash references
	PolicyVersion  int    `json:"policy_version"`
	CapabilityID   string `json:"capability_id"`
}

// BindingInputs is the canonically ordered struct hashed into the challenge digest.
type BindingInputs struct {
	Principal     string   `json:"principal"`
	ContextID     string   `json:"context_id"`
	Tool          string   `json:"tool"`
	Provider      string   `json:"provider"`
	Action        string   `json:"action"`
	Resource      string   `json:"resource"`
	CanonArgs     string   `json:"canon_args"`
	ObjectIDs     []string `json:"object_ids"`
	ObjectHashes  []string `json:"object_hashes"`
	PolicyVersion int      `json:"policy_version"`
	ExpiresAt     string   `json:"expires_at"` // RFC3339
	Nonce         string   `json:"nonce"`
}

// ---- Engine ----------------------------------------------------------------

// Engine manages the lifecycle of approval challenges.
type Engine struct {
	mu         sync.Mutex
	challenges map[string]*Challenge
	ttl        time.Duration
}

// NewEngine creates an approval Engine with the given per-challenge TTL.
func NewEngine(ttl time.Duration) *Engine {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &Engine{
		challenges: make(map[string]*Challenge),
		ttl:        ttl,
	}
}

// Create generates a new approval challenge and returns it.
func (e *Engine) Create(
	principal, contextID, tool, provider, action, resource string,
	canonArgs json.RawMessage,
	objectIDs, objectHashes []string,
	policyVersion int,
	capabilityID string,
) (*Challenge, error) {
	// Generate nonce.
	rawNonce := make([]byte, 16)
	if _, err := rand.Read(rawNonce); err != nil {
		return nil, fmt.Errorf("approval: nonce generation failed: %w", err)
	}
	nonce := hex.EncodeToString(rawNonce)

	// Generate challenge ID.
	rawID := make([]byte, 8)
	if _, err := rand.Read(rawID); err != nil {
		return nil, fmt.Errorf("approval: ID generation failed: %w", err)
	}
	challengeID := "apr_" + hex.EncodeToString(rawID)

	expiresAt := time.Now().Add(e.ttl)

	// Normalize canonArgs.
	if canonArgs == nil {
		canonArgs = json.RawMessage("{}")
	}

	// Compute canonical binding digest.
	inputs := BindingInputs{
		Principal:     principal,
		ContextID:     contextID,
		Tool:          tool,
		Provider:      provider,
		Action:        action,
		Resource:      resource,
		CanonArgs:     string(canonArgs),
		ObjectIDs:     objectIDs,
		ObjectHashes:  objectHashes,
		PolicyVersion: policyVersion,
		ExpiresAt:     expiresAt.UTC().Format(time.RFC3339),
		Nonce:         nonce,
	}
	bindingData, err := json.Marshal(inputs)
	if err != nil {
		return nil, fmt.Errorf("approval: binding serialization failed: %w", err)
	}
	digest := sha256.Sum256(bindingData)
	bindingHex := hex.EncodeToString(digest[:])

	c := &Challenge{
		ID:             challengeID,
		Nonce:          nonce,
		BindingDigest:  bindingHex,
		Status:         StatusPending,
		CreatedAt:      time.Now(),
		ExpiresAt:      expiresAt,
		Principal:      principal,
		ContextID:      contextID,
		Tool:           tool,
		Provider:       provider,
		Action:         action,
		Resource:       resource,
		CanonArgs:      string(canonArgs),
		ObjectIDs:      objectIDs,
		ObjectHashes:   objectHashes,
		PolicyVersion:  policyVersion,
		CapabilityID:   capabilityID,
	}

	e.mu.Lock()
	e.challenges[challengeID] = c
	e.mu.Unlock()

	return c, nil
}

// Approve marks a challenge as approved. Only the management API calls this.
func (e *Engine) Approve(challengeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.challenges[challengeID]
	if !ok {
		return fmt.Errorf("approval: challenge %q not found", challengeID)
	}
	if err := e.validateStatus(c); err != nil {
		return err
	}
	now := time.Now()
	c.Status = StatusApproved
	c.ApprovedAt = &now
	return nil
}

// Deny marks a challenge as denied. Only the management API calls this.
func (e *Engine) Deny(challengeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.challenges[challengeID]
	if !ok {
		return fmt.Errorf("approval: challenge %q not found", challengeID)
	}
	if err := e.validateStatus(c); err != nil {
		return err
	}
	now := time.Now()
	c.Status = StatusDenied
	c.DeniedAt = &now
	return nil
}

// Consume atomically verifies and consumes an approved challenge for execution.
// Returns an error if the challenge is expired, not approved, or already consumed.
func (e *Engine) Consume(challengeID string) (*Challenge, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.challenges[challengeID]
	if !ok {
		return nil, fmt.Errorf("approval: challenge %q not found", challengeID)
	}
	if time.Now().After(c.ExpiresAt) {
		c.Status = StatusExpired
		return nil, fmt.Errorf("approval: challenge %q has expired", challengeID)
	}
	if c.Status != StatusApproved {
		return nil, fmt.Errorf("approval: challenge %q is not in approved status (current: %s)", challengeID, c.Status)
	}
	// Atomic one-time consumption.
	c.Status = StatusConsumed
	return c, nil
}

// Get returns a challenge by ID for display (non-consuming).
func (e *Engine) Get(challengeID string) (*Challenge, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.challenges[challengeID]
	if !ok {
		return nil, fmt.Errorf("approval: challenge %q not found", challengeID)
	}
	// Update expired status for display.
	if c.Status == StatusPending && time.Now().After(c.ExpiresAt) {
		c.Status = StatusExpired
	}
	return c, nil
}

// List returns all challenges (for the approval center UI).
func (e *Engine) List() []*Challenge {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	result := make([]*Challenge, 0, len(e.challenges))
	for _, c := range e.challenges {
		if c.Status == StatusPending && now.After(c.ExpiresAt) {
			c.Status = StatusExpired
		}
		result = append(result, c)
	}
	return result
}

// validateStatus is an internal helper called under lock.
func (e *Engine) validateStatus(c *Challenge) error {
	if time.Now().After(c.ExpiresAt) {
		c.Status = StatusExpired
		return fmt.Errorf("approval: challenge %q has expired", c.ID)
	}
	if c.Status == StatusConsumed {
		return fmt.Errorf("approval: challenge %q has already been consumed (replay rejected)", c.ID)
	}
	if c.Status == StatusDenied {
		return fmt.Errorf("approval: challenge %q has been denied", c.ID)
	}
	if c.Status == StatusApproved {
		return fmt.Errorf("approval: challenge %q is already approved", c.ID)
	}
	return nil
}
