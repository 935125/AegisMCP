// Package approval implements request-bound human approval challenges for
// sensitive operations in AegisMCP.
package approval

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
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
	retainedBytes int
	ID            string     `json:"id"`
	Nonce         string     `json:"nonce"`
	BindingDigest string     `json:"binding_digest"` // SHA-256 hex of canonical binding
	Status        Status     `json:"status"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
	DeniedAt      *time.Time `json:"denied_at,omitempty"`

	// Displayable fields for the human reviewing the approval.
	Principal         string   `json:"principal"`
	ContextID         string   `json:"context_id"`
	Tool              string   `json:"tool"`
	Provider          string   `json:"provider"`
	Action            string   `json:"action"`
	Resource          string   `json:"resource"`
	CanonArgs         string   `json:"canon_args"`    // canonical JSON of approved arguments
	ObjectIDs         []string `json:"object_ids"`    // provenance handle references
	ObjectHashes      []string `json:"object_hashes"` // content hash references
	PolicyVersion     int      `json:"policy_version"`
	CapabilityID      string   `json:"capability_id"`
	CredentialAlias   string   `json:"credential_alias,omitempty"`
	CredentialVersion uint64   `json:"credential_version,omitempty"`
	WorkspaceID       string   `json:"workspace_id,omitempty"`
	DestinationOrigin string   `json:"destination_origin,omitempty"`
	CredentialScope   string   `json:"credential_scope,omitempty"`
}

// BindingInputs is the canonically ordered struct hashed into the challenge digest.
type BindingInputs struct {
	Principal         string   `json:"principal"`
	ContextID         string   `json:"context_id"`
	Tool              string   `json:"tool"`
	Provider          string   `json:"provider"`
	Action            string   `json:"action"`
	Resource          string   `json:"resource"`
	CanonArgs         string   `json:"canon_args"`
	ObjectIDs         []string `json:"object_ids"`
	ObjectHashes      []string `json:"object_hashes"`
	PolicyVersion     int      `json:"policy_version"`
	ExpiresAt         string   `json:"expires_at"` // RFC3339
	Nonce             string   `json:"nonce"`
	CapabilityID      string   `json:"capability_id"`
	CredentialAlias   string   `json:"credential_alias,omitempty"`
	CredentialVersion uint64   `json:"credential_version,omitempty"`
	WorkspaceID       string   `json:"workspace_id,omitempty"`
	DestinationOrigin string   `json:"destination_origin,omitempty"`
	CredentialScope   string   `json:"credential_scope,omitempty"`
}

// ---- Engine ----------------------------------------------------------------

// Engine manages the lifecycle of approval challenges.
type Engine struct {
	mu            sync.Mutex
	challenges    map[string]*Challenge
	ttl           time.Duration
	retainedBytes int
}

const maxRetainedApprovalBytes = 128 << 20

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
	credentialAlias ...string,
) (*Challenge, error) {
	return e.create(principal, contextID, tool, provider, action, resource, canonArgs, objectIDs, objectHashes, policyVersion, capabilityID, 0, BindingInputs{}, credentialAlias...)
}

// CreateBound binds a challenge to the exact current credential version as well
// as the operation. Legacy Create challenges carry version zero and cannot
// authorize a versioned broker credential.
func (e *Engine) CreateBound(b BindingInputs) (*Challenge, error) {
	return e.create(b.Principal, b.ContextID, b.Tool, b.Provider, b.Action, b.Resource, json.RawMessage(b.CanonArgs), b.ObjectIDs, b.ObjectHashes, b.PolicyVersion, b.CapabilityID, b.CredentialVersion, b, b.CredentialAlias)
}

func (e *Engine) create(principal, contextID, tool, provider, action, resource string, canonArgs json.RawMessage,
	objectIDs, objectHashes []string, policyVersion int, capabilityID string, credentialVersion uint64, authority BindingInputs, credentialAlias ...string,
) (*Challenge, error) {
	if len(canonArgs) > 1<<20 || len(objectIDs) > 64 {
		return nil, fmt.Errorf("approval: request exceeds supported bounds")
	}
	for _, value := range []string{principal, contextID, tool, provider, action, resource, capabilityID, authority.WorkspaceID, authority.DestinationOrigin, authority.CredentialScope} {
		if len(value) > 4096 {
			return nil, fmt.Errorf("approval: metadata exceeds supported bounds")
		}
	}
	for _, value := range append(append([]string{}, objectIDs...), objectHashes...) {
		if len(value) > 4096 {
			return nil, fmt.Errorf("approval: lineage metadata exceeds supported bounds")
		}
	}
	if len(credentialAlias) > 1 || len(credentialAlias) == 1 && len(credentialAlias[0]) > 128 {
		return nil, fmt.Errorf("approval: invalid credential alias")
	}
	canonical, err := CanonicalArgs(canonArgs)
	if err != nil {
		return nil, err
	}
	if len(canonical) > 1<<20 {
		return nil, fmt.Errorf("approval: canonical arguments exceed supported bounds")
	}
	if len(objectIDs) != len(objectHashes) {
		return nil, fmt.Errorf("approval: every managed object requires a content hash")
	}
	objectIDs = append([]string(nil), objectIDs...)
	objectHashes = append([]string(nil), objectHashes...)
	alias := ""
	if len(credentialAlias) > 1 {
		return nil, fmt.Errorf("approval: too many credential aliases")
	}
	if len(credentialAlias) == 1 {
		alias = credentialAlias[0]
	}
	// Generate nonce.
	rawNonce := make([]byte, 16)
	if _, err := rand.Read(rawNonce); err != nil {
		return nil, fmt.Errorf("approval: nonce generation failed: %w", err)
	}
	nonce := hex.EncodeToString(rawNonce)

	// Generate challenge ID.
	rawID := make([]byte, 16)
	if _, err := rand.Read(rawID); err != nil {
		return nil, fmt.Errorf("approval: ID generation failed: %w", err)
	}
	challengeID := "apr_" + hex.EncodeToString(rawID)

	expiresAt := time.Now().Add(e.ttl)

	// Compute canonical binding digest.
	inputs := BindingInputs{
		Principal:         principal,
		ContextID:         contextID,
		Tool:              tool,
		Provider:          provider,
		Action:            action,
		Resource:          resource,
		CanonArgs:         canonical,
		ObjectIDs:         objectIDs,
		ObjectHashes:      objectHashes,
		PolicyVersion:     policyVersion,
		ExpiresAt:         expiresAt.UTC().Format(time.RFC3339Nano),
		Nonce:             nonce,
		CapabilityID:      capabilityID,
		CredentialAlias:   alias,
		CredentialVersion: credentialVersion,
		WorkspaceID:       authority.WorkspaceID, DestinationOrigin: authority.DestinationOrigin, CredentialScope: authority.CredentialScope,
	}
	bindingData, err := json.Marshal(inputs)
	if err != nil {
		return nil, fmt.Errorf("approval: binding serialization failed: %w", err)
	}
	digest := sha256.Sum256(bindingData)
	bindingHex := hex.EncodeToString(digest[:])

	c := &Challenge{
		retainedBytes:     len(bindingData) + 1024,
		ID:                challengeID,
		Nonce:             nonce,
		BindingDigest:     bindingHex,
		Status:            StatusPending,
		CreatedAt:         time.Now(),
		ExpiresAt:         expiresAt,
		Principal:         principal,
		ContextID:         contextID,
		Tool:              tool,
		Provider:          provider,
		Action:            action,
		Resource:          resource,
		CanonArgs:         canonical,
		ObjectIDs:         append([]string(nil), objectIDs...),
		ObjectHashes:      append([]string(nil), objectHashes...),
		PolicyVersion:     policyVersion,
		CapabilityID:      capabilityID,
		CredentialAlias:   alias,
		CredentialVersion: credentialVersion,
		WorkspaceID:       authority.WorkspaceID, DestinationOrigin: authority.DestinationOrigin, CredentialScope: authority.CredentialScope,
	}

	e.mu.Lock()
	if len(e.challenges) >= 10_000 || e.retainedBytes+c.retainedBytes > maxRetainedApprovalBytes {
		for id, old := range e.challenges {
			if time.Now().After(old.ExpiresAt) || old.Status == StatusConsumed || old.Status == StatusDenied {
				e.retainedBytes -= old.retainedBytes
				delete(e.challenges, id)
			}
		}
		if len(e.challenges) >= 10_000 || e.retainedBytes+c.retainedBytes > maxRetainedApprovalBytes {
			e.mu.Unlock()
			return nil, fmt.Errorf("approval: challenge capacity exceeded")
		}
	}
	e.challenges[challengeID] = c
	e.retainedBytes += c.retainedBytes
	e.mu.Unlock()

	return cloneChallenge(c), nil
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
	if c.Status != StatusApproved {
		if err := e.validateStatus(c); err != nil {
			return err
		}
	} else if time.Now().After(c.ExpiresAt) {
		c.Status = StatusExpired
		return fmt.Errorf("approval: challenge has expired")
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
	return cloneChallenge(c), nil
}

// ConsumeBound verifies every request-bound field and consumes under one lock.
// A mismatched request cannot burn or reuse a human's approval.
func (e *Engine) ConsumeBound(challengeID string, expected BindingInputs) (*Challenge, error) {
	return e.ConsumeBoundReserved(challengeID, expected, nil)
}

// ConsumeBoundReserved holds the approval lock across a durable reservation.
// Reservation failure leaves approval unconsumed. Crash after commit cannot
// permit replay: the durable store keeps the approval identity unique.
func (e *Engine) ConsumeBoundReserved(challengeID string, expected BindingInputs, reserve func() error) (*Challenge, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.verifyBoundLocked(challengeID, expected)
	if err != nil {
		return nil, err
	}
	if reserve != nil {
		if err := reserve(); err != nil {
			return nil, err
		}
	}
	c.Status = StatusConsumed
	return cloneChallenge(c), nil
}

// VerifyBound checks the complete binding without consuming it. The broker
// repeats these checks and atomically consumes at its final execution boundary.
func (e *Engine) VerifyBound(challengeID string, expected BindingInputs) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err := e.verifyBoundLocked(challengeID, expected)
	return err
}

func (e *Engine) verifyBoundLocked(challengeID string, expected BindingInputs) (*Challenge, error) {
	c, ok := e.challenges[challengeID]
	if !ok {
		return nil, fmt.Errorf("approval: challenge not found")
	}
	if time.Now().After(c.ExpiresAt) {
		c.Status = StatusExpired
		return nil, fmt.Errorf("approval: challenge expired")
	}
	if c.Status != StatusApproved {
		return nil, fmt.Errorf("approval: challenge is not approved")
	}
	actual := challengeBinding(c)
	expected.ExpiresAt = actual.ExpiresAt
	expected.Nonce = actual.Nonce
	// Normalize empty slices so nil and an empty JSON array bind identically.
	if len(expected.ObjectIDs) == 0 {
		expected.ObjectIDs = nil
	}
	if len(expected.ObjectHashes) == 0 {
		expected.ObjectHashes = nil
	}
	if !reflect.DeepEqual(actual, expected) {
		return nil, fmt.Errorf("approval: request binding mismatch")
	}
	encoded, err := json.Marshal(actual)
	if err != nil {
		return nil, fmt.Errorf("approval: binding serialization failed")
	}
	digest := sha256.Sum256(encoded)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(c.BindingDigest)) != 1 {
		return nil, fmt.Errorf("approval: binding integrity failed")
	}
	return c, nil
}

func challengeBinding(c *Challenge) BindingInputs {
	return BindingInputs{Principal: c.Principal, ContextID: c.ContextID, Tool: c.Tool,
		Provider: c.Provider, Action: c.Action, Resource: c.Resource, CanonArgs: c.CanonArgs,
		ObjectIDs: c.ObjectIDs, ObjectHashes: c.ObjectHashes, PolicyVersion: c.PolicyVersion,
		ExpiresAt: c.ExpiresAt.UTC().Format(time.RFC3339Nano), Nonce: c.Nonce,
		CapabilityID: c.CapabilityID, CredentialAlias: c.CredentialAlias, CredentialVersion: c.CredentialVersion, WorkspaceID: c.WorkspaceID, DestinationOrigin: c.DestinationOrigin, CredentialScope: c.CredentialScope}
}

func cloneChallenge(c *Challenge) *Challenge {
	copy := *c
	copy.ObjectIDs = append([]string(nil), c.ObjectIDs...)
	copy.ObjectHashes = append([]string(nil), c.ObjectHashes...)
	if c.ApprovedAt != nil {
		at := *c.ApprovedAt
		copy.ApprovedAt = &at
	}
	if c.DeniedAt != nil {
		at := *c.DeniedAt
		copy.DeniedAt = &at
	}
	return &copy
}

// CanonicalArgs bounds and canonicalizes JSON while rejecting duplicate keys.
// UseNumber preserves integer precision in approved provider arguments.
func CanonicalArgs(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if len(raw) > 1<<20 {
		return "", fmt.Errorf("approval: arguments exceed limit")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := readValue(dec, 0)
	if err != nil {
		return "", fmt.Errorf("approval: invalid arguments: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", fmt.Errorf("approval: trailing JSON data")
	}
	if _, ok := value.(map[string]interface{}); !ok {
		return "", fmt.Errorf("approval: arguments must be an object")
	}
	canonical, err := json.Marshal(value)
	return string(canonical), err
}

func readValue(dec *json.Decoder, depth int) (interface{}, error) {
	if depth > 64 {
		return nil, fmt.Errorf("maximum JSON depth exceeded")
	}
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, compound := token.(json.Delim)
	if !compound {
		return token, nil
	}
	switch delim {
	case '{':
		value := make(map[string]interface{})
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if !ok {
				return nil, fmt.Errorf("invalid object key")
			}
			if _, exists := value[name]; exists {
				return nil, fmt.Errorf("duplicate object key")
			}
			child, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			value[name] = child
		}
		if close, err := dec.Token(); err != nil || close != json.Delim('}') {
			return nil, fmt.Errorf("invalid object")
		}
		return value, nil
	case '[':
		value := make([]interface{}, 0)
		for dec.More() {
			child, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			value = append(value, child)
		}
		if close, err := dec.Token(); err != nil || close != json.Delim(']') {
			return nil, fmt.Errorf("invalid array")
		}
		return value, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter")
	}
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
	if (c.Status == StatusPending || c.Status == StatusApproved) && time.Now().After(c.ExpiresAt) {
		c.Status = StatusExpired
	}
	return cloneChallenge(c), nil
}

// List returns all challenges (for the approval center UI).
func (e *Engine) List() []*Challenge {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	result := make([]*Challenge, 0, len(e.challenges))
	for _, c := range e.challenges {
		if (c.Status == StatusPending || c.Status == StatusApproved) && now.After(c.ExpiresAt) {
			c.Status = StatusExpired
		}
		result = append(result, cloneChallenge(c))
	}
	return result
}

// DenyWithReason marks a challenge as denied with a specific audit reason.
func (e *Engine) DenyWithReason(challengeID, reason string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.challenges[challengeID]
	if !ok {
		return fmt.Errorf("approval: challenge %q not found", challengeID)
	}
	now := time.Now()
	c.Status = StatusDenied
	c.DeniedAt = &now
	if reason != "" {
		c.Resource = fmt.Sprintf("%s [DENIED: %s]", c.Resource, reason)
	}
	return nil
}

// IsTimedOut reports if the challenge has expired.
func (e *Engine) IsTimedOut(challengeID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.challenges[challengeID]
	if !ok {
		return true
	}
	return time.Now().After(c.ExpiresAt)
}

// History returns a snapshot copy of all approval challenges for audit review.
func (e *Engine) History() []*Challenge {
	return e.List()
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
