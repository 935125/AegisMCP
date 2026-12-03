// Package identity provides trusted identity, session lifecycle, and authorization context management for AegisMCP 4.0.
package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
	"time"
)

// SessionState represents the lifecycle status of an authorization session.
type SessionState string

const (
	SessionActive  SessionState = "active"
	SessionRevoked SessionState = "revoked"
	SessionExpired SessionState = "expired"
)

// ProcessIdentity encapsulates OS-level verified process attributes.
type ProcessIdentity struct {
	PID            int    `json:"pid"`
	PPID           int    `json:"ppid"`
	ExecutablePath string `json:"executable_path"`
	ExecutableHash string `json:"executable_hash"` // SHA-256 of the executable binary
	IntegrityLevel string `json:"integrity_level"` // e.g. "Medium", "High", "Restricted"
}

// CurrentProcessIdentity captures the current running process's OS identity.
func CurrentProcessIdentity() ProcessIdentity {
	exePath, _ := os.Executable()
	var exeHash string
	if data, err := os.ReadFile(exePath); err == nil && len(data) > 0 {
		sum := sha256.Sum256(data)
		exeHash = hex.EncodeToString(sum[:])
	}
	return ProcessIdentity{
		PID:            os.Getpid(),
		PPID:           os.Getppid(),
		ExecutablePath: exePath,
		ExecutableHash: exeHash,
		IntegrityLevel: "unverified",
	}
}

// RuntimeIdentity is the fine-grained identity envelope required by AegisMCP 4.0.
// It separates logical agent identity from verified OS process identity.
type RuntimeIdentity struct {
	AgentID         string          `json:"agent_id"`
	AgentInstanceID string          `json:"agent_instance_id"`
	TransportID     string          `json:"transport_id"` // "stdio", "http-sse", "loopback-ipc"
	WorkerID        string          `json:"worker_id,omitempty"`
	Process         ProcessIdentity `json:"process"`
	CapabilityID    string          `json:"capability_id,omitempty"`
	WorkspaceID     string          `json:"workspace_id"`
	ExecutionID     string          `json:"execution_id"`
	PolicyVersion   int             `json:"policy_version"`
}

// RevocationRecord stores auditable metadata for a revoked session.
type RevocationRecord struct {
	RevokedAt time.Time `json:"revoked_at"`
	Reason    string    `json:"reason"`
}

// SessionManager manages active, expired, and revoked authorization sessions,
// ensuring taint continuity across reconnects while preventing cross-session spoofing.
type SessionManager struct {
	mu          sync.RWMutex
	contexts    map[string]*AuthorizationContext
	revocations map[string]*RevocationRecord
	identities  map[string]*RuntimeIdentity
	secrets     map[string][]byte
}

// NewSessionManager creates a new SessionManager.
func NewSessionManager() *SessionManager {
	return &SessionManager{
		contexts:    make(map[string]*AuthorizationContext),
		revocations: make(map[string]*RevocationRecord),
		identities:  make(map[string]*RuntimeIdentity),
		secrets:     make(map[string][]byte),
	}
}

// CreateSession generates a cryptographically random runtime session identifier,
// registers the associated AuthorizationContext and RuntimeIdentity, and enforces server control.
func (sm *SessionManager) CreateSession(ident RuntimeIdentity, principalID, principalName string, ttl time.Duration) (*AuthorizationContext, error) {
	if principalID == "" {
		return nil, fmt.Errorf("identity: principalID is required")
	}
	if ident.WorkspaceID == "" {
		return nil, fmt.Errorf("identity: workspaceID is required")
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("identity: random generation failed: %w", err)
	}
	sessionID := "ses_" + hex.EncodeToString(raw)

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("identity: resumption secret generation failed: %w", err)
	}

	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()

	ac := &AuthorizationContext{
		ID:          sessionID,
		WorkspaceID: ident.WorkspaceID,
		Principal: &Principal{
			ID:   principalID,
			Name: principalName,
			Tags: []string{"session-managed", ident.TransportID},
		},
		CreatedAt:           now,
		ExpiresAt:           now.Add(ttl),
		TaintClassification: ClassPublic,
	}

	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.contexts[sessionID] = ac
	sm.identities[sessionID] = &ident
	sm.secrets[sessionID] = secret

	return ac, nil
}

// GetSession retrieves an active session, verifying it is neither expired nor revoked.
func (sm *SessionManager) GetSession(sessionID string) (*AuthorizationContext, *RuntimeIdentity, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	if rec, revoked := sm.revocations[sessionID]; revoked {
		return nil, nil, fmt.Errorf("SESSION_REVOKED: session %q was revoked at %s (%s)", sessionID, rec.RevokedAt.Format(time.RFC3339), rec.Reason)
	}

	ac, exists := sm.contexts[sessionID]
	if !exists {
		return nil, nil, fmt.Errorf("SESSION_NOT_FOUND: session %q does not exist", sessionID)
	}

	if ac.IsExpired() {
		return nil, nil, fmt.Errorf("SESSION_EXPIRED: session %q expired at %s", sessionID, ac.ExpiresAt.Format(time.RFC3339))
	}

	ident := sm.identities[sessionID]
	if ident == nil {
		return nil, nil, fmt.Errorf("identity: session identity unavailable")
	}
	snapshot := *ident
	return ac, &snapshot, nil
}

// Revoke marks a session as revoked, permanently invalidating any future operations.
func (sm *SessionManager) Revoke(sessionID, reason string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if _, exists := sm.contexts[sessionID]; !exists {
		return fmt.Errorf("identity: cannot revoke unknown session %q", sessionID)
	}

	if reason == "" {
		reason = "Administrative revocation"
	}

	sm.revocations[sessionID] = &RevocationRecord{
		RevokedAt: time.Now().UTC(),
		Reason:    reason,
	}
	return nil
}

// IssueResumptionTicket generates a signed cryptographic resumption token for an active session.
func (sm *SessionManager) IssueResumptionTicket(sessionID string) (string, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	secret, exists := sm.secrets[sessionID]
	if !exists {
		return "", fmt.Errorf("identity: session %q has no resumption secret", sessionID)
	}
	ac, exists := sm.contexts[sessionID]
	if !exists {
		return "", fmt.Errorf("identity: session %q not found", sessionID)
	}
	ident := sm.identities[sessionID]
	workspaceID := ""
	if ident != nil {
		workspaceID = ident.WorkspaceID
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(sessionID + "|" + ac.Principal.ID + "|" + workspaceID + "|" + ac.CreatedAt.Format(time.RFC3339Nano)))
	return "tkt_" + hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyResumptionTicket cryptographically verifies an HMAC-SHA256 resumption token.
func (sm *SessionManager) VerifyResumptionTicket(sessionID, ticket string) error {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	secret, exists := sm.secrets[sessionID]
	if !exists {
		return fmt.Errorf("SESSION_NOT_FOUND: session %q has no resumption secret", sessionID)
	}
	ac, exists := sm.contexts[sessionID]
	if !exists {
		return fmt.Errorf("SESSION_NOT_FOUND: session %q does not exist", sessionID)
	}
	ident := sm.identities[sessionID]
	workspaceID := ""
	if ident != nil {
		workspaceID = ident.WorkspaceID
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(sessionID + "|" + ac.Principal.ID + "|" + workspaceID + "|" + ac.CreatedAt.Format(time.RFC3339Nano)))
	expected := "tkt_" + hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(ticket), []byte(expected)) {
		return fmt.Errorf("INVALID_RESUMPTION_TICKET: cryptographic verification failed for session %q", sessionID)
	}
	return nil
}

// ResumeSessionWithTicket resumes an active session verifying both cryptographic ticket possession
// and matching principal/workspace bindings.
func (sm *SessionManager) ResumeSessionWithTicket(sessionID, ticket, expectedPrincipal, expectedWorkspace string) (*AuthorizationContext, error) {
	if err := sm.VerifyResumptionTicket(sessionID, ticket); err != nil {
		return nil, err
	}
	return sm.ResumeSession(sessionID, expectedPrincipal, expectedWorkspace)
}

// ResumeSession supports reconnect taint survival. When an agent reconnects presenting an
// existing session token, it verifies that the principal and workspace match exactly,
// that the session is neither revoked nor expired, and returns the continuing context
// with its accumulated taint intact.
func (sm *SessionManager) ResumeSession(sessionID, expectedPrincipal, expectedWorkspace string) (*AuthorizationContext, error) {
	ac, ident, err := sm.GetSession(sessionID)
	if err != nil {
		return nil, err
	}

	if ac.Principal.ID != expectedPrincipal {
		return nil, fmt.Errorf("SECURITY_VIOLATION: session %q belongs to principal %q, not %q", sessionID, ac.Principal.ID, expectedPrincipal)
	}

	if ident != nil && ident.WorkspaceID != expectedWorkspace {
		return nil, fmt.Errorf("SECURITY_VIOLATION: session %q is bound to workspace %q, not %q", sessionID, ident.WorkspaceID, expectedWorkspace)
	}

	return ac, nil
}

// ActiveSessionCount returns the number of unexpired, non-revoked sessions.
func (sm *SessionManager) ActiveSessionCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	count := 0
	for id, ac := range sm.contexts {
		if _, revoked := sm.revocations[id]; !revoked && !ac.IsExpired() {
			count++
		}
	}
	return count
}
