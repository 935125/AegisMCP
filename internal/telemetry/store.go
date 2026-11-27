// Package telemetry implements secure, hash-chained SQLite audit persistence
// and live Server-Sent Event streaming for AegisMCP.
//
// SECURITY: Raw credentials, authorization headers, cookies, and confidential
// document contents are NEVER stored. Pre-persistence redaction is enforced.
// A SHA-256 hash chain over all records provides tamper-evidence for
// sequential deletions or modifications — but not against full DB replacement.
package telemetry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// EventType classifies a telemetry event.
type EventType string

const (
	EventToolCall        EventType = "TOOL_CALL"
	EventAuthDecision    EventType = "AUTH_DECISION"
	EventFlowDecision    EventType = "FLOW_DECISION"
	EventDLPScan         EventType = "DLP_SCAN"
	EventApprovalCreated EventType = "APPROVAL_CREATED"
	EventApprovalConsumed EventType = "APPROVAL_CONSUMED"
	EventBrokerExecute   EventType = "BROKER_EXECUTE"
	EventWorkerStart     EventType = "WORKER_START"
	EventWorkerStop      EventType = "WORKER_STOP"
	EventPolicyReload    EventType = "POLICY_RELOAD"
	EventSystemStartup   EventType = "SYSTEM_STARTUP"
)

// Event is a single redacted audit record.
type Event struct {
	ID               int64     `json:"id"`
	Timestamp        time.Time `json:"timestamp"`
	EventType        EventType `json:"event_type"`
	Principal        string    `json:"principal"`
	ContextID        string    `json:"context_id"`
	Tool             string    `json:"tool,omitempty"`
	Action           string    `json:"action,omitempty"`
	Resource         string    `json:"resource,omitempty"`
	Provider         string    `json:"provider,omitempty"`
	Decision         string    `json:"decision,omitempty"`
	DecisionCode     string    `json:"decision_code,omitempty"`
	RedactedReason   string    `json:"redacted_reason,omitempty"`
	ProvenanceRef    string    `json:"provenance_ref,omitempty"`
	ApprovalRef      string    `json:"approval_ref,omitempty"`
	PolicyVersion    int       `json:"policy_version,omitempty"`
	ExecutionMode    string    `json:"execution_mode,omitempty"`
	LatencyMs        int64     `json:"latency_ms,omitempty"`
	PrevHash         string    `json:"prev_hash"`
	EventHash        string    `json:"event_hash"`
	Allowed          bool      `json:"allowed"`
}

// Store is the SQLite-backed audit persistence layer.
type Store struct {
	db          *sql.DB
	mu          sync.Mutex
	subscribers map[chan<- *Event]struct{}
	subMu       sync.RWMutex
	lastHash    string
}

// Open opens or creates the SQLite audit database at the given path.
func Open(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath+"?_busy_timeout=5000&_journal_mode=WAL&_foreign_keys=on")
	if err != nil {
		return nil, fmt.Errorf("telemetry: open db: %w", err)
	}
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("telemetry: ping db: %w", err)
	}
	s := &Store{
		db:          db,
		subscribers: make(map[chan<- *Event]struct{}),
	}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("telemetry: migrate: %w", err)
	}
	// Load the last hash for chain continuity.
	if err := s.loadLastHash(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
	CREATE TABLE IF NOT EXISTS audit_events (
		id               INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp        TEXT NOT NULL,
		event_type       TEXT NOT NULL,
		principal        TEXT NOT NULL,
		context_id       TEXT,
		tool             TEXT,
		action           TEXT,
		resource         TEXT,
		provider         TEXT,
		decision         TEXT,
		decision_code    TEXT,
		redacted_reason  TEXT,
		provenance_ref   TEXT,
		approval_ref     TEXT,
		policy_version   INTEGER,
		execution_mode   TEXT,
		latency_ms       INTEGER,
		allowed          INTEGER,
		prev_hash        TEXT NOT NULL,
		event_hash       TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_timestamp ON audit_events(timestamp);
	CREATE INDEX IF NOT EXISTS idx_principal ON audit_events(principal);
	CREATE INDEX IF NOT EXISTS idx_event_type ON audit_events(event_type);
	CREATE INDEX IF NOT EXISTS idx_decision ON audit_events(decision);
	`)
	return err
}

func (s *Store) loadLastHash() error {
	var h sql.NullString
	err := s.db.QueryRow(`SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&h)
	if err == sql.ErrNoRows {
		s.lastHash = hex.EncodeToString(sha256.New().Sum(nil)) // genesis hash
		return nil
	}
	if err != nil {
		return fmt.Errorf("telemetry: load last hash: %w", err)
	}
	s.lastHash = h.String
	return nil
}

// Record persists a redacted audit event and broadcasts it to live subscribers.
func (s *Store) Record(ctx context.Context, ev *Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ev.Timestamp = time.Now().UTC()
	ev.PrevHash = s.lastHash

	// Compute event hash over canonical fields.
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%s",
		ev.Timestamp.Format(time.RFC3339Nano),
		ev.EventType, ev.Principal, ev.ContextID,
		ev.Tool, ev.Action, ev.Resource, ev.Provider,
		ev.DecisionCode, ev.Allowed, ev.PrevHash)
	sum := sha256.Sum256([]byte(canonical))
	ev.EventHash = hex.EncodeToString(sum[:])

	_, err := s.db.ExecContext(ctx, `
	INSERT INTO audit_events (
		timestamp, event_type, principal, context_id, tool, action, resource,
		provider, decision, decision_code, redacted_reason, provenance_ref,
		approval_ref, policy_version, execution_mode, latency_ms, allowed,
		prev_hash, event_hash
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.Timestamp.Format(time.RFC3339Nano),
		string(ev.EventType), ev.Principal, ev.ContextID,
		ev.Tool, ev.Action, ev.Resource, ev.Provider,
		ev.Decision, ev.DecisionCode, ev.RedactedReason,
		ev.ProvenanceRef, ev.ApprovalRef, ev.PolicyVersion,
		ev.ExecutionMode, ev.LatencyMs, boolToInt(ev.Allowed),
		ev.PrevHash, ev.EventHash,
	)
	if err != nil {
		return fmt.Errorf("telemetry: insert event: %w", err)
	}
	s.lastHash = ev.EventHash

	// Broadcast to live SSE subscribers.
	s.subMu.RLock()
	for ch := range s.subscribers {
		select {
		case ch <- ev:
		default: // non-blocking — slow subscribers are dropped
		}
	}
	s.subMu.RUnlock()
	return nil
}

// Query returns audit events matching optional filters.
func (s *Store) Query(ctx context.Context, limit int, offset int, eventType, principal string) ([]*Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	query := `SELECT id, timestamp, event_type, principal, context_id, tool, action, resource,
		provider, decision, decision_code, redacted_reason, provenance_ref, approval_ref,
		policy_version, execution_mode, latency_ms, allowed, prev_hash, event_hash
		FROM audit_events WHERE 1=1`
	var args []interface{}
	if eventType != "" {
		query += " AND event_type = ?"
		args = append(args, eventType)
	}
	if principal != "" {
		query += " AND principal = ?"
		args = append(args, principal)
	}
	query += " ORDER BY id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("telemetry: query: %w", err)
	}
	defer rows.Close()
	var events []*Event
	for rows.Next() {
		ev := &Event{}
		var tsStr string
		var allowed int
		err := rows.Scan(&ev.ID, &tsStr, &ev.EventType, &ev.Principal, &ev.ContextID,
			&ev.Tool, &ev.Action, &ev.Resource, &ev.Provider, &ev.Decision,
			&ev.DecisionCode, &ev.RedactedReason, &ev.ProvenanceRef, &ev.ApprovalRef,
			&ev.PolicyVersion, &ev.ExecutionMode, &ev.LatencyMs, &allowed,
			&ev.PrevHash, &ev.EventHash)
		if err != nil {
			return nil, fmt.Errorf("telemetry: scan row: %w", err)
		}
		ev.Timestamp, _ = time.Parse(time.RFC3339Nano, tsStr)
		ev.Allowed = allowed == 1
		events = append(events, ev)
	}
	return events, rows.Err()
}

// VerifyIntegrity checks that the hash chain is unbroken from genesis.
func (s *Store) VerifyIntegrity(ctx context.Context) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT event_type, principal, context_id, tool, action, resource, provider, decision_code, allowed, timestamp, prev_hash, event_hash FROM audit_events ORDER BY id ASC`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	prevHash := hex.EncodeToString(sha256.New().Sum(nil)) // genesis
	for rows.Next() {
		var (
			eventType, principal, contextID, tool, action, resource, provider, decisionCode, tsStr, ph, eh string
			allowed int
		)
		if err := rows.Scan(&eventType, &principal, &contextID, &tool, &action, &resource, &provider, &decisionCode, &allowed, &tsStr, &ph, &eh); err != nil {
			return false, err
		}
		if ph != prevHash {
			return false, fmt.Errorf("chain break: expected prev_hash %q got %q", prevHash, ph)
		}
		canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%t|%s",
			tsStr, eventType, principal, contextID, tool, action, resource, decisionCode, allowed == 1, ph)
		sum := sha256.Sum256([]byte(canonical))
		expected := hex.EncodeToString(sum[:])
		if eh != expected {
			return false, fmt.Errorf("hash mismatch: computed %q stored %q", expected, eh)
		}
		prevHash = eh
	}
	return true, rows.Err()
}

// Subscribe registers a channel to receive live audit events.
func (s *Store) Subscribe(ch chan<- *Event) {
	s.subMu.Lock()
	s.subscribers[ch] = struct{}{}
	s.subMu.Unlock()
}

// Unsubscribe removes a live event subscriber.
func (s *Store) Unsubscribe(ch chan<- *Event) {
	s.subMu.Lock()
	delete(s.subscribers, ch)
	s.subMu.Unlock()
}

// Close closes the underlying database connection.
func (s *Store) Close() error { return s.db.Close() }

// MarshalJSON marshals an event (helper for SSE streaming).
func (e *Event) MarshalSSE() ([]byte, error) {
	return json.Marshal(e)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
