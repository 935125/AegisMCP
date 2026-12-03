// Package telemetry implements secure, hash-chained SQLite audit persistence,
// execution-intent pre-logging, crash recovery reconciliation, and live SSE streaming.
//
// SECURITY INVARIANTS:
//  1. Raw credentials, authorization headers, cookies, and confidential document
//     contents are NEVER stored in telemetry. Redaction is enforced prior to persistence.
//  2. Every sensitive mutation records a durable EXECUTION_INTENT record before dispatch.
//  3. Post-execution outcomes are reconciled. If a crash occurs, startup reconciliation
//     detects incomplete operations and marks them INDETERMINATE (fail-closed auditing).
//  4. A SHA-256 hash chain over all records provides tamper-evidence for sequential modifications.
package telemetry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// EventType classifies a telemetry event.
type EventType string

const (
	EventToolCall         EventType = "TOOL_CALL"
	EventAuthDecision     EventType = "AUTH_DECISION"
	EventFlowDecision     EventType = "FLOW_DECISION"
	EventDLPScan          EventType = "DLP_SCAN"
	EventApprovalCreated  EventType = "APPROVAL_CREATED"
	EventApprovalConsumed EventType = "APPROVAL_CONSUMED"
	EventExecutionIntent  EventType = "EXECUTION_INTENT"
	EventExecutionOutcome EventType = "EXECUTION_OUTCOME"
	EventBrokerExecute    EventType = "BROKER_EXECUTE"
	EventWorkerStart      EventType = "WORKER_START"
	EventWorkerStop       EventType = "WORKER_STOP"
	EventPolicyReload     EventType = "POLICY_RELOAD"
	EventSystemStartup    EventType = "SYSTEM_STARTUP"
	EventCrashRecovery    EventType = "CRASH_RECOVERY"
)

// ProtectionBoundary identifies which security boundary mediated the event.
type ProtectionBoundary string

const (
	BoundaryGateway   ProtectionBoundary = "BOUNDARY_A_GATEWAY"
	BoundaryBroker    ProtectionBoundary = "BOUNDARY_B_BROKER"
	BoundaryContainer ProtectionBoundary = "BOUNDARY_C_CONTAINER"
	BoundaryHost      ProtectionBoundary = "BOUNDARY_D_HOST"
)

// Event is a single redacted audit record.
type Event struct {
	ID                 int64              `json:"id"`
	Timestamp          time.Time          `json:"timestamp"`
	EventType          EventType          `json:"event_type"`
	Principal          string             `json:"principal"`
	ContextID          string             `json:"context_id"`
	Tool               string             `json:"tool,omitempty"`
	Action             string             `json:"action,omitempty"`
	Resource           string             `json:"resource,omitempty"`
	Provider           string             `json:"provider,omitempty"`
	Decision           string             `json:"decision,omitempty"`
	DecisionCode       string             `json:"decision_code,omitempty"`
	RedactedReason     string             `json:"redacted_reason,omitempty"`
	ProvenanceRef      string             `json:"provenance_ref,omitempty"`
	ApprovalRef        string             `json:"approval_ref,omitempty"`
	PolicyVersion      int                `json:"policy_version,omitempty"`
	ExecutionMode      string             `json:"execution_mode,omitempty"`
	LatencyMs          int64              `json:"latency_ms,omitempty"`
	PrevHash           string             `json:"prev_hash"`
	EventHash          string             `json:"event_hash"`
	Allowed            bool               `json:"allowed"`
	HashVersion        int                `json:"hash_version"`
	ProtectionBoundary ProtectionBoundary `json:"protection_boundary,omitempty"`
}

// ExecutionIntent represents a durable pre-write record.
type ExecutionIntent struct {
	IntentID     string     `json:"intent_id"`
	CreatedAt    time.Time  `json:"created_at"`
	Principal    string     `json:"principal"`
	Tool         string     `json:"tool"`
	Action       string     `json:"action"`
	Resource     string     `json:"resource"`
	Status       string     `json:"status"` // PENDING, COMPLETED, FAILED, INDETERMINATE
	ReconciledAt *time.Time `json:"reconciled_at,omitempty"`
	ErrorReason  string     `json:"error_reason,omitempty"`
}

// Store is the SQLite-backed audit persistence layer.
type Store struct {
	db          *sql.DB
	mu          sync.Mutex
	subscribers map[chan<- *Event]struct{}
	subMu       sync.RWMutex
	lastHash    string
	pending     []*Event // guarded by mu, published only after transaction commit
}

// Open opens or creates the SQLite audit database at the given path.
func Open(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("telemetry: open db: %w", err)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("telemetry: ping db: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("telemetry: durability configuration: %w", err)
	}
	s := &Store{
		db:          db,
		subscribers: make(map[chan<- *Event]struct{}),
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("telemetry: migrate: %w", err)
	}
	if err := s.loadLastHash(); err != nil {
		db.Close()
		return nil, err
	}
	// Reconcile any orphaned intents from an earlier unexpected shutdown.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ok, err := s.VerifyIntegrity(ctx); err != nil || !ok {
		db.Close()
		return nil, fmt.Errorf("telemetry: startup integrity verification failed: %v", err)
	}
	if err := s.VerifyReservations(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := s.ReconcilePendingIntents(ctx); err != nil {
		db.Close()
		return nil, err
	}

	return s, nil
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
	CREATE TABLE IF NOT EXISTS audit_events (
		id                  INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp           TEXT NOT NULL,
		event_type          TEXT NOT NULL,
		principal           TEXT NOT NULL,
		context_id          TEXT,
		tool                TEXT,
		action              TEXT,
		resource            TEXT,
		provider            TEXT,
		decision            TEXT,
		decision_code       TEXT,
		redacted_reason     TEXT,
		provenance_ref      TEXT,
		approval_ref        TEXT,
		policy_version      INTEGER,
		execution_mode      TEXT,
		latency_ms          INTEGER,
		allowed             INTEGER,
		prev_hash           TEXT NOT NULL,
		event_hash          TEXT NOT NULL,
		hash_version        INTEGER NOT NULL DEFAULT 1,
		protection_boundary TEXT NOT NULL DEFAULT 'BOUNDARY_A_GATEWAY'
	);
	CREATE INDEX IF NOT EXISTS idx_timestamp ON audit_events(timestamp);
	CREATE INDEX IF NOT EXISTS idx_principal ON audit_events(principal);
	CREATE INDEX IF NOT EXISTS idx_event_type ON audit_events(event_type);
	CREATE INDEX IF NOT EXISTS idx_decision ON audit_events(decision);

	CREATE TABLE IF NOT EXISTS execution_intents (
		intent_id        TEXT PRIMARY KEY,
		created_at       TEXT NOT NULL,
		principal        TEXT NOT NULL,
		tool             TEXT NOT NULL,
		action           TEXT NOT NULL,
		resource         TEXT NOT NULL,
		status           TEXT NOT NULL,
		reconciled_at    TEXT,
		error_reason     TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_intent_status ON execution_intents(status);
	CREATE TABLE IF NOT EXISTS execution_reservations (
		execution_id TEXT PRIMARY KEY,
		approval_id TEXT UNIQUE,
		binding_json TEXT NOT NULL,
		binding_hash TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_reservation_grant ON execution_reservations(json_extract(binding_json,'$.grant_id'));
	CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		applied_at TEXT NOT NULL
	);
	INSERT OR IGNORE INTO schema_migrations(version,name,applied_at) VALUES(1,'agentvault_reservation_grant_index',datetime('now'));
	`)
	if err != nil {
		return err
	}
	rows, err := s.db.Query(`PRAGMA table_info(audit_events)`)
	if err != nil {
		return err
	}
	foundHashVersion := false
	foundBoundary := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var def interface{}
		if err := rows.Scan(&cid, &name, &typ, &notnull, &def, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "hash_version" {
			foundHashVersion = true
		}
		if name == "protection_boundary" {
			foundBoundary = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if !foundHashVersion {
		if _, err = s.db.Exec(`ALTER TABLE audit_events ADD COLUMN hash_version INTEGER NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	if !foundBoundary {
		if _, err = s.db.Exec(`ALTER TABLE audit_events ADD COLUMN protection_boundary TEXT NOT NULL DEFAULT 'BOUNDARY_A_GATEWAY'`); err != nil {
			return err
		}
	}
	return nil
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
	if ev == nil {
		return fmt.Errorf("telemetry: nil event")
	}
	copyEvent := *ev
	return s.transaction(ctx, func(tx *sql.Tx) error { return s.appendEvent(ctx, tx, &copyEvent) })
}

func (s *Store) transaction(ctx context.Context, fn func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s.pending = nil
	defer func() { s.pending = nil }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	for _, ev := range s.pending {
		for ch := range s.subscribers {
			copyEvent := *ev
			select {
			case ch <- &copyEvent:
			default:
			}
		}
	}
	return nil
}

func (s *Store) appendEvent(ctx context.Context, tx *sql.Tx, ev *Event) error {
	var previous string
	err := tx.QueryRowContext(ctx, `SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&previous)
	if err == sql.ErrNoRows {
		previous = hex.EncodeToString(sha256.New().Sum(nil))
	} else if err != nil {
		return err
	}

	if ev.ProtectionBoundary == "" {
		switch ev.EventType {
		case EventBrokerExecute:
			ev.ProtectionBoundary = BoundaryBroker
		case EventWorkerStart, EventWorkerStop:
			ev.ProtectionBoundary = BoundaryContainer
		default:
			ev.ProtectionBoundary = BoundaryGateway
		}
	}

	ev.Timestamp = time.Now().UTC()
	ev.PrevHash = previous
	ev.HashVersion = 2

	sum := sha256.Sum256(canonicalEvent(ev))
	ev.EventHash = hex.EncodeToString(sum[:])

	res, err := tx.ExecContext(ctx, `
	INSERT INTO audit_events (
		timestamp, event_type, principal, context_id, tool, action, resource,
		provider, decision, decision_code, redacted_reason, provenance_ref,
		approval_ref, policy_version, execution_mode, latency_ms, allowed,
		prev_hash, event_hash, hash_version, protection_boundary
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.Timestamp.Format(time.RFC3339Nano),
		string(ev.EventType), ev.Principal, ev.ContextID,
		ev.Tool, ev.Action, ev.Resource, ev.Provider,
		ev.Decision, ev.DecisionCode, ev.RedactedReason,
		ev.ProvenanceRef, ev.ApprovalRef, ev.PolicyVersion,
		ev.ExecutionMode, ev.LatencyMs, boolToInt(ev.Allowed),
		ev.PrevHash, ev.EventHash, ev.HashVersion,
		string(ev.ProtectionBoundary),
	)
	if err != nil {
		return fmt.Errorf("telemetry: insert event: %w", err)
	}
	ev.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	s.pending = append(s.pending, ev)
	return nil
}

func canonicalEvent(ev *Event) []byte {
	c := *ev
	c.ID = 0
	c.EventHash = ""
	b, _ := json.Marshal(c)
	return b
}

// RecordIntent persists a durable pre-write intent record before provider execution.
func (s *Store) RecordIntent(ctx context.Context, intentID, principal, tool, action, resource string) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		_, err := tx.ExecContext(ctx, `
	INSERT INTO execution_intents (intent_id, created_at, principal, tool, action, resource, status)
	VALUES (?, ?, ?, ?, ?, ?, 'PENDING')`,
			intentID, now, principal, tool, action, resource)
		if err != nil {
			return fmt.Errorf("telemetry: record intent: %w", err)
		}

		return s.appendEvent(ctx, tx, &Event{
			EventType:          EventExecutionIntent,
			Principal:          principal,
			Tool:               tool,
			Action:             action,
			Resource:           resource,
			DecisionCode:       "INTENT_RECORDED",
			RedactedReason:     fmt.Sprintf("Pre-execution intent %s recorded durably.", intentID),
			Allowed:            true,
			ProtectionBoundary: BoundaryBroker,
		})
	})
}

// ReconcileOutcome updates an execution intent with its final outcome.
func (s *Store) ReconcileOutcome(ctx context.Context, intentID, status, errReason string) error {
	if status != "COMPLETED" && status != "FAILED" && status != "INDETERMINATE" {
		return fmt.Errorf("telemetry: invalid outcome")
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		res, err := tx.ExecContext(ctx, `
	UPDATE execution_intents SET status = ?, reconciled_at = ?, error_reason = ?
	WHERE intent_id = ? AND status = 'PENDING'`, status, now, errReason, intentID)
		if err != nil {
			return fmt.Errorf("telemetry: reconcile intent: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("telemetry: missing or already completed intent")
		}

		return s.appendEvent(ctx, tx, &Event{
			EventType:          EventExecutionOutcome,
			Principal:          "system",
			DecisionCode:       status,
			RedactedReason:     fmt.Sprintf("Intent %s outcome reconciled: %s (%s)", intentID, status, errReason),
			Allowed:            status == "COMPLETED",
			ProtectionBoundary: BoundaryBroker,
		})
	})
}

// ReconcilePendingIntents identifies operations interrupted by crash/restart
// and marks them INDETERMINATE, returning the count of reconciled operations.
func (s *Store) ReconcilePendingIntents(ctx context.Context) (int, error) {
	affected := int64(0)
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		res, err := tx.ExecContext(ctx, `
	UPDATE execution_intents
	SET status = 'INDETERMINATE', reconciled_at = ?, error_reason = 'Interrupted by process termination; crash recovered'
	WHERE status = 'PENDING'`, now)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		if err != nil {
			return err
		}
		if affected > 0 {
			return s.appendEvent(ctx, tx, &Event{
				EventType:          EventCrashRecovery,
				Principal:          "system",
				DecisionCode:       "CRASH_RECONCILED",
				RedactedReason:     fmt.Sprintf("%d pending execution intents reconciled after crash/restart.", affected),
				Allowed:            false,
				ProtectionBoundary: BoundaryBroker,
			})
		}
		return nil
	})
	return int(affected), err
}

// Query returns audit events matching optional filters.
func (s *Store) Query(ctx context.Context, limit int, offset int, eventType, principal string) ([]*Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	query := `SELECT id, timestamp, event_type, principal, context_id, tool, action, resource,
		provider, decision, decision_code, redacted_reason, provenance_ref, approval_ref,
		policy_version, execution_mode, latency_ms, allowed, prev_hash, event_hash, hash_version, protection_boundary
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
		var boundaryStr string
		err := rows.Scan(&ev.ID, &tsStr, &ev.EventType, &ev.Principal, &ev.ContextID,
			&ev.Tool, &ev.Action, &ev.Resource, &ev.Provider, &ev.Decision,
			&ev.DecisionCode, &ev.RedactedReason, &ev.ProvenanceRef, &ev.ApprovalRef,
			&ev.PolicyVersion, &ev.ExecutionMode, &ev.LatencyMs, &allowed,
			&ev.PrevHash, &ev.EventHash, &ev.HashVersion, &boundaryStr)
		if err != nil {
			return nil, fmt.Errorf("telemetry: scan row: %w", err)
		}
		ev.Timestamp, _ = time.Parse(time.RFC3339Nano, tsStr)
		ev.Allowed = allowed == 1
		ev.ProtectionBoundary = ProtectionBoundary(boundaryStr)
		events = append(events, ev)
	}
	return events, rows.Err()
}

// VerifyIntegrity checks that the hash chain is unbroken from genesis.
func (s *Store) VerifyIntegrity(ctx context.Context) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, timestamp, event_type, principal, context_id, tool, action, resource,
	provider, decision, decision_code, redacted_reason, provenance_ref, approval_ref,
	policy_version, execution_mode, latency_ms, allowed, prev_hash, event_hash, hash_version, protection_boundary FROM audit_events ORDER BY id ASC`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	prevHash := hex.EncodeToString(sha256.New().Sum(nil)) // genesis
	for rows.Next() {
		var tsStr string
		var allowed int
		var boundaryStr string
		ev := &Event{}
		if err := rows.Scan(&ev.ID, &tsStr, &ev.EventType, &ev.Principal, &ev.ContextID, &ev.Tool, &ev.Action, &ev.Resource,
			&ev.Provider, &ev.Decision, &ev.DecisionCode, &ev.RedactedReason, &ev.ProvenanceRef, &ev.ApprovalRef,
			&ev.PolicyVersion, &ev.ExecutionMode, &ev.LatencyMs, &allowed, &ev.PrevHash, &ev.EventHash, &ev.HashVersion, &boundaryStr); err != nil {
			return false, err
		}
		ev.ProtectionBoundary = ProtectionBoundary(boundaryStr)
		var parseErr error
		ev.Timestamp, parseErr = time.Parse(time.RFC3339Nano, tsStr)
		if parseErr != nil || (allowed != 0 && allowed != 1) {
			return false, fmt.Errorf("telemetry: invalid event encoding")
		}
		ev.Allowed = allowed == 1
		if ev.PrevHash != prevHash {
			return false, fmt.Errorf("telemetry: audit chain break")
		}
		canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%s",
			tsStr, ev.EventType, ev.Principal, ev.ContextID, ev.Tool, ev.Action, ev.Resource, ev.Provider, ev.DecisionCode, ev.Allowed, ev.PrevHash)
		data := []byte(canonical)
		if ev.HashVersion == 2 {
			data = canonicalEvent(ev)
		} else if ev.HashVersion != 1 {
			return false, fmt.Errorf("telemetry: unsupported audit hash version")
		}
		sum := sha256.Sum256(data)
		expected := hex.EncodeToString(sum[:])
		if ev.EventHash != expected {
			return false, fmt.Errorf("telemetry: audit hash mismatch")
		}
		prevHash = ev.EventHash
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
// DB returns the underlying SQLite connection for shared schema access.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) Close() error { return s.db.Close() }

// ExportRedactedJSON queries up to limit audit events and writes them as formatted JSON to w.
func (s *Store) ExportRedactedJSON(ctx context.Context, w io.Writer, limit int) error {
	events, err := s.Query(ctx, limit, 0, "", "")
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(events)
}

// MarshalSSE marshals an event for SSE live transmission.
func (e *Event) MarshalSSE() ([]byte, error) {
	return json.Marshal(e)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
