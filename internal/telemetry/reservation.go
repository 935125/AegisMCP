package telemetry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Reservation binds one local dispatch to immutable nonsecret authority data.
// An approval ID is unique across process lifetimes, regardless of later outcome.
type Reservation struct {
	ExecutionID       string    `json:"execution_id"`
	ApprovalID        string    `json:"approval_id,omitempty"`
	Principal         string    `json:"principal"`
	ContextID         string    `json:"context_id"`
	WorkspaceID       string    `json:"workspace_id"`
	Tool              string    `json:"tool"`
	Provider          string    `json:"provider"`
	Action            string    `json:"action"`
	Resource          string    `json:"resource"`
	Origin            string    `json:"origin"`
	Path              string    `json:"path,omitempty"`
	Method            string    `json:"method,omitempty"`
	CredentialAlias   string    `json:"credential_alias,omitempty"`
	CredentialScope   string    `json:"credential_scope,omitempty"`
	ArgsDigest        string    `json:"args_digest"`
	CredentialVersion uint64    `json:"credential_version"`
	PolicyVersion     int       `json:"policy_version"`
	ExpiresAt         time.Time `json:"expires_at"`
}

func (s *Store) ReserveExecution(ctx context.Context, r Reservation) error {
	if r.ExecutionID == "" || r.Principal == "" || r.ContextID == "" || r.WorkspaceID == "" || len(r.ArgsDigest) != 64 || r.PolicyVersion <= 0 || !r.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("telemetry: incomplete execution authority")
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(encoded)
	hash := hex.EncodeToString(digest[:])
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var approvalID interface{}
		if r.ApprovalID != "" {
			approvalID = r.ApprovalID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO execution_reservations(execution_id,approval_id,binding_json,binding_hash) VALUES(?,?,?,?)`, r.ExecutionID, approvalID, string(encoded), hash); err != nil {
			return fmt.Errorf("telemetry: execution identity or approval already reserved, or storage unavailable")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO execution_intents(intent_id,created_at,principal,tool,action,resource,status) VALUES(?,?,?,?,?,?,'PENDING')`, r.ExecutionID, time.Now().UTC().Format(time.RFC3339Nano), r.Principal, r.Tool, r.Action, r.Resource); err != nil {
			return err
		}
		return s.appendEvent(ctx, tx, &Event{EventType: EventExecutionIntent, Principal: r.Principal, ContextID: r.ContextID, Tool: r.Tool, Provider: r.Provider, Action: r.Action, Resource: r.Resource,
			DecisionCode: "EXECUTION_RESERVED", RedactedReason: r.ExecutionID + ":" + hash, ApprovalRef: r.ApprovalID, PolicyVersion: r.PolicyVersion, Allowed: true, ProtectionBoundary: BoundaryBroker})
	})
}

// VerifyReservations checks immutable rows against hash-chained intent events.
// It cannot resist replacement of the whole local DB plus its chain/checkpoints.
func (s *Store) VerifyReservations(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT execution_id,approval_id,binding_json,binding_hash FROM execution_reservations`)
	if err != nil {
		return err
	}
	bindings := make(map[string]string)
	for rows.Next() {
		var id, data, hash string
		var approvalID sql.NullString
		if err := rows.Scan(&id, &approvalID, &data, &hash); err != nil {
			rows.Close()
			return err
		}
		digest := sha256.Sum256([]byte(data))
		if hex.EncodeToString(digest[:]) != hash {
			rows.Close()
			return fmt.Errorf("telemetry: reservation integrity failure")
		}
		var r Reservation
		if json.Unmarshal([]byte(data), &r) != nil || r.ExecutionID != id || r.ApprovalID != approvalID.String {
			rows.Close()
			return fmt.Errorf("telemetry: invalid reservation")
		}
		bindings[id+":"+hash] = id
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT redacted_reason FROM audit_events WHERE decision_code='EXECUTION_RESERVED' ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var evidence string
		if err := rows.Scan(&evidence); err != nil {
			return err
		}
		if _, ok := bindings[evidence]; !ok {
			return fmt.Errorf("telemetry: reservation missing or substituted")
		}
		delete(bindings, evidence)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(bindings) != 0 {
		return fmt.Errorf("telemetry: reservation lacks intent evidence")
	}
	return nil
}
