package telemetry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrGrantExhausted = errors.New("telemetry: grant usage exhausted")

// Reservation binds one local dispatch to immutable nonsecret authority data.
// An approval ID is unique across process lifetimes, regardless of later outcome.
type Reservation struct {
	ParentOperationID string    `json:"parent_operation_id,omitempty"`
	CapabilityID      string    `json:"capability_id,omitempty"`
	GrantID           string    `json:"grant_id,omitempty"`
	GrantMaxUses      int       `json:"grant_max_uses,omitempty"`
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

type ExecutionAuthorityView struct {
	Reservation
	Outcome       string `json:"outcome"`
	RemainingUses int    `json:"remaining_uses"`
}

func (s *Store) GrantUsage(ctx context.Context, id string) (int, error) {
	if id == "" || len(id) > 256 {
		return 0, fmt.Errorf("telemetry: invalid grant identity")
	}
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM execution_reservations WHERE json_extract(binding_json,'$.grant_id')=?`, id).Scan(&count)
	return count, err
}

// RecentExecutionAuthorities exposes already-consumed single-dispatch authority
// from the existing durable reservations. No parallel grant counter is created.
// The query examines at most limit recent records, so workspace filtering may
// omit older records. An inventory entry cannot itself authorize execution.
func (s *Store) RecentExecutionAuthorities(ctx context.Context, workspace string, limit int) ([]ExecutionAuthorityView, error) {
	if workspace == "" || limit < 1 || limit > 100 {
		return nil, fmt.Errorf("telemetry: invalid authority query")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT r.execution_id,r.binding_json,r.binding_hash,i.status FROM execution_reservations r JOIN execution_intents i ON i.intent_id=r.execution_id ORDER BY r.rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]ExecutionAuthorityView, 0)
	for rows.Next() {
		var id, data, hash, status string
		if err := rows.Scan(&id, &data, &hash, &status); err != nil {
			return nil, err
		}
		digest := sha256.Sum256([]byte(data))
		var r Reservation
		if hex.EncodeToString(digest[:]) != hash || json.Unmarshal([]byte(data), &r) != nil || r.ExecutionID != id {
			return nil, fmt.Errorf("telemetry: authority integrity unavailable")
		}
		if r.WorkspaceID == workspace {
			result = append(result, ExecutionAuthorityView{Reservation: r, Outcome: status, RemainingUses: 0})
		}
	}
	return result, rows.Err()
}

func (s *Store) ReserveExecution(ctx context.Context, r Reservation) error {
	if len(r.ParentOperationID) > 128 {
		return fmt.Errorf("telemetry: invalid parent operation identity")
	}
	if r.GrantMaxUses < 0 || r.GrantMaxUses > 10000 || len(r.GrantID) > 256 || (r.GrantMaxUses > 0 && r.GrantID == "") {
		return fmt.Errorf("telemetry: invalid grant limits")
	}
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
		if r.GrantMaxUses > 0 {
			var used int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM execution_reservations WHERE json_extract(binding_json,'$.grant_id')=?`, r.GrantID).Scan(&used); err != nil {
				return fmt.Errorf("telemetry: grant usage unavailable")
			}
			if used >= r.GrantMaxUses {
				return ErrGrantExhausted
			}
		}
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
