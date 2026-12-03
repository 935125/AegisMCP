package management

import (
	"encoding/json"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
	"io"
	"net/http"
	"time"
)

func (s *Server) handleCredentialGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, 405, "GET required")
		return
	}
	if s.v == nil || s.audit == nil || s.policyEng == nil {
		s.writeError(w, 503, "grant dependencies unavailable")
		return
	}
	if workspace := r.URL.Query().Get("workspace_id"); workspace != "" && workspace != s.cfg.WorkspaceID {
		s.writeError(w, 403, "workspace query denied")
		return
	}
	type record struct {
		vault.CredentialMetadata
		Used      int  `json:"used"`
		Remaining *int `json:"remaining"`
		Active    bool `json:"active"`
	}
	records := make([]record, 0)
	policyVersion := s.policyEng.ActiveSnapshot().Version
	for _, m := range s.v.Inventory() {
		if len(records) >= 100 {
			break
		}
		if m.GrantID == "" || m.Revoked {
			continue
		}
		if m.WorkspaceID != s.cfg.WorkspaceID {
			continue
		}
		used, err := s.audit.GrantUsage(r.Context(), m.GrantID)
		if err != nil {
			s.writeError(w, 503, "grant usage unavailable")
			return
		}
		row := record{CredentialMetadata: m, Used: used, Active: m.AuthorityExpiresAt != nil && m.AuthorityExpiresAt.After(time.Now())}
		row.Active = row.Active && m.GrantPolicyVersion > 0 && m.GrantPolicyVersion == policyVersion
		if m.MaxUses > 0 {
			remaining := max(0, m.MaxUses-used)
			row.Remaining = &remaining
			row.Active = row.Active && remaining > 0
		}
		records = append(records, row)
	}
	s.writeCredentialMetadata(w, map[string]interface{}{"grants": records, "note": "Up to 100 current workspace grants shown. Uses count durable reservations, including failed/indeterminate execution. Null remaining means unlimited until expiry. Legacy authorities without grant IDs require human rebinding for finite-use grants."})
}

func (s *Server) handleGrantRevocation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, 405, "POST required")
		return
	}
	if s.v == nil || s.audit == nil || s.scanner == nil {
		s.writeError(w, 503, "grant dependencies unavailable")
		return
	}
	var input struct {
		GrantID string `json:"grant_id"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(interface{})) != io.EOF || len(input.GrantID) > 64 || input.GrantID == "" {
		s.writeError(w, 400, "invalid grant request")
		return
	}
	encoded, _ := json.Marshal(input)
	if s.scanner.Scan(string(encoded)).Blocked {
		s.writeError(w, 400, "sensitive grant metadata withheld")
		return
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	var alias string
	for _, m := range s.v.Inventory() {
		if m.GrantID == input.GrantID && !m.Revoked {
			alias = m.Alias
			break
		}
	}
	if alias == "" {
		s.writeError(w, 404, "current grant not found")
		return
	}
	if err := s.audit.Record(r.Context(), &telemetry.Event{EventType: telemetry.EventBrokerExecute, Principal: "human-admin", Resource: alias, DecisionCode: "GRANT_REVOCATION_REQUESTED", Allowed: true, ProtectionBoundary: telemetry.BoundaryBroker}); err != nil {
		s.writeError(w, 503, "audit unavailable")
		return
	}
	if err := s.v.RevokeGrant(input.GrantID); err != nil {
		s.writeError(w, 409, "grant revocation not committed")
		return
	}
	if err := s.audit.Record(r.Context(), &telemetry.Event{EventType: telemetry.EventBrokerExecute, Principal: "human-admin", Resource: alias, DecisionCode: "GRANT_REVOKED", RedactedReason: input.GrantID, Allowed: true, ProtectionBoundary: telemetry.BoundaryBroker}); err != nil {
		s.writeError(w, 503, "grant revoked; audit confirmation unavailable")
		return
	}
	s.writeJSON(w, 200, map[string]string{"status": "locally revoked", "grant_id": input.GrantID})
}
