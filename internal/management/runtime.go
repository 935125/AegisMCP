package management

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/intern_ali/aegismcp/internal/destination"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

func (s *Server) SetRuntimeContext(auth *identity.AuthorizationContext, scan *scanner.Scanner, inventory []proxy.ServerRegistration) {
	s.runtimeContext = auth
	s.scanner = scan
	s.inventory = inventory
}
func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, 405, "GET required")
		return
	}
	s.writeJSON(w, 200, map[string]interface{}{"servers": s.inventory, "providers": []map[string]interface{}{{"name": "github", "tool": "aegis_github", "origin": "https://api.github.com", "active": true, "credential_authority_required": true}}, "workspace_id": s.cfg.WorkspaceID, "isolation": "cooperative; native network enforcement unavailable"})
}
func (s *Server) handleVaultAuthority(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, 405, "POST required")
		return
	}
	if s.runtimeContext == nil || s.runtimeContext.Principal == nil || s.scanner == nil || s.audit == nil || s.v == nil || s.policyEng == nil {
		s.writeError(w, 503, "trusted administration dependencies unavailable")
		return
	}
	var request struct {
		Alias        string    `json:"alias"`
		Tool         string    `json:"tool"`
		Origin       string    `json:"origin"`
		Resources    []string  `json:"resources"`
		ExpiresAt    time.Time `json:"expires_at"`
		MaxUses      *int      `json:"max_uses"`
		CapabilityID string    `json:"capability_id"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(interface{})) != io.EOF {
		s.writeError(w, 400, "invalid authority request")
		return
	}
	encoded, _ := json.Marshal(request)
	if s.scanner.Scan(string(encoded)).Blocked {
		s.writeError(w, 400, "sensitive authority metadata withheld")
		return
	}
	if request.Origin != "mock://mockapi" || !s.cfg.Demo.Enabled {
		target, err := destination.Parse(request.Origin)
		if err != nil || target.Origin != request.Origin || target.Path != "/" {
			s.writeError(w, 400, "canonical approved origin required")
			return
		}
	}
	auth := s.runtimeContext
	if auth.IsExpired() {
		s.writeError(w, 403, "authorization context expired")
		return
	}
	if request.ExpiresAt.After(auth.ExpiresAt) {
		request.ExpiresAt = auth.ExpiresAt
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if err := s.audit.Record(r.Context(), &telemetry.Event{EventType: telemetry.EventBrokerExecute, Principal: "human-admin", ContextID: auth.ID, DecisionCode: "CREDENTIAL_AUTHORITY_REQUESTED", Resource: request.Alias, Allowed: true, ProtectionBoundary: telemetry.BoundaryBroker}); err != nil {
		s.writeError(w, 503, "audit unavailable")
		return
	}
	grant := vault.Authority{Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: auth.WorkspaceID, Tool: request.Tool, Origin: request.Origin, Resources: request.Resources, ExpiresAt: request.ExpiresAt}
	grant.PolicyVersion = s.policyEng.ActiveSnapshot().Version
	grant.CapabilityID = request.CapabilityID
	grant.MaxUses = 1
	if request.MaxUses != nil {
		grant.MaxUses = *request.MaxUses
	}
	if err := s.v.SetAuthority(request.Alias, grant); err != nil {
		s.writeError(w, 400, "authority configuration rejected")
		return
	}
	meta, err := s.v.GetMetadata(request.Alias)
	if err != nil {
		s.writeError(w, 503, "credential metadata unavailable")
		return
	}
	s.writeJSON(w, 200, map[string]interface{}{"status": "authorized", "alias": request.Alias, "version": meta.Version, "workspace_id": auth.WorkspaceID, "context_id": auth.ID})
}
