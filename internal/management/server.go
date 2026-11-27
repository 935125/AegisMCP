// Package management implements the local AegisMCP Management API.
//
// SECURITY:
// - Bound to 127.0.0.1 by default.
// - Requires Bearer token authentication on all endpoints.
// - Enforces strict Origin validation for state-modifying requests.
// - Sets security response headers on all responses.
// - Never exposes agent-accessible approval or policy-activation endpoints via MCP tools.
package management

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Server is the HTTP management API server.
type Server struct {
	cfg        *config.Config
	token      string // management bearer token
	policyEng  *policy.Engine
	provStore  *provenance.Store
	approvalEng *approval.Engine
	audit      *telemetry.Store
	v          *vault.Vault
	mux        *http.ServeMux
}

// New creates a management Server.
func New(
	cfg *config.Config,
	token string,
	pol *policy.Engine,
	prov *provenance.Store,
	appr *approval.Engine,
	audit *telemetry.Store,
	v *vault.Vault,
) *Server {
	s := &Server{
		cfg:         cfg,
		token:       token,
		policyEng:   pol,
		provStore:   prov,
		approvalEng: appr,
		audit:       audit,
		v:           v,
		mux:         http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/status", s.auth(s.handleStatus))
	s.mux.HandleFunc("/api/v1/events", s.auth(s.handleEvents))
	s.mux.HandleFunc("/api/v1/events/stream", s.auth(s.handleEventsStream))
	s.mux.HandleFunc("/api/v1/policies", s.auth(s.handlePolicies))
	s.mux.HandleFunc("/api/v1/policies/validate", s.auth(s.handlePolicyValidate))
	s.mux.HandleFunc("/api/v1/approvals", s.auth(s.handleApprovals))
	s.mux.HandleFunc("/api/v1/approvals/", s.auth(s.handleApprovalAction))
	s.mux.HandleFunc("/api/v1/provenance/", s.auth(s.handleProvenanceLookup))
	s.mux.HandleFunc("/api/v1/metrics", s.auth(s.handleMetrics))
	s.mux.HandleFunc("/api/v1/vault", s.auth(s.handleVaultMetadata))
}

// ServeHTTP implements http.Handler with security headers.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

// auth wraps a handler with Bearer token authentication.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			s.writeError(w, http.StatusUnauthorized, "missing or invalid Authorization header")
			return
		}
		token := strings.TrimPrefix(authHeader, "Bearer ")
		if token != s.token {
			s.writeError(w, http.StatusForbidden, "invalid management token")
			return
		}
		// CORS/Origin check for state-modifying requests.
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			origin := r.Header.Get("Origin")
			if origin != "" && !s.isAllowedOrigin(origin) {
				s.writeError(w, http.StatusForbidden, "cross-origin request denied")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) isAllowedOrigin(origin string) bool {
	allowed := []string{
		"http://localhost:5173",
		"http://127.0.0.1:5173",
		fmt.Sprintf("http://localhost:%d", s.cfg.ManagementPort),
		fmt.Sprintf("http://127.0.0.1:%d", s.cfg.ManagementPort),
	}
	for _, a := range allowed {
		if a == origin {
			return true
		}
	}
	return false
}

// ---- Handlers ---------------------------------------------------------------

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"time":   time.Now().UTC(),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	snap := s.policyEng.ActiveSnapshot()
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"mode":           s.cfg.Mode,
		"policy_version": snap.Version,
		"policy_loaded":  snap.LoadedAt,
		"docker":         false,
		"wsl":            false,
		"enforce_ready":  false,
		"objects":        s.provStore.Count(),
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if s.audit == nil {
		s.writeJSON(w, http.StatusOK, map[string]interface{}{"events": []interface{}{}})
		return
	}
	events, err := s.audit.Query(r.Context(), 100, 0, r.URL.Query().Get("event_type"), r.URL.Query().Get("principal"))
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{"events": events, "count": len(events)})
}

func (s *Server) handleEventsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.writeError(w, http.StatusInternalServerError, "SSE not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan *telemetry.Event, 64)
	if s.audit != nil {
		s.audit.Subscribe(ch)
		defer s.audit.Unsubscribe(ch)
	}

	fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"connected\"}\n\n")
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			data, _ := ev.MarshalSSE()
			fmt.Fprintf(w, "event: audit\ndata: %s\n\n", data)
			flusher.Flush()
		}
	}
}

func (s *Server) handlePolicies(w http.ResponseWriter, _ *http.Request) {
	snap := s.policyEng.ActiveSnapshot()
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"version":     snap.Version,
		"loaded_at":   snap.LoadedAt,
		"caps":        snap.Caps,
		"denies":      snap.Denies,
		"flow_rules":  snap.FlowRules,
	})
}

func (s *Server) handlePolicyValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		YAML string `json:"yaml"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	_, err := policy.Parse([]byte(body.YAML))
	if err != nil {
		s.writeJSON(w, http.StatusOK, map[string]interface{}{"valid": false, "error": err.Error()})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{"valid": true})
}

func (s *Server) handleApprovals(w http.ResponseWriter, _ *http.Request) {
	challenges := s.approvalEng.List()
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"approvals": challenges,
		"count":     len(challenges),
	})
}

func (s *Server) handleApprovalAction(w http.ResponseWriter, r *http.Request) {
	// Extract challenge ID and action from the path: /api/v1/approvals/{id}/approve|deny
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/approvals/"), "/")
	if len(parts) < 2 {
		s.writeError(w, http.StatusBadRequest, "invalid path: expected /api/v1/approvals/{id}/approve|deny")
		return
	}
	challengeID := parts[0]
	action := parts[1]

	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}

	var err error
	switch action {
	case "approve":
		err = s.approvalEng.Approve(challengeID)
	case "deny":
		err = s.approvalEng.Deny(challengeID)
	default:
		s.writeError(w, http.StatusBadRequest, "action must be 'approve' or 'deny'")
		return
	}
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":       action + "d",
		"challenge_id": challengeID,
	})
}

func (s *Server) handleProvenanceLookup(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/provenance/")
	if id == "" {
		s.writeError(w, http.StatusBadRequest, "object ID required")
		return
	}
	ancestors, err := s.provStore.Ancestors(id)
	if err != nil {
		s.writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"objects": ancestors,
		"count":   len(ancestors),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"objects_live": s.provStore.Count(),
	})
}

func (s *Server) handleVaultMetadata(w http.ResponseWriter, _ *http.Request) {
	metadata := s.v.Metadata()
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"credentials": metadata,
		"count":       len(metadata),
		"note":        "Secret values are never returned. Metadata only.",
	})
}

func (s *Server) writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, code int, msg string) {
	s.writeJSON(w, code, map[string]string{"error": msg})
}

// Start starts the HTTP management server.
func (s *Server) Start(ctx context.Context) error {
	addr := fmt.Sprintf("%s:%d", s.cfg.ManagementAddr, s.cfg.ManagementPort)
	srv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "[AegisMCP] Management API listening on http://%s\n", addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}
