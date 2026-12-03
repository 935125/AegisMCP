// Package management implements the local AegisMCP Management API.
//
// SECURITY:
//   - Bound to 127.0.0.1 by default.
//   - Requires Bearer token authentication on administrative API endpoints;
//     the non-sensitive health endpoint and static UI are public.
//   - Enforces strict Origin validation for state-modifying requests.
//   - Sets security response headers on all responses.
//   - Never exposes agent-accessible approval or policy-activation endpoints via MCP tools.
package management

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/isolation"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/replay"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Server is the HTTP management API server.
type Server struct {
	cfg            *config.Config
	token          string // management bearer token
	policyEng      *policy.Engine
	provStore      *provenance.Store
	approvalEng    *approval.Engine
	audit          *telemetry.Store
	v              *vault.Vault
	replayEng      *replay.Engine
	graph          *pipeline.SecurityGraph
	uiFS           fs.FS
	mux            *http.ServeMux
	readToken      string
	version        string
	isolation      *isolation.IsolationInfo
	shutdown       context.CancelFunc
	adminMu        sync.Mutex
	runtimeContext *identity.AuthorizationContext
	scanner        *scanner.Scanner
	inventory      []proxy.ServerRegistration
}

func (s *Server) SetReadToken(token string) { s.readToken = token }
func (s *Server) SetSecurityGraph(g *pipeline.SecurityGraph) {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.graph = g
}
func (s *Server) SetRuntimeInfo(version string, iso *isolation.IsolationInfo) {
	s.version = version
	s.isolation = iso
}
func (s *Server) SetShutdown(cancel context.CancelFunc) { s.shutdown = cancel }

// New creates a management Server.
func New(
	cfg *config.Config,
	token string,
	pol *policy.Engine,
	prov *provenance.Store,
	appr *approval.Engine,
	audit *telemetry.Store,
	v *vault.Vault,
	replayEng *replay.Engine,
	uiFS fs.FS,
) *Server {
	s := &Server{
		cfg:         cfg,
		token:       token,
		policyEng:   pol,
		provStore:   prov,
		approvalEng: appr,
		audit:       audit,
		v:           v,
		replayEng:   replayEng,
		uiFS:        uiFS,
		mux:         http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/api/v1/mcp", s.auth(s.handleInventory))
	s.mux.HandleFunc("/api/v1/vault/authority", s.auth(s.handleVaultAuthority))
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
	s.mux.HandleFunc("/api/v1/agentvault/authorities", s.auth(s.handleExecutionAuthorities))
	s.mux.HandleFunc("/api/v1/agentvault/grants", s.auth(s.handleCredentialGrants))
	s.mux.HandleFunc("/api/v1/agentvault/grants/revoke", s.auth(s.handleGrantRevocation))
	s.mux.HandleFunc("/api/v1/replay", s.auth(s.handleReplay))
	s.mux.HandleFunc("/api/v1/graph", s.auth(s.handleGraph))
	s.mux.HandleFunc("/api/v1/incident/", s.auth(s.handleIncident))
	s.mux.HandleFunc("/api/v1/shutdown", s.auth(func(w http.ResponseWriter, r *http.Request) {
		if s.shutdown == nil {
			s.writeError(w, 503, "shutdown unavailable")
			return
		}
		s.writeJSON(w, 200, map[string]string{"status": "stopping"})
		s.shutdown()
	}))

	// Embedded UI serving for non-API routes
	if s.uiFS != nil {
		fileServer := http.FileServer(http.FS(s.uiFS))
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.NotFound(w, r)
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	}
}

// ServeHTTP implements http.Handler with security headers.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		r.Body = http.MaxBytesReader(w, r.Body, 1024*1024)
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(15 * time.Second))
		if r.URL.Path != "/api/v1/events/stream" {
			_ = controller.SetWriteDeadline(time.Now().Add(30 * time.Second))
		}
	}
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
		admin := s.token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) == 1
		reader := s.readToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.readToken)) == 1
		if !admin && !reader {
			s.writeError(w, http.StatusForbidden, "invalid management token")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			s.writeError(w, http.StatusMethodNotAllowed, "GET or POST required")
			return
		}
		readPost := r.URL.Path == "/api/v1/replay" || r.URL.Path == "/api/v1/policies/validate"
		if r.Method == http.MethodPost && !readPost && !admin {
			s.writeError(w, http.StatusForbidden, "administrative scope required")
			return
		}
		if r.Method == http.MethodGet && (strings.HasPrefix(r.URL.Path, "/api/v1/approvals/") || r.URL.Path == "/api/v1/shutdown") {
			s.writeError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		// CORS/Origin check for state-modifying requests.
		{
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
	docker, wsl := false, false
	if s.isolation != nil {
		docker = s.isolation.DockerAvailable
		wsl = s.isolation.WSLAvailable
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"mode":             s.cfg.Mode,
		"policy_version":   snap.Version,
		"policy_loaded":    snap.LoadedAt,
		"docker":           docker,
		"wsl":              wsl,
		"enforce_ready":    false,
		"objects":          s.provStore.Count(),
		"version":          s.version,
		"platform":         runtime.GOOS + "/" + runtime.GOARCH,
		"synthetic_demo":   s.cfg.Demo.Enabled,
		"vault_storage":    s.v.StorageMode(),
		"management_port":  s.cfg.ManagementPort,
		"audit_available":  s.audit != nil,
		"worker_isolation": "unverified; enforce activation refused",
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if s.audit == nil {
		s.writeError(w, http.StatusServiceUnavailable, "audit unavailable")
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
	if s.audit == nil {
		s.writeError(w, 503, "audit unavailable")
		return
	}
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
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			flusher.Flush()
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
		"version":    snap.Version,
		"loaded_at":  snap.LoadedAt,
		"caps":       snap.Caps,
		"denies":     snap.Denies,
		"flow_rules": snap.FlowRules,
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
	if len(parts) != 2 || parts[0] == "" {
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
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	if s.audit == nil {
		s.writeError(w, 503, "audit unavailable")
		return
	}
	if err := s.audit.Record(r.Context(), &telemetry.Event{
		EventType:          telemetry.EventApprovalConsumed,
		Principal:          "human-admin",
		ApprovalRef:        challengeID,
		Decision:           "HUMAN_" + strings.ToUpper(action),
		Allowed:            action == "approve",
		ProtectionBoundary: telemetry.BoundaryGateway,
	}); err != nil {
		s.writeError(w, 503, "audit unavailable")
		return
	}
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
	if s.v == nil {
		s.writeError(w, 503, "credential storage unavailable")
		return
	}
	metadata := s.v.Inventory()
	s.writeCredentialMetadata(w, map[string]interface{}{
		"credentials": metadata,
		"storage":     s.v.StorageMode(),
		"count":       len(metadata),
		"note":        "Secret values are never returned. Metadata only.",
	})
}

func (s *Server) handleExecutionAuthorities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, 405, "GET required")
		return
	}
	if s.audit == nil {
		s.writeError(w, 503, "audit unavailable")
		return
	}
	records, err := s.audit.RecentExecutionAuthorities(r.Context(), s.cfg.WorkspaceID, 100)
	if err != nil {
		s.writeError(w, 503, "execution authority inventory unavailable")
		return
	}
	s.writeCredentialMetadata(w, map[string]interface{}{"authorities": records, "note": "Already-consumed single-dispatch reservations; zero remaining uses. Most recent 100 global records examined. Credential-use grant budgets share these same reservation rows."})
}

func (s *Server) writeCredentialMetadata(w http.ResponseWriter, value interface{}) {
	if s.scanner == nil {
		s.writeError(w, 503, "credential metadata inspection unavailable")
		return
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 1<<20 || s.scanner.Scan(string(raw)).Blocked {
		s.writeError(w, 503, "sensitive or unsupported credential metadata withheld")
		return
	}
	s.writeJSON(w, 200, value)
}

func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request) {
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
	candidate, err := policy.Parse([]byte(body.YAML))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid policy YAML: %v", err))
		return
	}
	if s.replayEng == nil {
		s.writeError(w, http.StatusServiceUnavailable, "replay engine not initialized")
		return
	}
	report, err := s.replayEng.Simulate(r.Context(), candidate)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	if workspace := r.URL.Query().Get("workspace_id"); workspace != "" && workspace != s.cfg.WorkspaceID {
		s.writeError(w, 403, "workspace access denied")
		return
	}
	if s.graph == nil {
		s.writeJSON(w, http.StatusOK, map[string]interface{}{"nodes": []interface{}{}, "edges": []interface{}{}})
		return
	}
	nodes, edges := s.graph.QueryWorkspace(s.cfg.WorkspaceID, 200)
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"nodes": nodes,
		"edges": edges,
	})
}

func (s *Server) handleIncident(w http.ResponseWriter, r *http.Request) {
	opID := strings.TrimPrefix(r.URL.Path, "/api/v1/incident/")
	if opID == "" {
		s.writeError(w, http.StatusBadRequest, "operation ID required")
		return
	}
	if s.graph == nil {
		s.writeError(w, http.StatusNotFound, "security graph not initialized")
		return
	}
	incident, found := s.graph.GetIncident(opID)
	if !found || incident.WorkspaceID != s.cfg.WorkspaceID {
		s.writeError(w, http.StatusNotFound, fmt.Sprintf("incident for operation %q not found", opID))
		return
	}
	s.writeJSON(w, http.StatusOK, incident)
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
