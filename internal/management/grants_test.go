package management

import (
	"encoding/json"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/vault"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAgentVaultGrantRevocationRequiresIndependentAdministrativeRole(t *testing.T) {
	s := fixture(t)
	auth := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "synthetic fixture")
	s.SetRuntimeContext(auth, scanner.NewScanner(nil, nil), nil)
	if err := s.v.Set("fixture", "github", "repository.read", "MOCK_GRANT_ADMIN_NONFUNCTIONAL"); err != nil {
		t.Fatal(err)
	}
	if err := s.v.SetAuthority("fixture", vault.Authority{PolicyVersion: 1, Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: s.cfg.WorkspaceID, Tool: "aegis_github", Origin: "https://api.github.com", Resources: []string{"owner/repo"}, ExpiresAt: time.Now().Add(time.Hour), MaxUses: 1}); err != nil {
		t.Fatal(err)
	}
	id := s.v.Inventory()[0].GrantID
	call := func(method, path, token string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"grant_id": id})
		r := httptest.NewRequest(method, path, strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "/api/v1/agentvault/grants", "synthetic-read-fixture"); w.Code != 200 || !strings.Contains(w.Body.String(), `"remaining":1`) {
		t.Fatal("bounded grant inventory unavailable")
	}
	if w := call("GET", "/api/v1/agentvault/grants?workspace_id=other", "synthetic-read-fixture"); w.Code != 403 {
		t.Fatal("cross-workspace grant query accepted")
	}
	for _, token := range []string{"synthetic-read-fixture", "synthetic-agent-fixture"} {
		if w := call("POST", "/api/v1/agentvault/grants/revoke", token); w.Code != 403 {
			t.Fatal("non-administrator changed a grant")
		}
		if s.v.Inventory()[0].GrantID != id {
			t.Fatal("denied role changed authority")
		}
	}
	if w := call("POST", "/api/v1/agentvault/grants/revoke", "synthetic-admin-fixture"); w.Code != 200 {
		t.Fatal("authenticated administrative revocation failed")
	}
	rows := s.v.Inventory()
	if rows[0].GrantID != "" || !rows[0].Available {
		t.Fatal("grant-only revocation did not preserve protected credential")
	}
	if s.v.ResolutionCount() != 0 {
		t.Fatal("grant management acquired credential material")
	}
}

func TestAgentVaultGrantMutationFailsClosedWhenAuditUnavailable(t *testing.T) {
	s := fixture(t)
	auth := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "synthetic fixture")
	s.SetRuntimeContext(auth, scanner.NewScanner(nil, nil), nil)
	if err := s.v.Set("fixture", "github", "repository.read", "MOCK_GRANT_AUDIT_NONFUNCTIONAL"); err != nil {
		t.Fatal(err)
	}
	if err := s.v.SetAuthority("fixture", vault.Authority{PolicyVersion: 1, Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: s.cfg.WorkspaceID, Tool: "aegis_github", Origin: "https://api.github.com", Resources: []string{"owner/repo"}, ExpiresAt: time.Now().Add(time.Hour), MaxUses: 1}); err != nil {
		t.Fatal(err)
	}
	id := s.v.Inventory()[0].GrantID
	s.audit.Close()
	raw, _ := json.Marshal(map[string]string{"grant_id": id})
	r := httptest.NewRequest("POST", "/api/v1/agentvault/grants/revoke", strings.NewReader(string(raw)))
	r.Header.Set("Authorization", "Bearer synthetic-admin-fixture")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 503 || s.v.Inventory()[0].GrantID != id || s.v.ResolutionCount() != 0 {
		t.Fatal("failed audit allowed a state mutation or credential resolution")
	}
}
