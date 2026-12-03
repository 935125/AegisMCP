package management

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/scanner"
)

func TestAuthorityAdministrationUsesTrustedContextAndSeparateScope(t *testing.T) {
	s := fixture(t)
	auth := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "Synthetic developer")
	s.SetRuntimeContext(auth, scanner.NewScanner(nil, nil), nil)
	if err := s.v.Set("fixture", "github", "repository.read", "MOCK_AUTHORITY_FIXTURE_NOT_REAL"); err != nil {
		t.Fatal(err)
	}
	grant := map[string]interface{}{"alias": "fixture", "tool": "aegis_github", "origin": "https://api.github.com", "resources": []string{"synthetic/repo"}, "expires_at": time.Now().Add(time.Hour)}
	body, _ := json.Marshal(grant)
	request := func(token string, body []byte) int {
		r := httptest.NewRequest("POST", "/api/v1/vault/authority", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), "MOCK_AUTHORITY_FIXTURE_NOT_REAL") {
			t.Fatal("secret returned to management")
		}
		return w.Code
	}
	for _, token := range []string{"synthetic-read-fixture", "synthetic-agent-fixture"} {
		if request(token, body) != 403 {
			t.Fatal("non-administrator installed credential authority")
		}
	}
	if request("synthetic-admin-fixture", body) != 200 {
		t.Fatal("authorized human could not install authority")
	}
	if rows := s.v.Inventory(); len(rows) != 1 || rows[0].MaxUses != 1 || rows[0].GrantID == "" {
		t.Fatal("new human authority did not default to an identified single-use grant")
	}
	if s.v.ResolutionCount() != 0 {
		t.Fatal("authority administration resolved a credential")
	}
	grant["principal"] = "forged"
	forged, _ := json.Marshal(grant)
	if request("synthetic-admin-fixture", forged) != 400 {
		t.Fatal("caller supplied authority identity accepted")
	}
	if request("synthetic-admin-fixture", append(body, []byte(` {}`)...)) != 400 {
		t.Fatal("multiple authority objects accepted")
	}
	delete(grant, "principal")
	grant["origin"] = "https://127.0.0.1"
	blocked, _ := json.Marshal(grant)
	if request("synthetic-admin-fixture", blocked) != 400 {
		t.Fatal("restricted credential destination accepted")
	}
}

func TestGraphManagementDeniesOtherWorkspaceQueriesAndIncidents(t *testing.T) {
	s := fixture(t)
	g := pipeline.NewSecurityGraph(100)
	s.SetSecurityGraph(g)
	for _, workspace := range []string{s.cfg.WorkspaceID, "other-workspace"} {
		e := pipeline.NewEnvelope("op-"+workspace, "", "developer", "agent", "", workspace, "ctx", identity.ClassPublic, "tool", "fixture", "read", "fixture", "CALL", json.RawMessage(`{}`), time.Now().Add(time.Minute))
		if err := e.Transition(pipeline.StateDenied, "fixture denial"); err != nil {
			t.Fatal(err)
		}
		if err := g.RecordOperation(e, "DENIED", "fixture denial", false, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/api/v1/graph", 200},
		{"/api/v1/graph?workspace_id=other-workspace", 403},
		{"/api/v1/incident/op-other-workspace", 404},
		{"/api/v1/incident/op-" + s.cfg.WorkspaceID, 200},
	} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.Header.Set("Authorization", "Bearer synthetic-read-fixture")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s returned %d", tc.path, w.Code)
		}
		if tc.status == 200 && strings.Contains(w.Body.String(), "other-workspace") {
			t.Fatal("another workspace disclosed")
		}
	}
}
