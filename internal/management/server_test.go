package management

import (
	"context"
	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/replay"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func fixture(t *testing.T) *Server {
	t.Helper()
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	var ui fs.FS = fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<html>fixture</html>")}}
	s := New(config.Defaults(), "synthetic-admin-fixture", pol, provenance.NewStore(100), approval.NewEngine(time.Minute), audit, vault.NewMemoryVault(), replay.New(audit), ui)
	s.SetReadToken("synthetic-read-fixture")
	return s
}

func TestSeparateManagementScopesAndOrigin(t *testing.T) {
	s := fixture(t)
	ch, err := s.approvalEng.Create("developer", "ctx", "write", "mockapi", "issue.create", "demo/repo", []byte(`{}`), nil, nil, 1, "cap")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token, origin, method, path string
		code                        int
	}{
		{"", "", "GET", "/api/v1/status", 401}, {"synthetic-agent-fixture", "", "GET", "/api/v1/status", 403},
		{"synthetic-read-fixture", "", "GET", "/api/v1/status", 200},
		{"synthetic-read-fixture", "", "POST", "/api/v1/approvals/" + ch.ID + "/approve", 403},
		{"synthetic-admin-fixture", "https://untrusted.invalid", "POST", "/api/v1/approvals/" + ch.ID + "/approve", 403},
		{"synthetic-admin-fixture", "", "GET", "/api/v1/approvals/" + ch.ID + "/approve", 405},
		{"synthetic-admin-fixture", "", "POST", "/api/v1/approvals/" + ch.ID + "/approve", 200},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Fatalf("%s %s status %d want %d", tc.method, tc.path, rec.Code, tc.code)
		}
	}
}

func TestEmptyTokenCannotAuthenticateAndUIHasUsableCSP(t *testing.T) {
	s := fixture(t)
	s.token = ""
	req := httptest.NewRequest("GET", "/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer ")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code == 200 {
		t.Fatal("empty administrative token accepted")
	}
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("embedded UI scripts blocked")
	}
}

func TestApprovalFailsClosedWhenAuditUnavailable(t *testing.T) {
	s := fixture(t)
	s.audit.Close()
	ch, err := s.approvalEng.Create("developer", "ctx", "write", "mockapi", "issue.create", "demo/repo", []byte(`{}`), nil, nil, 1, "cap")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+ch.ID+"/approve", nil)
	req.Header.Set("Authorization", "Bearer synthetic-admin-fixture")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 503 {
		t.Fatal("audit failure ignored")
	}
	if list := s.approvalEng.List(); len(list) != 1 || string(list[0].Status) != "pending" {
		t.Fatal("approval changed without audit")
	}
	_ = context.Background()
}
