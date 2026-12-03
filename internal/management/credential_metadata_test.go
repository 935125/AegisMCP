package management

import (
	"github.com/intern_ali/aegismcp/internal/scanner"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAgentVaultRegisteredValueCannotReflectThroughMetadata(t *testing.T) {
	s := fixture(t)
	const mock = "MOCK_METADATA_REFLECTION_NONFUNCTIONAL"
	if err := s.v.Set("fixture", "github", mock, mock); err != nil {
		t.Fatal(err)
	}
	registry := &scanner.Registry{}
	if err := s.v.AttachRegistry(registry); err != nil {
		t.Fatal(err)
	}
	s.scanner = scanner.NewScanner(nil, registry)
	r := httptest.NewRequest("GET", "/api/v1/vault", nil)
	r.Header.Set("Authorization", "Bearer synthetic-read-fixture")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if strings.Contains(w.Body.String(), mock) {
		t.Fatal("registered material reflected through an administrative metadata field")
	}
	if w.Code != 503 || s.v.ResolutionCount() != 0 {
		t.Fatal("metadata reflection did not fail closed without execution retrieval")
	}
}
