package mockapi_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/providers/mockapi"
)

func TestTrustedSyntheticClassificationCannotBeAgentDowngraded(t *testing.T) {
	p := mockapi.New()
	if class, err := mockapi.ResourceClassification("demo/confidential-document"); err != nil || class != identity.ClassConfidential {
		t.Fatal("trusted fixture class unavailable")
	}
	if _, err := p.Execute(context.Background(), "document.read", "demo/confidential-document", json.RawMessage(`{"classification":"public"}`), ""); err == nil {
		t.Fatal("agent downgraded source")
	}
	result, err := p.Execute(context.Background(), "document.read", "demo/confidential-document", json.RawMessage(`{}`), "")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Classification string `json:"classification"`
		Content        string `json:"content"`
	}
	if json.Unmarshal(result.Data, &document) != nil || document.Classification != "confidential" || document.Content == "" {
		t.Fatal("provider returned invalid trusted fixture metadata")
	}
	if _, err := p.Execute(context.Background(), "document.read", "demo/unregistered-document", json.RawMessage(`{}`), ""); err == nil {
		t.Fatal("untrusted source defaulted to public")
	}
}

func TestSyntheticProviderRejectsUnsupportedSchemaAndActions(t *testing.T) {
	p := mockapi.New()
	for _, request := range []struct{ action, resource, args string }{
		{"issue.create", "demo/public", `{"title":"Fixture","url":"http://arbitrary"}`},
		{"document.read", "demo/public-document", `{"principal":"attacker"}`},
		{"document.transform", "demo/public-document", `{}`},
	} {
		if _, err := p.Execute(context.Background(), request.action, request.resource, json.RawMessage(request.args), ""); err == nil {
			t.Fatal("unsupported schema/action accepted")
		}
	}
}
