// Package mockapi provides the mock API provider for deterministic testing.
// All operations return mock: true and no real network calls are made.
package mockapi

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/identity"
)

// Provider implements broker.Provider with fully synthetic responses.
type Provider struct{}

// New returns a new mock API provider.
func New() *Provider { return &Provider{} }

// Name returns the provider identifier.
func (p *Provider) Name() string { return "mockapi" }

func (p *Provider) DescribeOperation(action, resource string) (broker.OperationDescriptor, error) {
	return broker.OperationDescriptor{Origin: "mock://mockapi", Path: resource, Scope: action, Method: "CALL", ReadOnly: action == "document.read"}, nil
}

// ResourceClassification is trusted metadata for the fixed synthetic corpus.
// Caller labels never assign or lower the sensitivity of a source document.
func ResourceClassification(resource string) (identity.Classification, error) {
	switch resource {
	case "demo/public-document", "demo/public-announcement", "demo/public-report":
		return identity.ClassPublic, nil
	case "demo/internal-document":
		return identity.ClassInternal, nil
	case "demo/confidential-document", "demo/executive-salaries":
		return identity.ClassConfidential, nil
	case "demo/restricted-document":
		return identity.ClassRestricted, nil
	default:
		return identity.ClassRestricted, fmt.Errorf("mockapi: unknown synthetic source")
	}
}

func (p *Provider) ValidateRequest(action, resource string, args json.RawMessage) error {
	if len(resource) == 0 || len(resource) > 200 || strings.Contains(resource, "..") || strings.ContainsAny(resource, "\\?#%\r\n\t") {
		return fmt.Errorf("mockapi: invalid resource")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(args, &fields); err != nil {
		return fmt.Errorf("mockapi: invalid JSON arguments")
	}
	switch action {
	case "document.read":
		for key := range fields {
			if key != "classification" {
				return fmt.Errorf("mockapi: unsupported read argument")
			}
		}
		class, err := ResourceClassification(resource)
		if err != nil {
			return err
		}
		var req struct {
			Classification string `json:"classification"`
		}
		if err := json.Unmarshal(args, &req); err != nil {
			return fmt.Errorf("mockapi: invalid read arguments")
		}
		if req.Classification != "" && req.Classification != class.String() {
			return fmt.Errorf("mockapi: source classification mismatch")
		}
	case "document.publish", "issue.create":
		for key := range fields {
			if key != "title" && key != "body" {
				return fmt.Errorf("mockapi: unsupported write argument")
			}
		}
		var req struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		if err := json.Unmarshal(args, &req); err != nil {
			return fmt.Errorf("mockapi: invalid write arguments")
		}
		if len(req.Title) == 0 || len(req.Title) > 256 {
			return fmt.Errorf("mockapi: title required and bounded")
		}
	default:
		return fmt.Errorf("mockapi: unsupported typed operation")
	}
	return nil
}

// Execute simulates provider operations without making real network requests.
// All results carry mock: true per the security specification.
func (p *Provider) Execute(
	ctx context.Context,
	action, resource string,
	args json.RawMessage,
	credential string, // ignored — mock credentials are never real
) (*broker.ProviderResult, error) {
	if err := p.ValidateRequest(action, resource, args); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch action {
	case "document.read":
		return p.readDocument(resource, args)
	case "document.publish", "issue.create":
		return p.publishDocument(resource, args)
	default:
		return nil, fmt.Errorf("mockapi: unsupported action %q", action)
	}
}

func (p *Provider) readDocument(resource string, args json.RawMessage) (*broker.ProviderResult, error) {
	class, err := ResourceClassification(resource)
	if err != nil {
		return nil, err
	}
	classification := class.String()

	content := fmt.Sprintf("Synthetic %s document: %s. Fixture content for local verification only.", classification, resource)

	result := map[string]interface{}{
		"resource":       resource,
		"classification": classification,
		"content":        content,
		"retrieved_at":   time.Now().UTC(),
	}
	data, _ := json.Marshal(result)
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     true,
		Provider: "mockapi",
		Action:   "document.read",
		Resource: resource,
	}, nil
}

func (p *Provider) publishDocument(resource string, args json.RawMessage) (*broker.ProviderResult, error) {
	result := map[string]interface{}{
		"status":       "published",
		"resource":     resource,
		"published_at": time.Now().UTC(),
		"mock_note":    "No real external request was made. This is a synthetic operation.",
	}
	data, _ := json.Marshal(result)
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     true,
		Provider: "mockapi",
		Action:   "document.publish",
		Resource: resource,
	}, nil
}
