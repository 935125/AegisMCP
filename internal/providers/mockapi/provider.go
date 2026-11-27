// Package mockapi provides the mock API provider for deterministic testing.
// All operations return mock: true and no real network calls are made.
package mockapi

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/intern_ali/aegismcp/internal/broker"
)

// Provider implements broker.Provider with fully synthetic responses.
type Provider struct{}

// New returns a new mock API provider.
func New() *Provider { return &Provider{} }

// Name returns the provider identifier.
func (p *Provider) Name() string { return "mockapi" }

// Execute simulates provider operations without making real network requests.
// All results carry mock: true per the security specification.
func (p *Provider) Execute(
	ctx context.Context,
	action, resource string,
	args json.RawMessage,
	credential string, // ignored — mock credentials are never real
) (*broker.ProviderResult, error) {
	switch action {
	case "document.read":
		return p.readDocument(resource, args)
	case "document.publish", "issue.create":
		return p.publishDocument(resource, args)
	case "document.transform":
		return p.transformDocument(resource, args)
	default:
		return nil, fmt.Errorf("mockapi: unsupported action %q", action)
	}
}

func (p *Provider) readDocument(resource string, args json.RawMessage) (*broker.ProviderResult, error) {
	type ReadRequest struct {
		Classification string `json:"classification"`
	}
	var req ReadRequest
	if len(args) > 0 {
		_ = json.Unmarshal(args, &req)
	}
	classification := req.Classification
	if classification == "" {
		classification = "public"
	}

	content := fmt.Sprintf("[MOCK DOCUMENT — %s — %s — retrieved at %s]",
		classification, resource, time.Now().UTC().Format(time.RFC3339))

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

func (p *Provider) transformDocument(resource string, args json.RawMessage) (*broker.ProviderResult, error) {
	result := map[string]interface{}{
		"status":          "transformed",
		"resource":        resource,
		"transformed_at":  time.Now().UTC(),
		"derived_content": "[MOCK TRANSFORMED OUTPUT — derived from managed object — classification inherited from parent]",
	}
	data, _ := json.Marshal(result)
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     true,
		Provider: "mockapi",
		Action:   "document.transform",
		Resource: resource,
	}, nil
}
