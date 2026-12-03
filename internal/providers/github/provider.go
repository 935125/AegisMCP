// Package github provides the GitHub trusted provider adapter.
//
// SECURITY: Only hardcoded GitHub API origins are used (api.github.com).
// Arbitrary URLs in tool arguments are rejected. Automatic redirects on
// credential-bearing requests are disabled. Loopback and private-IP
// destinations are blocked at the dialer level.
//
// All automated tests use mock credentials — real GitHub tokens are never
// required or accepted in test fixtures.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/destination"
)

const (
	apiBase    = "https://api.github.com"
	apiVersion = "2022-11-28"
)

// ssrfSafeDialer is a custom dialer that blocks requests to private,
// loopback, link-local, and reserved IP ranges.
type ssrfSafeDialer struct {
	base    *net.Dialer
	resolve func(context.Context, string) ([]string, error)         // nil uses system resolver
	dial    func(context.Context, string, string) (net.Conn, error) // nil uses base dialer
}

func (d *ssrfSafeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "api.github.com" || port != "443" {
		return nil, fmt.Errorf("github: unapproved dial origin")
	}
	dial := d.dial
	if dial == nil {
		if d.base == nil {
			return nil, fmt.Errorf("github: connection dialer unavailable")
		}
		dial = d.base.DialContext
	}
	return (destination.Dialer{Resolve: d.resolve, Connect: dial}).DialContext(ctx, network, addr)
}

func isBlockedIP(ip net.IP) bool {
	return destination.RestrictedIP(ip)
}

// newSSRFSafeClient creates an HTTP client with the SSRF-safe dialer and
// no automatic redirect following for credential-bearing requests.
func newSSRFSafeClient() *http.Client {
	client := destination.Client()
	client.Transport.(*http.Transport).DialContext = (&ssrfSafeDialer{base: &net.Dialer{Timeout: 10 * time.Second}}).DialContext
	return client
}

// Provider implements broker.Provider for GitHub operations.
type Provider struct {
	client *http.Client
}

// New creates a GitHub provider with SSRF protection.
func New() *Provider {
	return &Provider{client: newSSRFSafeClient()}
}

// Name returns the provider identifier.
func (p *Provider) Name() string { return "github" }

func (p *Provider) DescribeOperation(action, resource string) (broker.OperationDescriptor, error) {
	owner, repo, err := validateResource(resource)
	if err != nil {
		return broker.OperationDescriptor{}, err
	}
	path := "/repos/" + owner + "/" + repo
	method := "GET"
	switch action {
	case "repository.read":
	case "issue.list":
		path += "/issues?per_page=50"
	case "pull_request.list":
		path += "/pulls?per_page=50"
	case "repository.inspect":
		path += "/readme"
	case "issue.create":
		path += "/issues"
		method = "POST"
	default:
		return broker.OperationDescriptor{}, fmt.Errorf("github: unsupported operation")
	}
	return broker.OperationDescriptor{Origin: apiBase, Path: path, Scope: action, Method: method, ReadOnly: method == "GET"}, nil
}

func (p *Provider) ValidateRequest(action, resource string, args json.RawMessage) error {
	if _, _, err := validateResource(resource); err != nil {
		return err
	}
	switch action {
	case "repository.read", "issue.list", "pull_request.list", "repository.inspect":
		var fields map[string]json.RawMessage
		if json.Unmarshal(args, &fields) != nil || len(fields) != 0 {
			return fmt.Errorf("github: read arguments must be empty")
		}
	case "issue.create":
		_, err := decodeIssue(args)
		return err
	default:
		return fmt.Errorf("github: unsupported action")
	}
	return nil
}

// Execute performs a GitHub API operation using the given credential.
// Only a fixed set of supported actions are allowed; arbitrary URLs are rejected.
func (p *Provider) Execute(
	ctx context.Context,
	action, resource string,
	args json.RawMessage,
	credential string,
) (*broker.ProviderResult, error) {
	if err := p.ValidateRequest(action, resource, args); err != nil {
		return nil, err
	}
	switch action {
	case "repository.read":
		return p.getRepository(ctx, resource, credential)
	case "issue.list":
		return p.listIssues(ctx, resource, credential)
	case "pull_request.list":
		return p.listPullRequests(ctx, resource, credential)
	case "repository.inspect":
		return p.inspectRepository(ctx, resource, credential)
	case "issue.create":
		return p.createIssue(ctx, resource, args, credential)
	default:
		return nil, fmt.Errorf("github: unsupported action %q", action)
	}
}

// validateResource checks that a resource identifier is a simple "owner/repo" path.
func validateResource(resource string) (owner, repo string, err error) {
	parts := strings.Split(resource, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("github: invalid resource %q — expected 'owner/repo'", resource)
	}
	// Reject traversal or special characters.
	for _, part := range parts {
		if len(part) > 128 || part == "." || part == ".." {
			return "", "", fmt.Errorf("github: invalid resource component")
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return "", "", fmt.Errorf("github: invalid resource component")
			}
		}
	}
	return parts[0], parts[1], nil
}

func (p *Provider) getRepository(ctx context.Context, resource, credential string) (*broker.ProviderResult, error) {
	owner, repo, err := validateResource(resource)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/repos/%s/%s", apiBase, owner, repo)
	data, err := p.doRequest(ctx, "GET", url, nil, credential)
	if err != nil {
		return nil, err
	}
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     false,
		Provider: "github",
		Action:   "repository.read",
		Resource: resource,
	}, nil
}

func (p *Provider) listIssues(ctx context.Context, resource, credential string) (*broker.ProviderResult, error) {
	owner, repo, err := validateResource(resource)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/repos/%s/%s/issues?per_page=50", apiBase, owner, repo)
	data, err := p.doRequest(ctx, "GET", url, nil, credential)
	if err != nil {
		return nil, err
	}
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     false,
		Provider: "github",
		Action:   "issue.list",
		Resource: resource,
	}, nil
}

func (p *Provider) listPullRequests(ctx context.Context, resource, credential string) (*broker.ProviderResult, error) {
	owner, repo, err := validateResource(resource)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/repos/%s/%s/pulls?per_page=50", apiBase, owner, repo)
	data, err := p.doRequest(ctx, "GET", url, nil, credential)
	if err != nil {
		return nil, err
	}
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     false,
		Provider: "github",
		Action:   "pull_request.list",
		Resource: resource,
	}, nil
}

func (p *Provider) inspectRepository(ctx context.Context, resource, credential string) (*broker.ProviderResult, error) {
	owner, repo, err := validateResource(resource)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/repos/%s/%s/readme", apiBase, owner, repo)
	data, err := p.doRequest(ctx, "GET", url, nil, credential)
	if err != nil {
		return nil, err
	}
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     false,
		Provider: "github",
		Action:   "repository.inspect",
		Resource: resource,
	}, nil
}

type issueCreateRequest struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

func decodeIssue(args json.RawMessage) (*issueCreateRequest, error) {
	if len(args) > 1<<20 {
		return nil, fmt.Errorf("github: request body too large")
	}
	var request issueCreateRequest
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(args, &fields); err != nil {
		return nil, fmt.Errorf("github: invalid issue arguments")
	}
	for name := range fields {
		if name != "title" && name != "body" {
			return nil, fmt.Errorf("github: unsupported issue field")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if dec.Decode(&request) != nil {
		return nil, fmt.Errorf("github: invalid issue arguments")
	}
	if err := dec.Decode(new(interface{})); err != io.EOF {
		return nil, fmt.Errorf("github: trailing issue arguments")
	}
	if len(strings.TrimSpace(request.Title)) == 0 || len(request.Title) > 256 {
		return nil, fmt.Errorf("github: issue title must be present and bounded")
	}
	return &request, nil
}

func (p *Provider) createIssue(ctx context.Context, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	owner, repo, err := validateResource(resource)
	if err != nil {
		return nil, err
	}
	createReq, err := decodeIssue(args)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(createReq)
	url := fmt.Sprintf("%s/repos/%s/%s/issues", apiBase, owner, repo)
	data, err := p.doRequest(ctx, "POST", url, body, credential)
	if err != nil {
		return nil, err
	}
	return &broker.ProviderResult{
		Success:  true,
		Data:     data,
		Mock:     false,
		Provider: "github",
		Action:   "issue.create",
		Resource: resource,
	}, nil
}

func (p *Provider) doRequest(ctx context.Context, method, requestURL string, body []byte, credential string) (json.RawMessage, error) {
	target, err := destination.Parse(requestURL)
	if err != nil || target.Origin != apiBase {
		return nil, fmt.Errorf("github: unapproved request origin")
	}
	requestURL = target.URL
	if method != http.MethodGet && method != http.MethodPost {
		return nil, fmt.Errorf("github: unsupported method")
	}
	var reqBody *strings.Reader
	if body != nil {
		reqBody = strings.NewReader(string(body))
	} else {
		reqBody = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, requestURL, reqBody)
	if err != nil {
		return nil, fmt.Errorf("github: request build failed")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", "AegisMCP/6.0")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github: HTTP request failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github: API error %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return nil, fmt.Errorf("github: unsupported response content type")
	}
	result, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(result) > 1<<20 {
		return nil, fmt.Errorf("github: response read failed or exceeded limit")
	}
	if !json.Valid(result) {
		return nil, fmt.Errorf("github: invalid response JSON")
	}
	if credential != "" && strings.Contains(string(result), credential) {
		return nil, fmt.Errorf("github: credential-bearing response withheld")
	}
	return json.RawMessage(result), nil
}
