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
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/broker"
)

const (
	apiBase    = "https://api.github.com"
	apiVersion = "2022-11-28"
)

// ssrfSafeDialer is a custom dialer that blocks requests to private,
// loopback, link-local, and reserved IP ranges.
type ssrfSafeDialer struct {
	base *net.Dialer
}

func (d *ssrfSafeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("github dialer: invalid addr %q: %w", addr, err)
	}
	// Resolve hostname to validate the IP before dialing (pin to prevent TOCTOU).
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("github dialer: DNS resolution failed for %q: %w", host, err)
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if isBlockedIP(ip) {
			return nil, fmt.Errorf("github dialer: destination IP %s is blocked (SSRF protection)", ip)
		}
	}
	return d.base.DialContext(ctx, network, net.JoinHostPort(ips[0], port))
}

func isBlockedIP(ip net.IP) bool {
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"169.254.0.0/16",  // link-local
		"fc00::/7",        // IPv6 ULA
		"100.64.0.0/10",   // shared address space
		"0.0.0.0/8",
	}
	for _, cidr := range privateRanges {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// newSSRFSafeClient creates an HTTP client with the SSRF-safe dialer and
// no automatic redirect following for credential-bearing requests.
func newSSRFSafeClient() *http.Client {
	transport := &http.Transport{
		DialContext: (&ssrfSafeDialer{base: &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		// Disable automatic redirects for credential-bearing requests.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return fmt.Errorf("github: redirect rejected (credential-bearing requests must not auto-redirect)")
		},
	}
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

// Execute performs a GitHub API operation using the given credential.
// Only a fixed set of supported actions are allowed; arbitrary URLs are rejected.
func (p *Provider) Execute(
	ctx context.Context,
	action, resource string,
	args json.RawMessage,
	credential string,
) (*broker.ProviderResult, error) {
	switch action {
	case "repository.read":
		return p.getRepository(ctx, resource, credential)
	case "issue.list":
		return p.listIssues(ctx, resource, credential)
	case "issue.create":
		return p.createIssue(ctx, resource, args, credential)
	default:
		return nil, fmt.Errorf("github: unsupported action %q", action)
	}
}

// validateResource checks that a resource identifier is a simple "owner/repo" path.
func validateResource(resource string) (owner, repo string, err error) {
	parts := strings.SplitN(resource, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("github: invalid resource %q — expected 'owner/repo'", resource)
	}
	// Reject traversal or special characters.
	for _, part := range parts {
		if strings.ContainsAny(part, "./ \\@:#?") {
			return "", "", fmt.Errorf("github: invalid resource component %q", part)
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

type issueCreateRequest struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

func (p *Provider) createIssue(ctx context.Context, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	owner, repo, err := validateResource(resource)
	if err != nil {
		return nil, err
	}
	var createReq issueCreateRequest
	if err := json.Unmarshal(args, &createReq); err != nil {
		return nil, fmt.Errorf("github: invalid issue.create args: %w", err)
	}
	if createReq.Title == "" {
		return nil, fmt.Errorf("github: issue title is required")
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

func (p *Provider) doRequest(ctx context.Context, method, url string, body []byte, credential string) (json.RawMessage, error) {
	var reqBody *strings.Reader
	if body != nil {
		reqBody = strings.NewReader(string(body))
	} else {
		reqBody = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reqBody)
	if err != nil {
		return nil, fmt.Errorf("github: request build failed: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", "AegisMCP/2.0")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github: HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("github: API error %d for %s %s", resp.StatusCode, method, url)
	}

	var result json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("github: response decode failed: %w", err)
	}
	return result, nil
}
