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
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
	base    *net.Dialer
	resolve func(context.Context, string) ([]string, error)         // nil uses system resolver
	dial    func(context.Context, string, string) (net.Conn, error) // nil uses base dialer
}

func (d *ssrfSafeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("github dialer: invalid addr %q: %w", addr, err)
	}
	if host != "api.github.com" || port != "443" {
		return nil, fmt.Errorf("github dialer: unapproved origin")
	}
	// Resolve hostname to validate the IP before dialing (pin to prevent TOCTOU).
	resolve := d.resolve
	if resolve == nil {
		resolve = net.DefaultResolver.LookupHost
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("github dialer: DNS resolution failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("github dialer: no destination addresses")
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, fmt.Errorf("github dialer: invalid destination address")
		}
		if isBlockedIP(ip) {
			return nil, fmt.Errorf("github dialer: destination IP %s is blocked (SSRF protection)", ip)
		}
	}
	dial := d.dial
	if dial == nil {
		if d.base == nil {
			return nil, fmt.Errorf("github dialer: unavailable connection dialer")
		}
		dial = d.base.DialContext
	}
	return dial(ctx, network, net.JoinHostPort(ips[0], port))
}

func isBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return true
	}
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"169.254.0.0/16", // link-local
		"fc00::/7",       // IPv6 ULA
		"100.64.0.0/10",  // shared address space
		"0.0.0.0/8",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"fe80::/10", "2001:db8::/32", "2002::/16", "2001::/23",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	}
	for _, cidr := range privateRanges {
		network := netip.MustParsePrefix(cidr)
		if network.Contains(addr) {
			return true
		}
	}
	return false
}

// newSSRFSafeClient creates an HTTP client with the SSRF-safe dialer and
// no automatic redirect following for credential-bearing requests.
func newSSRFSafeClient() *http.Client {
	transport := &http.Transport{
		Proxy:           nil, // credential-bearing requests never inherit environment proxies
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: (&ssrfSafeDialer{base: &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}}).DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ForceAttemptHTTP2:      true,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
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
	parsed, err := url.Parse(requestURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "api.github.com" || parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("github: unapproved request origin")
	}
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
	req.Header.Set("User-Agent", "AegisMCP/2.0")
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
