package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Deliberately synthetic, unusable provider credential.
const fixtureCredential = "MOCK_FIXTURE_GITHUB_CREDENTIAL_NOT_REAL"

func TestDestinationAddressClassification(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "::", "::1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "2002:7f00:1::1", "64:ff9b::7f00:1", "::ffff:127.0.0.1", "::ffff:10.0.0.1"}
	for _, address := range blocked {
		if !isBlockedIP(net.ParseIP(address)) {
			t.Errorf("unsafe destination accepted: %s", address)
		}
	}
	for _, address := range []string{"140.82.112.5", "8.8.8.8", "2606:4700:4700::1111"} {
		if isBlockedIP(net.ParseIP(address)) {
			t.Errorf("public destination rejected: %s", address)
		}
	}
	if !isBlockedIP(nil) {
		t.Fatal("invalid IP accepted")
	}
}

func TestDialerPinsValidatedAddressAndFailsClosed(t *testing.T) {
	var dialed string
	d := &ssrfSafeDialer{resolve: func(context.Context, string) ([]string, error) { return []string{"140.82.112.5"}, nil }, dial: func(_ context.Context, _ string, address string) (net.Conn, error) {
		dialed = address
		return nil, fmt.Errorf("synthetic fixture stop before network")
	}}
	_, _ = d.DialContext(context.Background(), "tcp", "api.github.com:443")
	if dialed != "140.82.112.5:443" {
		t.Fatalf("dial did not use pinned validated address: %q", dialed)
	}
	for _, ips := range [][]string{nil, {"127.0.0.1"}, {"140.82.112.5", "127.0.0.1"}, {"invalid"}, {"::ffff:127.0.0.1"}} {
		dialed = ""
		d.resolve = func(context.Context, string) ([]string, error) { return ips, nil }
		if _, err := d.DialContext(context.Background(), "tcp", "api.github.com:443"); err == nil || dialed != "" {
			t.Fatal("unsafe DNS result reached dialer")
		}
	}
	if _, err := d.DialContext(context.Background(), "tcp", "attacker.invalid:443"); err == nil {
		t.Fatal("unapproved host accepted")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTypedRequestOriginAndResponseBounds(t *testing.T) {
	var requests atomic.Int64
	p := &Provider{client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer "+fixtureCredential {
			t.Error("unexpected trusted request construction")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"fixture":true}`))}, nil
	})}}
	if _, err := p.Execute(context.Background(), "issue.create", "owner/repo.name", json.RawMessage(`{"title":"Fixture","body":"Synthetic content"}`), fixtureCredential); err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"owner/repo/extra", "owner/../repo", "owner/repo%2fescape", "owner/repo?destination=other", "owner/repo\nheader", "https://attacker.invalid", "owner/repo#fragment"} {
		if _, err := p.Execute(context.Background(), "issue.create", resource, json.RawMessage(`{"title":"Fixture"}`), fixtureCredential); err == nil {
			t.Fatal("invalid resource reached provider")
		}
	}
	for _, args := range []string{`{"title":"Fixture","url":"https://attacker.invalid"}`, `{"title":"Fixture","Title":"other"}`, `{"title":3}`, `{"body":"missing title"}`} {
		if _, err := p.Execute(context.Background(), "issue.create", "owner/repo", json.RawMessage(args), fixtureCredential); err == nil {
			t.Fatal("unsupported provider schema accepted")
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("invalid request performed network dispatches=%d", requests.Load())
	}
	if _, err := p.doRequest(context.Background(), "POST", "http://api.github.com/repos/o/r", nil, fixtureCredential); err == nil {
		t.Fatal("plaintext origin allowed")
	}
	if _, err := p.doRequest(context.Background(), "POST", "https://api.github.com.attacker.invalid/repos/o/r", nil, fixtureCredential); err == nil {
		t.Fatal("host suffix bypass")
	}
	for _, body := range []string{strings.Repeat("x", (1<<20)+1), `{"value":"` + fixtureCredential + `"}`, `not-json`} {
		p.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		if _, err := p.doRequest(context.Background(), "GET", apiBase+"/repos/owner/repo", nil, fixtureCredential); err == nil {
			t.Fatal("unsafe provider response accepted")
		}
	}
}

func TestRedirectDoesNotForwardCredential(t *testing.T) {
	var requests atomic.Int64
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Location", "https://attacker.invalid/credential-capture")
		w.WriteHeader(http.StatusFound)
	}))
	defer fixture.Close()
	local := fixture.Client()
	rewrite := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		copy := r.Clone(r.Context())
		copy.URL.Scheme = "http"
		copy.URL.Host = strings.TrimPrefix(fixture.URL, "http://")
		return local.Transport.RoundTrip(copy)
	})
	p := &Provider{client: newSSRFSafeClient()}
	p.client.Transport = rewrite
	if _, err := p.Execute(context.Background(), "repository.read", "owner/repo", json.RawMessage(`{}`), fixtureCredential); err == nil {
		t.Fatal("redirect accepted")
	}
	if requests.Load() != 1 {
		t.Fatal("redirect forwarded credential-bearing request")
	}
}

func TestSafeClientDoesNotInheritProxies(t *testing.T) {
	client := newSSRFSafeClient()
	transport := client.Transport.(*http.Transport)
	if transport.Proxy != nil {
		t.Fatal("environment proxy inherited")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS verification missing")
	}
}

func TestPullRequestAndRepositoryInspection(t *testing.T) {
	p := &Provider{client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/repos/owner/repo/pulls" {
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`[{"id":1,"title":"feat: hardening"}]`)),
			}, nil
		}
		if r.URL.Path == "/repos/owner/repo/readme" {
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"name":"README.md","content":"IyBBZWdpc01DUA=="}`)),
			}, nil
		}
		return &http.Response{StatusCode: 404, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"message":"not found"}`))}, nil
	})}}

	// 1. Pull requests list
	resPR, err := p.Execute(context.Background(), "pull_request.list", "owner/repo", json.RawMessage(`{}`), fixtureCredential)
	if err != nil {
		t.Fatalf("pull_request.list failed: %v", err)
	}
	if !strings.Contains(string(resPR.Data), "feat: hardening") {
		t.Fatalf("unexpected PR response: %s", string(resPR.Data))
	}

	// 2. Repository inspect
	resInspect, err := p.Execute(context.Background(), "repository.inspect", "owner/repo", json.RawMessage(`{}`), fixtureCredential)
	if err != nil {
		t.Fatalf("repository.inspect failed: %v", err)
	}
	if !strings.Contains(string(resInspect.Data), "README.md") {
		t.Fatalf("unexpected inspect response: %s", string(resInspect.Data))
	}
}
