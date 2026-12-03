package destination

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Target is the exact canonical external origin and request target. Paths are
// never silently cleaned: ambiguous encodings must be rejected before policy.
type Target struct {
	Origin string `json:"origin"`
	Path   string `json:"path"`
	URL    string `json:"url"`
}

func Parse(raw string) (Target, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return Target{}, fmt.Errorf("destination: invalid HTTPS authority")
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
	}
	if host == "" || strings.ContainsAny(host, "%\\ \t\r\n") || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return Target{}, fmt.Errorf("destination: prohibited hostname")
	}
	for _, r := range host {
		if r > 127 {
			return Target{}, fmt.Errorf("destination: explicit ASCII hostname required")
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if RestrictedIP(ip) {
			return Target{}, fmt.Errorf("destination: restricted address")
		}
		host = ip.String()
	} else {
		if len(host) > 253 || !strings.Contains(host, ".") {
			return Target{}, fmt.Errorf("destination: fully qualified hostname required")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return Target{}, fmt.Errorf("destination: invalid hostname")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return Target{}, fmt.Errorf("destination: invalid hostname")
				}
			}
		}
	}
	port := u.Port()
	if port != "" && port != "443" {
		if _, err := strconv.Atoi(port); err != nil {
			return Target{}, fmt.Errorf("destination: invalid port")
		}
		return Target{}, fmt.Errorf("destination: unsupported external port")
	}
	decoded := u.Path
	if decoded == "" {
		decoded = "/"
	}
	if strings.ContainsAny(decoded, "\\\x00\r\n") || strings.Contains(decoded, "//") {
		return Target{}, fmt.Errorf("destination: ambiguous path")
	}
	for _, segment := range strings.Split(decoded, "/") {
		if segment == "." || segment == ".." {
			return Target{}, fmt.Errorf("destination: traversal path")
		}
	}
	if u.RawPath != "" {
		return Target{}, fmt.Errorf("destination: noncanonical encoded path")
	}
	if strings.Contains(decoded, "%") || strings.ContainsAny(u.RawQuery, "\r\n\\") {
		return Target{}, fmt.Errorf("destination: recursive encoding or invalid query")
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	u.Host = authority
	u.Scheme = "https"
	u.Path = decoded
	u.RawPath = ""
	return Target{Origin: "https://" + authority, Path: u.RequestURI(), URL: u.String()}, nil
}

// Dialer validates every answer from the system resolver (including addresses
// reached through CNAME resolution), then connects to that exact numeric IP.
// No second lookup occurs. TLS verification still uses the original hostname.
type Dialer struct {
	Resolve func(context.Context, string) ([]string, error)
	Connect func(context.Context, string, string) (net.Conn, error)
}

func (d Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, fmt.Errorf("destination: invalid dial authority")
	}
	target, err := Parse("https://" + net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(target.Origin)
	host = u.Hostname()
	resolve := d.Resolve
	if resolve == nil {
		resolve = net.DefaultResolver.LookupHost
	}
	addresses, err := resolve(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("destination: resolution failed")
	}
	for _, value := range addresses {
		if RestrictedIP(net.ParseIP(value)) {
			return nil, fmt.Errorf("destination: restricted DNS answer")
		}
	}
	connect := d.Connect
	if connect == nil {
		connect = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	return connect(ctx, network, net.JoinHostPort(addresses[0], port))
}

func Client() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return fmt.Errorf("destination: redirects require fresh authorization")
	}, Transport: &http.Transport{
		Proxy: nil, DialContext: (Dialer{}).DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 32 << 10, DisableKeepAlives: true,
	}}
}
