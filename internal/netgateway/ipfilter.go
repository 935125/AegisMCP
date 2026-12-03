package netgateway

import (
	"fmt"
	"github.com/intern_ali/aegismcp/internal/destination"
	"net"
	"strings"
)

// IsPrivateOrRestrictedIP returns true if the IP belongs to private, loopback, or cloud-metadata ranges.
func IsPrivateOrRestrictedIP(ip net.IP) bool {
	return destination.RestrictedIP(ip)
}

// ValidateDestinationIP resolves a destination host and verifies none of its IP addresses
// map to forbidden private/cloud metadata ranges.
func ValidateDestinationIP(hostPort string) (string, error) {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		port = "443"
	}

	// Direct IP check
	if directIP := net.ParseIP(host); directIP != nil {
		if IsPrivateOrRestrictedIP(directIP) {
			return "", fmt.Errorf("PRIVATE_NETWORK_DENIED: destination %s maps to restricted IP %s", hostPort, directIP)
		}
		return net.JoinHostPort(host, port), nil
	}

	// DNS Resolution check
	ips, err := net.LookupIP(host)
	if err != nil {
		// If DNS lookup fails, return error rather than letting unresolvable requests bypass
		return "", fmt.Errorf("DESTINATION_DNS_FAILED: lookup %q: %w", host, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("DESTINATION_DNS_FAILED: no addresses")
	}

	for _, ip := range ips {
		if IsPrivateOrRestrictedIP(ip) {
			return "", fmt.Errorf("PRIVATE_NETWORK_DENIED: host %q resolved to private/metadata IP %s", host, ip)
		}
	}

	return net.JoinHostPort(host, port), nil
}

// IsHostAllowed checks if target host matches any pattern in the allowlist.
// Supports wildcards (e.g. "*.github.com", "api.github.com").
func IsHostAllowed(host string, allowlist []string) bool {
	h, _, err := net.SplitHostPort(host)
	if err == nil {
		host = h
	}
	host = strings.ToLower(host)

	for _, pattern := range allowlist {
		pattern = strings.ToLower(pattern)
		if pattern == "*" {
			return true
		}
		if pattern == host {
			return true
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // e.g. ".github.com"
			if strings.HasSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}
