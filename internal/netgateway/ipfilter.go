package netgateway

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var privateCIDRs []*net.IPNet

func init() {
	cidrs := []string{
		"10.0.0.0/8",          // RFC 1918
		"172.16.0.0/12",       // RFC 1918
		"192.168.0.0/16",      // RFC 1918
		"169.254.0.0/16",      // IPv4 Link-Local / AWS Metadata (169.254.169.254)
		"127.0.0.0/8",        // IPv4 Loopback
		"0.0.0.0/8",          // Current network
		"100.64.0.0/10",      // Shared Address Space (RFC 6598)
		"192.0.0.0/24",       // IETF Protocol Assignments
		"192.0.2.0/24",       // TEST-NET-1
		"198.18.0.0/15",      // Network benchmark tests
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"224.0.0.0/4",        // Multicast
		"240.0.0.0/4",        // Reserved
		"::1/128",            // IPv6 Loopback
		"fc00::/7",           // Unique Local Addresses (ULA)
		"fe80::/10",          // IPv6 Link-Local
		"ff00::/8",           // IPv6 Multicast
	}

	for _, c := range cidrs {
		_, netCIDR, err := net.ParseCIDR(c)
		if err == nil {
			privateCIDRs = append(privateCIDRs, netCIDR)
		}
	}
}

// IsPrivateOrRestrictedIP returns true if the IP belongs to private, loopback, or cloud-metadata ranges.
func IsPrivateOrRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		return true
	}

	normIP := net.ParseIP(addr.String())
	if normIP == nil {
		return true
	}
	for _, cidr := range privateCIDRs {
		if cidr.Contains(normIP) {
			return true
		}
	}
	return false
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
