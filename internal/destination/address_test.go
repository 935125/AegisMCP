package destination

import (
	"net"
	"testing"
)

func TestExternalAddressPolicy(t *testing.T) {
	for _, value := range []string{"", "127.0.0.1", "::1", "::ffff:127.0.0.1", "::ffff:10.1.2.3", "169.254.169.254", "fe80::1", "fc00::1", "100.64.0.1", "192.0.2.1", "198.18.0.1", "2001:db8::1", "2002:7f00:1::", "64:ff9b::7f00:1", "3fff::1", "224.0.0.1"} {
		if !RestrictedIP(net.ParseIP(value)) {
			t.Errorf("restricted fixture accepted: %q", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if RestrictedIP(net.ParseIP(value)) {
			t.Errorf("global address rejected: %q", value)
		}
	}
}
