package destination

import (
	"context"
	"fmt"
	"net"
	"testing"
)

func TestCanonicalTargetRejectsAmbiguousAndRestrictedDestinations(t *testing.T) {
	for _, raw := range []string{"http://example.com/x", "https://user@example.com/x", "https://example.com/x#fragment", "https://example.com:8443/x", "https://127.0.0.1/x", "https://[::ffff:127.0.0.1]/x", "https://localhost./x", "https://example.com/a/../b", "https://example.com/%2e%2e/b", "https://example.com/a%2fb", "https://example.com/%252e%252e/b", "https://example.com//x", "https://example.com\\@evil.invalid/x"} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("ambiguous or restricted target accepted: %s", raw)
		}
	}
	target, err := Parse("https://API.GITHUB.COM.:443/repos/demo/project/issues?per_page=50")
	if err != nil || target.Origin != "https://api.github.com" || target.Path != "/repos/demo/project/issues?per_page=50" {
		t.Fatal("canonical origin/path disagreement")
	}
}

func TestDialUsesOnlyValidatedAnswersAndNeverResolvesTwice(t *testing.T) {
	for _, answers := range [][]string{{"8.8.8.8", "127.0.0.1"}, {"::ffff:10.0.0.1"}, {"169.254.169.254"}, {""}} {
		calls := 0
		d := Dialer{Resolve: func(context.Context, string) ([]string, error) { return answers, nil }, Connect: func(context.Context, string, string) (net.Conn, error) {
			calls++
			return nil, fmt.Errorf("unexpected dial")
		}}
		if _, err := d.DialContext(context.Background(), "tcp", "alias.example.com:443"); err == nil || calls != 0 {
			t.Fatal("restricted DNS/CNAME answer reached connection")
		}
	}
	resolutions, connections := 0, 0
	d := Dialer{Resolve: func(context.Context, string) ([]string, error) {
		resolutions++
		if resolutions > 1 {
			return []string{"127.0.0.1"}, nil
		}
		return []string{"8.8.8.8"}, nil
	}, Connect: func(_ context.Context, _ string, addr string) (net.Conn, error) {
		connections++
		if addr != "8.8.8.8:443" {
			t.Fatal("unpinned destination connected")
		}
		return nil, fmt.Errorf("synthetic no network")
	}}
	_, _ = d.DialContext(context.Background(), "tcp", "alias.example.com:443")
	if resolutions != 1 || connections != 1 {
		t.Fatal("destination was resolved again after validation")
	}
}
