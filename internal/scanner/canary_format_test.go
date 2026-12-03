package scanner

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestUnregisteredReservedCanaryDoesNotDependOnEntropy(t *testing.T) {
	scan := NewScanner(DefaultConfig(), &Registry{})
	fixture := "aegis_canary_" + strings.Repeat("a", 32)
	for _, payload := range []string{fixture, `{"tool_result":"` + fixture + `"}`, "X-Fixture: " + base64.StdEncoding.EncodeToString([]byte(fixture))} {
		if result := scan.Scan(payload); !result.Blocked || result.DetectionType == DetectionCanarySecret {
			t.Fatal("unregistered reserved marker missed or falsely attributed to registry")
		}
	}
	if scan.Scan("Documentation for aegis_canary_format and synthetic markers.").Blocked {
		t.Fatal("canary documentation falsely blocked")
	}
}
