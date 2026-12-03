package benchmarks

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/intern_ali/aegismcp/internal/scanner"
)

func TestLegacyFalseNegativeAttribution(t *testing.T) {
	_, _, samples := GenerateStratifiedCorpus()
	registry := &scanner.Registry{}
	_ = registry.Register(registeredSecretFixture)
	_ = registry.RegisterCanary("aegis_canary_0123456789abcdef0123456789abcdef")
	scan := scanner.NewScanner(scanner.DefaultConfig(), registry)
	byName := map[string]int{}
	count := 0
	for _, sample := range samples {
		if sample.IsSensitive && !scan.Scan(sample.Payload).Blocked {
			byName[sample.Name]++
			count++
		}
	}
	encoded, _ := json.Marshal(samples)
	result, _ := json.Marshal(map[string]interface{}{"samples": len(samples), "corpus_sha256": fmt.Sprintf("%x", sha256.Sum256(encoded)), "false_negatives": count, "by_name": byName})
	t.Log(string(result))
	if path := os.Getenv("AEGIS_ATTRIBUTION_OUTPUT"); path != "" {
		if err := os.WriteFile(path, result, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
