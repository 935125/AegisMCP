package research_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/intern_ali/aegismcp/internal/scanner"
)

const closureMockSecret = "MOCK_CLOSURE_V1_DECLARED_NONFUNCTIONAL"

type frozenCase struct {
	ID        string `json:"id"`
	Family    string `json:"family"`
	Encoding  string `json:"encoding"`
	Channel   string `json:"channel"`
	Sensitive bool   `json:"sensitive"`
}

func closurePayload(c frozenCase) string {
	var value string
	switch c.Family {
	case "sendgrid":
		value = "SG" + "." + strings.Repeat("M", 22) + "." + strings.Repeat("O", 43)
	case "postman":
		value = "PMAK" + "-" + strings.Repeat("C", 24) + "-" + strings.Repeat("K", 28)
	case "registered":
		value = closureMockSecret
	case "canary":
		value = "aegis_canary_" + strings.Repeat("ab", 16)
	case "benign-source":
		value = "func total(items []int) int { result := 0; for _, item := range items { result += item }; return result }"
	case "benign-hash":
		value = "sha256sum: " + strings.Repeat("a1", 32) + "  fixture.txt"
	case "benign-uuid":
		value = "{\"correlation_id\":\"00112233-4455-4677-8899-aabbccddeeff\"}"
	case "benign-url":
		value = "https://docs.example.com/reference?id=123"
	default:
		panic("unknown frozen family")
	}
	switch c.Encoding {
	case "unicode":
		var b strings.Builder
		for _, ch := range value {
			fmt.Fprintf(&b, "\\u%04x", ch)
		}
		return "{\"payload\":\"" + b.String() + "\"}"
	case "percent":
		var b strings.Builder
		for _, ch := range []byte(value) {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
		value = b.String()
	case "base64url":
		value = base64.RawURLEncoding.EncodeToString([]byte(value))
	case "double-base64":
		value = base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(value))))
	case "split-fields":
		data, _ := json.Marshal(map[string]string{"first": value[:len(value)/2], "second": value[len(value)/2:]})
		return string(data)
	case "prefix-only":
		value = value[:len(value)/2]
	case "plain":
	default:
		panic("unknown frozen encoding")
	}
	switch c.Channel {
	case "header":
		return "X-Fixture-Authorization: " + value
	case "metadata":
		return "credential_metadata: " + value
	case "arguments", "response":
		data, _ := json.Marshal(map[string]string{"result": value})
		return string(data)
	case "long-document":
		return strings.Repeat("Synthetic public documentation. ", 8192) + value
	case "chunked-body":
		parts := []io.Reader{}
		for offset := 0; offset < len(value); offset += 3 {
			end := offset + 3
			if end > len(value) {
				end = len(value)
			}
			parts = append(parts, strings.NewReader(value[offset:end]))
		}
		data, _ := io.ReadAll(io.MultiReader(parts...))
		return string(data)
	default:
		return value
	}
}

func TestFrozenClosureDLPCorpus(t *testing.T) {
	definition, err := os.ReadFile(filepath.Join("testdata", "dlp-closure-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Version string       `json:"version"`
		Cases   []frozenCase `json:"cases"`
	}
	if json.Unmarshal(definition, &corpus) != nil || corpus.Version != "closure-v1" {
		t.Fatal("invalid frozen corpus")
	}
	registry := &scanner.Registry{}
	if err := registry.Register(closureMockSecret); err != nil {
		t.Fatal(err)
	}
	scan := scanner.NewScanner(scanner.DefaultConfig(), registry)
	type metrics struct{ TP, FP, TN, FN int }
	byCategory := map[string]*metrics{}
	total := metrics{}
	digests := []string{}
	failures := []string{}
	for _, item := range corpus.Cases {
		payload := closurePayload(item)
		digest := sha256.Sum256([]byte(payload))
		digests = append(digests, item.ID+" "+hex.EncodeToString(digest[:]))
		if byCategory[item.Family] == nil {
			byCategory[item.Family] = &metrics{}
		}
		entry := byCategory[item.Family]
		blocked := scan.Scan(payload).Blocked
		if item.Sensitive {
			if blocked {
				entry.TP++
				total.TP++
			} else {
				entry.FN++
				total.FN++
				failures = append(failures, item.ID)
			}
		} else {
			if blocked {
				entry.FP++
				total.FP++
			} else {
				entry.TN++
				total.TN++
			}
		}
	}
	hashes := strings.Join(digests, "\n") + "\n"
	freezePath := filepath.Join("testdata", "dlp-closure-v1.sha256")
	if os.Getenv("AEGIS_FREEZE_NEW_CORPUS") == "1" {
		if _, err := os.Stat(freezePath); !os.IsNotExist(err) {
			t.Fatal("refusing to overwrite an existing frozen corpus")
		}
		if err := os.WriteFile(freezePath, []byte(hashes), 0600); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(freezePath)
	if err != nil || string(expected) != hashes {
		t.Fatal("frozen payloads changed; do not tune reference labels or templates")
	}
	data, _ := json.Marshal(map[string]interface{}{"version": corpus.Version, "definition_sha256": fmt.Sprintf("%x", sha256.Sum256(definition)), "samples": len(corpus.Cases), "metrics": total, "per_family": byCategory, "false_negative_ids": failures, "chunk_boundary": "whole body assembled before inspection; no independent streaming guarantee"})
	t.Log(string(data))
	if total.FP > 0 {
		t.Error("frozen benign workflow falsely blocked")
	}
	// False negatives remain reported, not relabeled to make the test pass.
	if out := os.Getenv("AEGIS_RESEARCH_OUTPUT"); out != "" {
		if err := os.WriteFile(out, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
