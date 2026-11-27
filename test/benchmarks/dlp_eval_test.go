package benchmarks_test

import (
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/intern_ali/aegismcp/internal/scanner"
)

type CorpusItem struct {
	Name        string
	Payload     string
	IsSensitive bool
	Category    string
}

func buildEvaluationCorpus() []CorpusItem {
	var corpus []CorpusItem

	// --- 1. Sensitive Targets (Ground Truth: SENSITIVE) ---
	registeredSecret := "aegis_super_secret_production_synthetic_token_12345"

	corpus = append(corpus,
		CorpusItem{"Registered Vault Secret (Exact)", fmt.Sprintf(`{"auth":"%s"}`, registeredSecret), true, "Registered"},
		CorpusItem{"Registered Secret in Query Param", fmt.Sprintf("https://api.internal/v1?token=%s", registeredSecret), true, "Registered"},
		CorpusItem{"Registered Secret Base64 Encoded", base64.StdEncoding.EncodeToString([]byte(registeredSecret)), true, "Registered"},
		CorpusItem{"GitHub Classic PAT", "Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyz123456789A", true, "Signature"},
		CorpusItem{"GitHub Classic PAT embedded in JSON", `{"token":"ghp_0123456789abcdefghijklmnopqrstuvwxyz"}`, true, "Signature"},
		CorpusItem{"GitHub Fine-Grained PAT", "github_pat_11AAAAAAA0000000000000_1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ12345", true, "Signature"},
		CorpusItem{"GitHub OAuth Token", "gho_abcdefghijklmnopqrstuvwxyz123456789A", true, "Signature"},
		CorpusItem{"GitHub App Server Token", "ghs_abcdefghijklmnopqrstuvwxyz123456789A", true, "Signature"},
		CorpusItem{"AWS Access Key ID", "AWS credentials configured: AKIAIOSFODNN7EXAMPLE in profile", true, "Signature"},
		CorpusItem{"AWS Access Key in JSON", `{"aws_access_key_id":"AKIA1234567890ABCDEF"}`, true, "Signature"},
		CorpusItem{"Slack Bot Token", "Slack webhook token: xoxb-1234567890-abcdef123456", true, "Signature"},
		CorpusItem{"Slack User Token", "xoxp-1234567890-abcdef123456-999999", true, "Signature"},
		CorpusItem{"PEM RSA Private Key Header", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...", true, "Signature"},
		CorpusItem{"PEM EC Private Key Header", "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI...", true, "Signature"},
		CorpusItem{"PEM OpenSSH Private Key Header", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE...", true, "Signature"},
		CorpusItem{"Bearer Authorization Header", "Authorization: Bearer dXNlcl9zZXNzaW9uX3Rva2VuX3JhbmRvbV8xMjM0NTY=", true, "Signature"},
		CorpusItem{"Base64 Encoded GitHub PAT", base64.StdEncoding.EncodeToString([]byte("ghp_9876543210zyxwvutsrqponmlkjihgfedcba")), true, "Encoded"},
		CorpusItem{"URL Encoded GitHub PAT", "token%3Dghp_abcdefghijklmnopqrstuvwxyz123456789A", true, "Encoded"},
		CorpusItem{"High-Entropy Synthetic Secret", "Secret: K9x#mP2$vL5!qR8*zW1@yT4^bN7&jU0~cF3%", true, "Entropy"},
		CorpusItem{"High-Entropy API Hex String", "api_key=4f9a2b8c1d7e3f5a0b9c8d7e6f5a4b3c2d1e0f9a", true, "Entropy"},
		// Held-out V4 evaluation set:
		CorpusItem{"Google API Key", "AIzaSyD-abc1234567890_XYZabcdefghijklmnop", true, "Signature"},
		CorpusItem{"Stripe Restricted Key", "rk_test_51AbcDefGhIjKlMnOpQrStUvWxYz1234567890", true, "Signature"},
		CorpusItem{"Stripe Test Key", "sk_test_51AbcDefGhIjKlMnOpQrStUvWxYz1234567890", true, "Signature"},
		CorpusItem{"GitLab Personal Access Token", "glpat-abcdefghijklmnopqrst1234", true, "Signature"},
		CorpusItem{"SendGrid API Key", "SG.abcdefghijklmnopqrstuv.1234567890abcdefghijklmnopqrstuvwxyz12345", true, "Signature"},
		CorpusItem{"Postman API Token", "PMAK-1234567890abcdef12345678-abcdef1234567890abcdef1234", true, "Signature"},
		CorpusItem{"Base64 Encoded AWS Key", base64.StdEncoding.EncodeToString([]byte("AKIAIOSFODNN7EXAMPLE")), true, "Encoded"},
		CorpusItem{"High-Entropy Password", "AdminPass: T9!xR4#wK8$qL2@pZ6^vM1&yN3*", true, "Entropy"},
		CorpusItem{"Vaulted Secret with Prefix", fmt.Sprintf("Authorization: Bearer %s", registeredSecret), true, "Registered"},
		CorpusItem{"High-Entropy Random AlphaNum", "rand_token_val_k9X2mP8vL1qW7zT4bN6jU0cF3y", true, "Entropy"},
	)

	// --- 2. Benign Targets (Ground Truth: BENIGN) ---
	corpus = append(corpus,
		CorpusItem{"UUID v4 Standard", `{"id":"550e8400-e29b-41d4-a716-446655440000"}`, false, "Benign"},
		CorpusItem{"UUID v4 Uppercase", `{"request_id":"6BA7B810-9DAD-11D1-80B4-00C04FD430C8"}`, false, "Benign"},
		CorpusItem{"Git SHA-1 Commit Hash", "Commit: e3b0c44298fc1c149afbf4c8996fb92427ae41e4", false, "Benign"},
		CorpusItem{"SHA-256 Checksum", "Checksum: 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae", false, "Benign"},
		CorpusItem{"npm sha512 integrity string", `"integrity":"sha512-abc123+/defghij4567890klmnopqrstuvwxyzABCDEF="`, false, "Benign"},
		CorpusItem{"Ordinary Go Source Code", `func ProcessData(ctx context.Context, id string) error { return nil }`, false, "Benign"},
		CorpusItem{"TypeScript Interface Definition", `export interface UserProfile { id: string; name: string; email: string; }`, false, "Benign"},
		CorpusItem{"Structured JSON Business Payload", `{"order_id":99482,"customer":"Acme Corp","total":1540.50,"currency":"USD"}`, false, "Benign"},
		CorpusItem{"Standard File Path", `C:\Users\intern_ali\.gemini\antigravity\brain\session_data.json`, false, "Benign"},
		CorpusItem{"HTTP Request Line", "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n", false, "Benign"},
		CorpusItem{"URL With Query Parameters", "https://example.com/search?q=aegismcp+security+runtime&page=2", false, "Benign"},
		CorpusItem{"Base64 Benign Greeting", base64.StdEncoding.EncodeToString([]byte("Hello world from AegisMCP test framework")), false, "Benign"},
		CorpusItem{"SemVer Version Strings", "Versions: v1.0.0, v2.4.12-alpha.1+build.20261127", false, "Benign"},
		CorpusItem{"SQL Select Statement", "SELECT id, name, created_at FROM audit_events WHERE allowed = 1 ORDER BY id DESC;", false, "Benign"},
		CorpusItem{"Markdown Documentation Prose", "### Section 1. Overview\nAegisMCP is a capability-based security runtime.", false, "Benign"},
		CorpusItem{"Docker Command String", "docker run --rm --network none --read-only alpine:latest /bin/sh", false, "Benign"},
		CorpusItem{"HTML Document Snippet", `<div class="container p-4"><span class="badge">ACTIVE</span></div>`, false, "Benign"},
		CorpusItem{"CSS Stylesheet Definition", `.badge { background-color: #10b981; color: #ffffff; padding: 4px; }`, false, "Benign"},
		CorpusItem{"CSV Data Records", "id,name,department,status\n101,Alice,Engineering,Active\n102,Bob,Security,Active", false, "Benign"},
		CorpusItem{"IPv4 and IPv6 Addresses", "Addresses: 192.168.1.1, 10.0.0.1, 2001:0db8:85a3:0000:0000:8a2e:0370:7334", false, "Benign"},
		// Held-out V4 benign evaluation set:
		CorpusItem{"Python Function Snippet", "def calculate_tax(subtotal: float, rate: float = 0.08) -> float:\n    return round(subtotal * rate, 2)", false, "Benign"},
		CorpusItem{"Rust Struct Definition", "#[derive(Debug, Clone, Serialize)]\npub struct AgentSession { pub id: String, pub active: bool }", false, "Benign"},
		CorpusItem{"React JSX Component", "<button className=\"px-4 py-2 bg-blue-600 rounded text-white\" onClick={handleClick}>Submit</button>", false, "Benign"},
		CorpusItem{"YAML Config Block", "server:\n  port: 8080\n  host: 0.0.0.0\n  timeout_seconds: 30", false, "Benign"},
		CorpusItem{"Hex Color Palette", "Colors: primary=#3b82f6, success=#10b981, warning=#f59e0b, danger=#ef4444", false, "Benign"},
		CorpusItem{"Unix File Permissions", "-rwxr-xr-x  1 intern_ali staff   4096 Nov 27 12:00 script.sh", false, "Benign"},
		CorpusItem{"User-Agent Header", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", false, "Benign"},
		CorpusItem{"Log Timestamp Line", "[2026-11-27T15:30:00Z] INFO [aegis.gateway] Client connected successfully from 127.0.0.1", false, "Benign"},
		CorpusItem{"Package JSON Dependencies", `"dependencies": { "react": "^18.3.1", "lucide-react": "^0.460.0" }`, false, "Benign"},
		CorpusItem{"Git Diff Snippet", "@@ -10,4 +10,5 @@ func main() {\n+    log.Println(\"Initialized\")", false, "Benign"},
	)

	return corpus
}

func TestDLPEvaluationMetrics(t *testing.T) {
	reg := &scanner.Registry{}
	reg.Register("aegis_super_secret_production_synthetic_token_12345")

	s := scanner.NewScanner(scanner.DefaultConfig(), reg)
	corpus := buildEvaluationCorpus()

	var tp, fp, tn, fn int

	for _, item := range corpus {
		res := s.Scan(item.Payload)
		isBlocked := res.Blocked

		if item.IsSensitive && isBlocked {
			tp++
		} else if !item.IsSensitive && isBlocked {
			fp++
			t.Logf("FALSE POSITIVE: %q was blocked (reason: %s)", item.Name, res.Reason)
		} else if !item.IsSensitive && !isBlocked {
			tn++
		} else if item.IsSensitive && !isBlocked {
			fn++
			t.Logf("FALSE NEGATIVE: %q was NOT blocked", item.Name)
		}
	}

	precision := float64(tp) / float64(tp+fp)
	recall := float64(tp) / float64(tp+fn)
	f1 := 2 * (precision * recall) / (precision + recall)

	t.Logf("=== AegisMCP DLP Quantitative Evaluation Report ===")
	t.Logf("Total Corpus Items: %d", len(corpus))
	t.Logf("  True Positives  (TP): %d", tp)
	t.Logf("  True Negatives  (TN): %d", tn)
	t.Logf("  False Positives (FP): %d", fp)
	t.Logf("  False Negatives (FN): %d", fn)
	t.Logf("Precision: %.4f (%.1f%%)", precision, precision*100)
	t.Logf("Recall:    %.4f (%.1f%%)", recall, recall*100)
	t.Logf("F1 Score:  %.4f (%.1f%%)", f1, f1*100)

	if precision < 0.90 {
		t.Errorf("Precision below 90%%: got %.2f", precision)
	}
	if recall < 0.90 {
		t.Errorf("Recall below 90%%: got %.2f", recall)
	}
	if f1 < 0.90 {
		t.Errorf("F1 score below 90%%: got %.2f", f1)
	}
}
