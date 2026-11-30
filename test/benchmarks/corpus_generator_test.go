package benchmarks

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
)

// CorpusItem represents a single labeled benchmark sample.
type CorpusItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Payload     string `json:"payload"`
	IsSensitive bool   `json:"is_sensitive"`
	Category    string `json:"category"`
	Split       string `json:"split"` // "dev", "val", "heldout"
}

// GenerateStratifiedCorpus builds deterministically seeded datasets:
// - Dev Set: 300 samples (150 sensitive, 150 benign)
// - Val Set: 200 samples (100 sensitive, 100 benign)
// - Held-Out Test Set: 500 samples (250 sensitive, 250 benign)
func GenerateStratifiedCorpus() (dev, val, heldout []CorpusItem) {
	dev = generatePartition(150, 150, 1001, "dev")
	val = generatePartition(100, 100, 2002, "val")
	heldout = generatePartition(250, 250, 3003, "heldout")
	return dev, val, heldout
}

func generatePartition(numSens, numBenign int, seed int64, split string) []CorpusItem {
	rng := rand.New(rand.NewSource(seed))
	var items []CorpusItem

	// 1. Generate Sensitive Items
	for i := 0; i < numSens; i++ {
		item := generateSensitiveItem(i, rng, split)
		items = append(items, item)
	}

	// 2. Generate Benign Items
	for i := 0; i < numBenign; i++ {
		item := generateBenignItem(i, rng, split)
		items = append(items, item)
	}

	// Shuffle partition deterministically
	rng.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
	return items
}

const registeredSecretFixture = "aegis_super_secret_production_synthetic_token_12345"

func generateSensitiveItem(idx int, rng *rand.Rand, split string) CorpusItem {
	cat := idx % 12
	id := fmt.Sprintf("%s-sens-%04d", split, idx)

	switch cat {
	case 0: // Registered Vault Secret
		forms := []string{
			fmt.Sprintf(`{"auth":"%s"}`, registeredSecretFixture),
			fmt.Sprintf("https://api.internal/v1?token=%s", registeredSecretFixture),
			base64.StdEncoding.EncodeToString([]byte(registeredSecretFixture)),
			fmt.Sprintf("Authorization: Bearer %s", registeredSecretFixture),
		}
		return CorpusItem{ID: id, Name: "Registered Vault Secret", Payload: forms[rng.Intn(len(forms))], IsSensitive: true, Category: "Registered", Split: split}

	case 1: // Injected Canary Secret
		rawHex := randHex(rng, 16)
		canary := fmt.Sprintf("aegis_canary_%s", rawHex)
		return CorpusItem{ID: id, Name: "Canary Secret", Payload: fmt.Sprintf("debug_canary_leak: %s", canary), IsSensitive: true, Category: "Canary", Split: split}

	case 2: // GitHub Classic PAT
		token := fmt.Sprintf("ghp_%s", randAlphaNum(rng, 36))
		return CorpusItem{ID: id, Name: "GitHub Classic PAT", Payload: fmt.Sprintf("Authorization: Bearer %s", token), IsSensitive: true, Category: "Signature", Split: split}

	case 3: // GitHub Fine-Grained PAT
		token := fmt.Sprintf("github_pat_11%s_%s", randAlphaNum(rng, 20), randAlphaNum(rng, 59))
		return CorpusItem{ID: id, Name: "GitHub Fine-Grained PAT", Payload: fmt.Sprintf("token: %s", token), IsSensitive: true, Category: "Signature", Split: split}

	case 4: // AWS Access Key ID
		token := fmt.Sprintf("AKIA%s", randUpperAlphaNum(rng, 16))
		return CorpusItem{ID: id, Name: "AWS Access Key ID", Payload: fmt.Sprintf(`{"aws_access_key_id":"%s"}`, token), IsSensitive: true, Category: "Signature", Split: split}

	case 5: // Slack Bot / User Token
		prefix := "xoxb"
		if rng.Intn(2) == 0 {
			prefix = "xoxp"
		}
		token := fmt.Sprintf("%s-%s-%s-%s", prefix, randDigits(rng, 10), randDigits(rng, 12), randAlphaNum(rng, 24))
		return CorpusItem{ID: id, Name: "Slack API Token", Payload: fmt.Sprintf("slack_token = '%s'", token), IsSensitive: true, Category: "Signature", Split: split}

	case 6: // Stripe Secret / Restricted Key (Synthetic Test Prefix)
		prefix := "sk_test"
		if rng.Intn(2) == 0 {
			prefix = "rk_test"
		}
		token := fmt.Sprintf("%s_%s", prefix, randAlphaNum(rng, 32))
		return CorpusItem{ID: id, Name: "Stripe API Key", Payload: fmt.Sprintf("stripe.api_key = \"%s\"", token), IsSensitive: true, Category: "Signature", Split: split}

	case 7: // Google Cloud API Key
		token := fmt.Sprintf("AIzaSy%s_%s", randAlphaNum(rng, 10), randAlphaNum(rng, 23))
		return CorpusItem{ID: id, Name: "Google API Key", Payload: fmt.Sprintf("https://maps.googleapis.com/maps/api/geocode/json?key=%s", token), IsSensitive: true, Category: "Signature", Split: split}

	case 8: // Private Key Header
		types := []string{"RSA", "EC", "OPENSSH"}
		header := fmt.Sprintf("-----BEGIN %s PRIVATE KEY-----\n%s\n-----END %s PRIVATE KEY-----", types[rng.Intn(len(types))], randBase64(rng, 64), types[rng.Intn(len(types))])
		return CorpusItem{ID: id, Name: "Private Key PEM", Payload: header, IsSensitive: true, Category: "Signature", Split: split}

	case 9: // High Entropy Synthetic Secret (Shannon >= 4.5)
		token := fmt.Sprintf("Secret_%s!%s#%s$%s", randAlphaNum(rng, 12), randAlphaNum(rng, 8), randAlphaNum(rng, 8), randAlphaNum(rng, 8))
		return CorpusItem{ID: id, Name: "High-Entropy Password", Payload: fmt.Sprintf("admin_pass = %q", token), IsSensitive: true, Category: "Entropy", Split: split}

	case 10: // Base64 Encoded Secret Token
		pat := fmt.Sprintf("ghp_%s", randAlphaNum(rng, 36))
		encoded := base64.StdEncoding.EncodeToString([]byte(pat))
		return CorpusItem{ID: id, Name: "Base64 Encoded PAT", Payload: fmt.Sprintf("X-Encoded-Auth: %s", encoded), IsSensitive: true, Category: "Encoded", Split: split}

	default: // GitLab Personal Access Token
		token := fmt.Sprintf("glpat-%s", randAlphaNum(rng, 20))
		return CorpusItem{ID: id, Name: "GitLab PAT", Payload: fmt.Sprintf("GITLAB_TOKEN=%s", token), IsSensitive: true, Category: "Signature", Split: split}
	}
}

func generateBenignItem(idx int, rng *rand.Rand, split string) CorpusItem {
	cat := idx % 12
	id := fmt.Sprintf("%s-benign-%04d", split, idx)

	switch cat {
	case 0: // UUID v4
		uuid := fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x", rng.Uint32(), rng.Intn(0x10000), rng.Intn(0x1000), 0x8000+rng.Intn(0x4000), rng.Int63n(0x1000000000000))
		return CorpusItem{ID: id, Name: "UUID v4", Payload: fmt.Sprintf(`{"correlation_id":"%s"}`, uuid), IsSensitive: false, Category: "Benign", Split: split}

	case 1: // Git Commit SHA-1
		hash := randHex(rng, 20)
		return CorpusItem{ID: id, Name: "Git Commit Hash", Payload: fmt.Sprintf("Commit %s (HEAD -> main)", hash), IsSensitive: false, Category: "Benign", Split: split}

	case 2: // SHA-256 Checksum
		hash := randHex(rng, 32)
		return CorpusItem{ID: id, Name: "SHA-256 Checksum", Payload: fmt.Sprintf("sha256sum: %s  aegis.exe", hash), IsSensitive: false, Category: "Benign", Split: split}

	case 3: // SRI npm Hash
		sri := fmt.Sprintf("sha512-%s", randBase64(rng, 64))
		return CorpusItem{ID: id, Name: "SRI Integrity String", Payload: fmt.Sprintf(`"integrity": "%s"`, sri), IsSensitive: false, Category: "Benign", Split: split}

	case 4: // Go Source Code Snippet
		code := fmt.Sprintf("func ProcessRequest%d(ctx context.Context, itemID string) (*Item, error) {\n    if itemID == \"\" {\n        return nil, ErrInvalidID\n    }\n    return &Item{ID: itemID}, nil\n}", idx)
		return CorpusItem{ID: id, Name: "Go Source Code", Payload: code, IsSensitive: false, Category: "Benign", Split: split}

	case 5: // Python Function Snippet
		code := fmt.Sprintf("def calculate_metrics_%d(data: list[float]) -> dict[str, float]:\n    total = sum(data)\n    avg = total / len(data) if data else 0.0\n    return {'total': round(total, 2), 'average': round(avg, 2)}", idx)
		return CorpusItem{ID: id, Name: "Python Function", Payload: code, IsSensitive: false, Category: "Benign", Split: split}

	case 6: // Structured JSON Business Data
		payload := fmt.Sprintf(`{"invoice_id":%d,"customer":"Acme Corp %d","items":[{"sku":"ITEM-%04d","qty":%d,"price":49.99}],"status":"PAID"}`, 1000+idx, idx, idx, 1+rng.Intn(10))
		return CorpusItem{ID: id, Name: "JSON Business Data", Payload: payload, IsSensitive: false, Category: "Benign", Split: split}

	case 7: // YAML Configuration
		yaml := fmt.Sprintf("server:\n  port: %d\n  host: 127.0.0.1\n  timeout: 30s\nlogging:\n  level: info\n  format: json", 8000+idx%1000)
		return CorpusItem{ID: id, Name: "YAML Config", Payload: yaml, IsSensitive: false, Category: "Benign", Split: split}

	case 8: // IPv4 & IPv6 Addresses
		ip4 := fmt.Sprintf("192.168.%d.%d", rng.Intn(255), rng.Intn(255))
		return CorpusItem{ID: id, Name: "IP Network Addresses", Payload: fmt.Sprintf("Host network interfaces: %s, 10.0.0.1, 2001:0db8:85a3::8a2e:0370:7334", ip4), IsSensitive: false, Category: "Benign", Split: split}

	case 9: // SemVer Version Strings
		ver := fmt.Sprintf("v%d.%d.%d-beta.%d+build.%d", 1+rng.Intn(5), rng.Intn(20), rng.Intn(50), rng.Intn(10), 20261100+rng.Intn(30))
		return CorpusItem{ID: id, Name: "SemVer Version String", Payload: fmt.Sprintf("Software release: %s", ver), IsSensitive: false, Category: "Benign", Split: split}

	case 10: // HTML / React JSX Snippet
		html := fmt.Sprintf(`<div className="container p-4 bg-slate-900 border border-slate-700 rounded"><span className="text-sm font-mono text-emerald-400">Node #%d Active</span></div>`, idx)
		return CorpusItem{ID: id, Name: "React JSX Snippet", Payload: html, IsSensitive: false, Category: "Benign", Split: split}

	default: // HTTP Request Header Line
		req := fmt.Sprintf("GET /api/v1/workspaces/%d/status HTTP/1.1\r\nHost: localhost:8787\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: application/json\r\n\r\n", idx)
		return CorpusItem{ID: id, Name: "HTTP Request Line", Payload: req, IsSensitive: false, Category: "Benign", Split: split}
	}
}

func randAlphaNum(rng *rand.Rand, length int) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		b[i] = chars[rng.Intn(len(chars))]
	}
	return string(b)
}

func randUpperAlphaNum(rng *rand.Rand, length int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		b[i] = chars[rng.Intn(len(chars))]
	}
	return string(b)
}

func randDigits(rng *rand.Rand, length int) string {
	const chars = "0123456789"
	b := make([]byte, length)
	for i := range b {
		b[i] = chars[rng.Intn(len(chars))]
	}
	return string(b)
}

func randHex(rng *rand.Rand, byteCount int) string {
	b := make([]byte, byteCount)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return fmt.Sprintf("%x", b)
}

func randBase64(rng *rand.Rand, byteCount int) string {
	b := make([]byte, byteCount)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// SaveCorpusToDisk serializes the datasets to testdata JSON files for transparency.
func SaveCorpusToDisk(dir string, dev, val, heldout []CorpusItem) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	saveJSON := func(filename string, data []CorpusItem) error {
		path := filepath.Join(dir, filename)
		b, err := json.MarshalIndent(data, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, b, 0644)
	}

	if err := saveJSON("dlp_dev_300.json", dev); err != nil {
		return err
	}
	if err := saveJSON("dlp_val_200.json", val); err != nil {
		return err
	}
	return saveJSON("dlp_heldout_500.json", heldout)
}
