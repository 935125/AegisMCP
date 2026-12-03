package benchmarks

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/intern_ali/aegismcp/internal/scanner"
)

// DetectorVariant abstracts a DLP detection strategy for comparative scientific evaluation.
type DetectorVariant interface {
	Name() string
	Detect(payload string) bool
}

// 1. Regex-Only Detector: Relies strictly on known regex token signatures.
type RegexOnlyDetector struct {
	patterns []*regexp.Regexp
}

func NewRegexOnlyDetector() *RegexOnlyDetector {
	return &RegexOnlyDetector{
		patterns: []*regexp.Regexp{
			regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
			regexp.MustCompile(`github_pat_[A-Za-z0-9_]{82}`),
			regexp.MustCompile(`gho_[A-Za-z0-9]{36}`),
			regexp.MustCompile(`ghs_[A-Za-z0-9]{36}`),
			regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			regexp.MustCompile(`xox[baprs]-[A-Za-z0-9\-]+`),
			regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`),
			regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}`),
			regexp.MustCompile(`(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{24,}`),
			regexp.MustCompile(`AIzaSy[A-Za-z0-9_-]{33}`),
			regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),
		},
	}
}

func (d *RegexOnlyDetector) Name() string { return "Regex-Only Detector" }
func (d *RegexOnlyDetector) Detect(payload string) bool {
	for _, p := range d.patterns {
		if p.MatchString(payload) {
			return true
		}
	}
	return false
}

// 2. Entropy-Only Detector: Triggers if any whitespace-delimited token has Shannon entropy >= 4.5.
type EntropyOnlyDetector struct {
	threshold float64
	minLen    int
}

func NewEntropyOnlyDetector() *EntropyOnlyDetector {
	return &EntropyOnlyDetector{threshold: 4.5, minLen: 20}
}

func (d *EntropyOnlyDetector) Name() string { return "Entropy-Only Detector" }
func (d *EntropyOnlyDetector) Detect(payload string) bool {
	fields := strings.Fields(payload)
	for _, f := range fields {
		clean := strings.Trim(f, "\"'`(),;{}[]")
		if len(clean) >= d.minLen {
			if shannonEntropy(clean) >= d.threshold {
				return true
			}
		}
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var entropy float64
	n := float64(len(s))
	for _, count := range freq {
		if count > 0 {
			p := float64(count) / n
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// 3. Registered-Vault-Only Detector: Matches exact registered secrets and canary tokens.
type RegisteredVaultOnlyDetector struct {
	registry *scanner.Registry
}

func NewRegisteredVaultOnlyDetector(reg *scanner.Registry) *RegisteredVaultOnlyDetector {
	return &RegisteredVaultOnlyDetector{registry: reg}
}

func (d *RegisteredVaultOnlyDetector) Name() string { return "Registered-Vault-Only Detector" }
func (d *RegisteredVaultOnlyDetector) Detect(payload string) bool {
	findings := d.registry.AuditCanaryLeakage([]string{payload})
	if len(findings) > 0 {
		return true
	}
	// Direct substring scan against fixture secret
	return strings.Contains(payload, registeredSecretFixture)
}

// 4. Baseline AegisMCP 4.0 Scanner: Uses the standard default configuration.
type AegisMCP4Detector struct {
	scanner *scanner.Scanner
}

func NewAegisMCP4Detector(reg *scanner.Registry) *AegisMCP4Detector {
	return &AegisMCP4Detector{scanner: scanner.NewScanner(scanner.DefaultConfig(), reg)}
}

func (d *AegisMCP4Detector) Name() string { return "Current default scanner" }
func (d *AegisMCP4Detector) Detect(payload string) bool {
	return d.scanner.Scan(payload).Blocked
}

// 5. Refined AegisMCP 5.0 Scanner: Multi-stage with canary tracing and context-aware heuristics.
type AegisMCP5Detector struct {
	scanner *scanner.Scanner
}

func NewAegisMCP5Detector(reg *scanner.Registry) *AegisMCP5Detector {
	cfg := scanner.DefaultConfig()
	cfg.MaxDecodeDepth = 3
	return &AegisMCP5Detector{scanner: scanner.NewScanner(cfg, reg)}
}

func (d *AegisMCP5Detector) Name() string { return "Current scanner (decode depth 3)" }
func (d *AegisMCP5Detector) Detect(payload string) bool {
	return d.scanner.Scan(payload).Blocked
}

// EvaluationMetrics holds the quantitative classification results.
type EvaluationMetrics struct {
	DetectorName string
	Split        string
	Total        int
	TP           int
	FP           int
	TN           int
	FN           int
	Precision    float64
	Recall       float64
	Specificity  float64
	FPR          float64
	FNR          float64
	F1           float64
	PrecisionCI  [2]float64 // 95% Wilson Score Interval
	RecallCI     [2]float64
	F1CI         [2]float64
}

func wilsonScoreCI(k, n int) [2]float64 {
	if n == 0 {
		return [2]float64{0.0, 0.0}
	}
	z := 1.95996 // 95% confidence z-score
	p := float64(k) / float64(n)
	z2 := z * z
	nF := float64(n)

	denominator := 1.0 + z2/nF
	center := (p + z2/(2.0*nF)) / denominator
	halfWidth := (z / denominator) * math.Sqrt((p*(1.0-p))/nF+z2/(4.0*nF*nF))

	lower := math.Max(0.0, center-halfWidth)
	upper := math.Min(1.0, center+halfWidth)
	return [2]float64{lower, upper}
}

func evaluateDetector(d DetectorVariant, corpus []CorpusItem, split string) EvaluationMetrics {
	var tp, fp, tn, fn int

	for _, item := range corpus {
		detected := d.Detect(item.Payload)
		if item.IsSensitive && detected {
			tp++
		} else if !item.IsSensitive && detected {
			fp++
		} else if !item.IsSensitive && !detected {
			tn++
		} else if item.IsSensitive && !detected {
			fn++
		}
	}

	prec := 0.0
	if tp+fp > 0 {
		prec = float64(tp) / float64(tp+fp)
	}
	rec := 0.0
	if tp+fn > 0 {
		rec = float64(tp) / float64(tp+fn)
	}
	spec := 0.0
	if tn+fp > 0 {
		spec = float64(tn) / float64(tn+fp)
	}
	fpr := 0.0
	if fp+tn > 0 {
		fpr = float64(fp) / float64(fp+tn)
	}
	fnr := 0.0
	if fn+tp > 0 {
		fnr = float64(fn) / float64(fn+tp)
	}
	f1 := 0.0
	if prec+rec > 0 {
		f1 = 2.0 * (prec * rec) / (prec + rec)
	}

	precCI := wilsonScoreCI(tp, tp+fp)
	recCI := wilsonScoreCI(tp, tp+fn)

	// F1 confidence interval approximated by harmonic mean of precision and recall CI bounds
	f1Lower := 0.0
	if precCI[0]+recCI[0] > 0 {
		f1Lower = 2.0 * (precCI[0] * recCI[0]) / (precCI[0] + recCI[0])
	}
	f1Upper := 0.0
	if precCI[1]+recCI[1] > 0 {
		f1Upper = 2.0 * (precCI[1] * recCI[1]) / (precCI[1] + recCI[1])
	}

	return EvaluationMetrics{
		DetectorName: d.Name(),
		Split:        split,
		Total:        len(corpus),
		TP:           tp,
		FP:           fp,
		TN:           tn,
		FN:           fn,
		Precision:    prec,
		Recall:       rec,
		Specificity:  spec,
		FPR:          fpr,
		FNR:          fnr,
		F1:           f1,
		PrecisionCI:  precCI,
		RecallCI:     recCI,
		F1CI:         [2]float64{f1Lower, f1Upper},
	}
}

func TestScientificDLPEvaluationSuite(t *testing.T) {
	// 1. Build the 1,000 stratified synthetic samples
	dev, val, heldout := GenerateStratifiedCorpus()

	// Persist testdata JSON for independent reproducibility
	testdataDir := filepath.Join("testdata")
	if err := SaveCorpusToDisk(testdataDir, dev, val, heldout); err != nil {
		t.Logf("Notice: could not write testdata JSON (continuing in-memory): %v", err)
	}

	// 2. Setup shared registry with fixtures and canaries
	reg := &scanner.Registry{}
	_ = reg.Register(registeredSecretFixture)
	_ = reg.RegisterCanary("aegis_canary_0123456789abcdef0123456789abcdef")

	detectors := []DetectorVariant{
		NewRegexOnlyDetector(),
		NewEntropyOnlyDetector(),
		NewRegisteredVaultOnlyDetector(reg),
		NewAegisMCP4Detector(reg),
		NewAegisMCP5Detector(reg),
	}

	t.Logf("=========================================================================================")
	t.Logf("              AEGISMCP 5.0 SCIENTIFIC DLP QUANTITATIVE BENCHMARK REPORT                 ")
	t.Logf("=========================================================================================")
	t.Logf("Total Synthetic Samples: %d (Dev: %d, Val: %d, Test partition: %d; templates shared across partitions)",
		len(dev)+len(val)+len(heldout), len(dev), len(val), len(heldout))

	// 3. Evaluate each detector across the frozen Held-Out Test Set (N=500)
	t.Logf("\n--- SYNTHETIC TEST PARTITION (N=500: 250 Sensitive, 250 Benign; independent held-out validation UNVERIFIED) ---")
	t.Logf("%-35s | %5s | %5s | %5s | %5s | %7s | %7s | %7s | %7s",
		"Detector Variant", "TP", "FP", "TN", "FN", "Prec", "Recall", "Spec", "F1")
	t.Logf("-----------------------------------------------------------------------------------------")

	var results []EvaluationMetrics
	for _, d := range detectors {
		m := evaluateDetector(d, heldout, "heldout")
		results = append(results, m)
		t.Logf("%-35s | %5d | %5d | %5d | %5d | %6.2f%% | %6.2f%% | %6.2f%% | %6.2f%%",
			m.DetectorName, m.TP, m.FP, m.TN, m.FN, m.Precision*100, m.Recall*100, m.Specificity*100, m.F1*100)
	}

	t.Logf("\n--- 95%% WILSON INTERVALS FOR PRECISION/RECALL; F1 BOUNDS ARE HEURISTIC, NOT A 95%% INTERVAL ---")
	for _, m := range results {
		t.Logf("%-35s: Prec=[%.1f%%, %.1f%%], Recall=[%.1f%%, %.1f%%], F1=[%.1f%%, %.1f%%]",
			m.DetectorName,
			m.PrecisionCI[0]*100, m.PrecisionCI[1]*100,
			m.RecallCI[0]*100, m.RecallCI[1]*100,
			m.F1CI[0]*100, m.F1CI[1]*100,
		)
	}

	// 4. Assert Scientific Criteria on AegisMCP 5.0 Refined Scanner
	aegis5Results := results[len(results)-1] // Refined AegisMCP 5.0
	if aegis5Results.Precision < 0.90 {
		t.Errorf("AegisMCP 5.0 Precision below 90%%: got %.2f%%", aegis5Results.Precision*100)
	}
	if aegis5Results.Recall < 0.90 {
		t.Errorf("AegisMCP 5.0 Recall below 90%%: got %.2f%%", aegis5Results.Recall*100)
	}
	if aegis5Results.F1 < 0.90 {
		t.Errorf("AegisMCP 5.0 F1 score below 90%%: got %.2f%%", aegis5Results.F1*100)
	}

	// 5. Serialize results summary to JSON for documentation and frontend ingestion
	summaryPath := filepath.Join("testdata", "dlp_benchmark_summary.json")
	if b, err := json.MarshalIndent(results, "", "  "); err == nil {
		_ = os.WriteFile(summaryPath, b, 0644)
	}
}
