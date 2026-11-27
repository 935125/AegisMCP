// Command aegis is the AegisMCP main entry point and CLI.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/gateway"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/isolation"
	"github.com/intern_ali/aegismcp/internal/management"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/providers/mockapi"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

const version = "2.0.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Printf("AegisMCP %s\n", version)
	case "serve":
		if err := cmdServe(os.Args[2:]); err != nil {
			logStderr("serve error: %v", err)
			os.Exit(1)
		}
	case "doctor":
		cmdDoctor()
	case "status":
		fmt.Println("AegisMCP: use 'aegis serve' to start the gateway.")
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %q\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `AegisMCP `+version+` — Capability-Based Security Runtime for Agentic AI

Usage:
  aegis version          Print version and exit
  aegis serve            Start the MCP gateway (stdio transport by default)
  aegis doctor           Check environment prerequisites
  aegis status           Print current status

Flags for 'serve':
  --transport stdio      Use stdio transport (default, for MCP clients)
  --config <path>        Path to aegis.yaml config file
  --mode observe|broker|enforce  Override execution mode
`)
}

func cmdDoctor() {
	fmt.Println("=== AegisMCP Doctor ===")
	fmt.Printf("Version : %s\n", version)
	fmt.Printf("Platform: %s\n", isolation.DetectIsolation().Platform)

	iso := isolation.DetectIsolation()
	fmt.Printf("Docker  : %v\n", iso.DockerAvailable)
	fmt.Printf("WSL     : %v\n", iso.WSLAvailable)
	fmt.Printf("Enforce : %v\n", iso.EnforceReady)
	if !iso.EnforceReady {
		fmt.Printf("Note    : %s\n", iso.Message)
	}
	fmt.Println("======================")
}

func cmdServe(args []string) error {
	// Parse flags.
	transport := "stdio"
	configPath := ""
	modeOverride := ""

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--transport":
			if i+1 < len(args) {
				transport = args[i+1]
				i++
			}
		case "--config":
			if i+1 < len(args) {
				configPath = args[i+1]
				i++
			}
		case "--mode":
			if i+1 < len(args) {
				modeOverride = args[i+1]
				i++
			}
		}
	}

	if transport != "stdio" {
		return fmt.Errorf("only stdio transport is supported in this release")
	}

	// Load config.
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("config load: %w", err)
	}
	if modeOverride != "" {
		cfg.Mode = config.ExecutionMode(modeOverride)
	}

	// Fail-closed Enforce mode check.
	iso := isolation.DetectIsolation()
	if cfg.Mode == config.ModeEnforce && !iso.EnforceReady {
		return fmt.Errorf("ISOLATION_UNAVAILABLE: Enforce mode requested but Docker is not available on %s. %s", iso.Platform, iso.Message)
	}

	// Ensure data directory exists.
	dataDir := filepath.Join(os.Getenv("USERPROFILE"), ".aegismcp")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	cfg.DatabasePath = filepath.Join(dataDir, "aegis.db")
	cfg.PolicyFile = filepath.Join(dataDir, "policy.yaml")

	// Initialize policy engine from default or file.
	pol := defaultPolicy()
	var policyFile *policy.PolicyFile
	if _, err := os.Stat(cfg.PolicyFile); err == nil {
		policyFile, err = policy.ParseFile(cfg.PolicyFile)
		if err != nil {
			logStderr("policy parse warning: %v — using defaults", err)
			policyFile = pol
		}
	} else {
		policyFile = pol
	}
	policyEng, err := policy.NewEngine(policyFile)
	if err != nil {
		return fmt.Errorf("policy engine: %w", err)
	}

	// Initialize supporting components.
	provStore := provenance.NewStore(10_000)
	scannerCfg := scanner.DefaultConfig()
	scannerCfg.MaxPayloadBytes = cfg.MaxPayloadBytes
	dlpScanner := scanner.NewScanner(scannerCfg, nil)
	approvalEng := approval.NewEngine(10 * time.Minute)
	memVault := vault.NewMemoryVault()

	// Seed demo mock credential.
	_ = memVault.Set("mockapi-demo", "mockapi", "document:read,write", "mock-token-not-real-do-not-use")

	// Initialize audit store.
	var auditStore *telemetry.Store
	auditStore, err = telemetry.Open(cfg.DatabasePath)
	if err != nil {
		logStderr("audit store warning: %v — running without persistence", err)
	}

	// Build broker.
	brk := broker.New(policyEng, provStore, dlpScanner, approvalEng, memVault)
	brk.RegisterProvider(mockapi.New())

	// Identity resolver.
	resolver := identity.NewResolver(cfg.Mode)

	// Gateway.
	gw := gateway.New(cfg, resolver, policyEng, provStore, dlpScanner, approvalEng, brk, auditStore)

	// Management API (async background).
	mgmtToken := generateToken()
	mgmtServer := management.New(cfg, mgmtToken, policyEng, provStore, approvalEng, auditStore, memVault)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := mgmtServer.Start(ctx); err != nil && ctx.Err() == nil {
			logStderr("management API error: %v", err)
		}
	}()

	// Log startup info to stderr (stdout is reserved for MCP protocol).
	logStderr("AegisMCP %s starting | mode=%s | management=http://%s:%d | token=%s",
		version, cfg.Mode, cfg.ManagementAddr, cfg.ManagementPort, mgmtToken)

	// Record startup event.
	if auditStore != nil {
		_ = auditStore.Record(ctx, &telemetry.Event{
			EventType:     telemetry.EventSystemStartup,
			Principal:     "system",
			ContextID:     "system",
			ExecutionMode: string(cfg.Mode),
			Decision:      "STARTED",
		})
	}

	// Run MCP gateway (blocks until stdin closes or context cancelled).
	return gw.Run(ctx)
}

// defaultPolicy returns the built-in demo policy with safe, explicit defaults.
func defaultPolicy() *policy.PolicyFile {
	return &policy.PolicyFile{
		Version: 1,
		Default: "deny",
		Capabilities: []policy.Capability{
			{
				ID:                "mockapi-reader",
				Principal:         "developer",
				Provider:          "mockapi",
				Actions:           []string{"document.read", "document.transform"},
				Resources:         []string{"*"},
				RequestsPerMinute: 60,
			},
			{
				ID:               "mockapi-publisher",
				Principal:        "developer",
				Provider:         "mockapi",
				Actions:          []string{"issue.create", "document.publish"},
				Resources:        []string{"demo/*"},
				RequiresApproval: true,
				RequestsPerMinute: 10,
			},
			{
				ID:        "aegis-status",
				Principal: "*",
				Provider:  "aegis",
				Actions:   []string{"status.read", "capabilities.list", "audit.query", "explain.block"},
				Resources: []string{"*"},
			},
		},
		FlowRules: []policy.FlowRule{
			{SourceClassification: "public", DestinationClassification: "public", Allowed: true},
			{SourceClassification: "internal", DestinationClassification: "public", Allowed: false},
			{SourceClassification: "confidential", DestinationClassification: "public", Allowed: false},
			{SourceClassification: "restricted", DestinationClassification: "public", Allowed: false},
			{SourceClassification: "confidential", DestinationClassification: "internal", Allowed: false},
		},
	}
}

func generateToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func logStderr(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "[AegisMCP] %s %s\n",
		time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
}
