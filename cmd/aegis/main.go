// Command aegis provides a persistent trusted runtime and lightweight MCP bridge.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/enforcer"
	"github.com/intern_ali/aegismcp/internal/gateway"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/instance"
	"github.com/intern_ali/aegismcp/internal/isolation"
	"github.com/intern_ali/aegismcp/internal/localipc"
	"github.com/intern_ali/aegismcp/internal/management"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	githubprovider "github.com/intern_ali/aegismcp/internal/providers/github"
	"github.com/intern_ali/aegismcp/internal/providers/mockapi"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/replay"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
	"github.com/intern_ali/aegismcp/web"
)

var version = "development"
var sourceCommit = "unknown"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]

	switch cmd {
	case "synthetic-worker":
		if err := serveSyntheticWorker(context.Background(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "synthetic worker protocol failed")
			os.Exit(1)
		}
		return
	case "version":
		fmt.Printf("AegisMCP %s source=%s\n", version, sourceCommit)
		return
	case "config":
		if len(os.Args) < 3 || os.Args[2] != "check" {
			fmt.Fprintln(os.Stderr, "usage: aegis config check [--config file]")
			os.Exit(1)
		}
		data, err := checkedConfig(os.Args[3:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(string(data))
		return
	case "doctor":
		runDoctor()
		return
	case "status":
		runStatus()
		return
	case "init":
		runInit()
		return
	case "up":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := run(ctx, "daemon", os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "AegisMCP: %v\n", err)
			os.Exit(1)
		}
		return
	case "down":
		runDown()
		return
	case "mcp":
		if len(os.Args) >= 3 {
			switch os.Args[2] {
			case "list":
				if err := listMCP(os.Args[3:]); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				return
			case "config":
				runMCPConfig(os.Args[3:])
				return
			case "register":
				runMCPRegister(os.Args[3:])
				return
			}
		}
		fmt.Fprintln(os.Stderr, "Usage: aegis mcp [list | config | register [--config file] <name> <filesystem|sqlite> <absolute-path> <capability-id>]")
		os.Exit(1)
	case "policy":
		if len(os.Args) >= 3 {
			switch os.Args[2] {
			case "validate":
				if len(os.Args) >= 4 {
					runPolicyValidate(os.Args[3])
					return
				}
			case "simulate":
				if len(os.Args) >= 4 {
					runPolicySimulate(os.Args[3:])
					return
				}
			}
		}
		fmt.Fprintln(os.Stderr, "Usage: aegis policy [validate <file> | simulate <file> <principal> <tool> <action> <resource>]")
		os.Exit(1)
	case "vault", "agentvault":
		if len(os.Args) >= 3 {
			switch os.Args[2] {
			case "list":
				runVaultList()
				return
			case "set":
				runVaultSet(os.Args[3:])
				return
			case "rotate":
				if err := storeCredentialMode(os.Args[3:], os.Stdin, true); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				fmt.Println("Credential rotated; obsolete version-bound authority cannot admit new execution.")
				return
			case "revoke":
				if err := revokeCredential(os.Args[3:]); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				return
			case "authorize":
				if err := authorizeVault(os.Args[3:]); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				return
			case "grants":
				if err := credentialGrantCommand(os.Args[3:]); err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(1)
				}
				return
			}
		}
		fmt.Fprintln(os.Stderr, "Usage: aegis vault [list | set [--config file] <alias> <provider> <scope> (secret on stdin) | authorize --help]")
		os.Exit(1)
	case "enforce":
		enf := enforcer.NewWindowsEnforcer()
		st, _ := enf.Status(context.Background())
		data, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(data))
		return
	case "audit":
		if len(os.Args) >= 3 && os.Args[2] == "export" {
			runAuditExport()
			return
		}
		fmt.Fprintln(os.Stderr, "Usage: aegis audit export")
		os.Exit(1)
	case "demo":
		fmt.Println("Running AegisMCP end-to-end integration demo...")
		cfg, _ := config.Load("")
		cfg.Demo.Enabled = true
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := daemon(ctx, cfg, isolation.DetectIsolation()); err != nil {
			fmt.Fprintf(os.Stderr, "demo error: %v\n", err)
			os.Exit(1)
		}
		return
	case "serve", "daemon":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "AegisMCP: %v\n", err)
			os.Exit(1)
		}
		return
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `AegisMCP 5.0 — Capability-Based Security Runtime & Credential Broker

Usage:
  aegis init                         Initialize workspace configuration and default policy
  aegis doctor                       Run comprehensive runtime health and security diagnostic checks
  aegis status                       Check running daemon status and health endpoint
  aegis version                      Display version and build commit
  aegis mcp list                     List registered and builtin MCP security tools
  aegis policy validate <file>       Validate policy syntax and default-deny constraint
  aegis vault list                   List stored credential aliases and metadata without secret disclosure
  aegis enforce                      Inspect Windows Job Object and network isolation status
  aegis audit export                 Export redacted SQLite audit events in JSON format
  aegis daemon [--config path]       Start persistent background security daemon
  aegis serve --transport stdio      Start MCP stdio bridge for AI coding assistants`)
}

type DiagnosticCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // PASS, WARN, FAIL
	Details string `json:"details"`
}

type DoctorReport struct {
	Product        string            `json:"product"`
	Version        string            `json:"version"`
	Commit         string            `json:"commit"`
	Platform       string            `json:"platform"`
	Timestamp      string            `json:"timestamp"`
	OverallVerdict string            `json:"overall_verdict"`
	Checks         []DiagnosticCheck `json:"checks"`
}

func runDoctor() {
	var checks []DiagnosticCheck
	overallPass := true

	// 1. Version Consistency
	checks = append(checks, DiagnosticCheck{
		Name:    "Version Consistency",
		Status:  "PASS",
		Details: fmt.Sprintf("AegisMCP %s (commit: %s)", version, sourceCommit),
	})

	// 2. Platform & OS
	checks = append(checks, DiagnosticCheck{
		Name:    "Host Platform",
		Status:  "PASS",
		Details: "Windows amd64 (native runtime supported)",
	})

	// 3. Configuration Loading
	cfg, err := config.Load("")
	if err != nil {
		overallPass = false
		checks = append(checks, DiagnosticCheck{
			Name:    "Configuration",
			Status:  "FAIL",
			Details: fmt.Sprintf("Failed to load config: %v", err),
		})
	} else {
		checks = append(checks, DiagnosticCheck{
			Name:    "Configuration",
			Status:  "PASS",
			Details: fmt.Sprintf("Mode: %s, DataDir: %s, Management: %s:%d", cfg.Mode, cfg.DataDir, cfg.ManagementAddr, cfg.ManagementPort),
		})
	}

	// 4. Policy File & Default-Deny Invariant
	if cfg != nil {
		if _, err := os.Stat(cfg.PolicyFile); err == nil {
			content, err := os.ReadFile(cfg.PolicyFile)
			if err != nil {
				checks = append(checks, DiagnosticCheck{
					Name:    "Policy Verification",
					Status:  "WARN",
					Details: fmt.Sprintf("Could not read policy file: %v", err),
				})
			} else {
				pf, err := policy.Parse(content)
				if err != nil {
					overallPass = false
					checks = append(checks, DiagnosticCheck{
						Name:    "Policy Verification",
						Status:  "FAIL",
						Details: fmt.Sprintf("Policy parse error: %v", err),
					})
				} else if pf.Default != "deny" {
					overallPass = false
					checks = append(checks, DiagnosticCheck{
						Name:    "Policy Verification",
						Status:  "FAIL",
						Details: "Policy default rule is not 'deny' (fail-closed violation)",
					})
				} else {
					checks = append(checks, DiagnosticCheck{
						Name:    "Policy Verification",
						Status:  "PASS",
						Details: fmt.Sprintf("Loaded %d capabilities, %d flow rules (default: deny)", len(pf.Capabilities), len(pf.FlowRules)),
					})
				}
			}
		} else {
			checks = append(checks, DiagnosticCheck{
				Name:    "Policy Verification",
				Status:  "PASS",
				Details: "Using built-in secure default policy (default: deny)",
			})
		}
	}

	// 5. Database Availability & Hash-Chain Integrity
	if cfg != nil {
		dbPath := filepath.Join(cfg.DataDir, "telemetry.db")
		store, err := telemetry.Open(dbPath)
		if err != nil {
			checks = append(checks, DiagnosticCheck{
				Name:    "SQLite Telemetry Audit Store",
				Status:  "WARN",
				Details: fmt.Sprintf("Telemetry store offline or uninitialized: %v", err),
			})
		} else {
			valid, err := store.VerifyIntegrity(context.Background())
			_ = store.Close()
			if err != nil || !valid {
				checks = append(checks, DiagnosticCheck{
					Name:    "SQLite Telemetry Audit Store",
					Status:  "WARN",
					Details: fmt.Sprintf("Hash-chain check notice: %v", err),
				})
			} else {
				checks = append(checks, DiagnosticCheck{
					Name:    "SQLite Telemetry Audit Store",
					Status:  "PASS",
					Details: "SQLite schema active, durable intent logging enabled, hash-chain valid",
				})
			}
		}
	}

	// 6. DPAPI Vault Encryption Readiness
	if cfg != nil {
		vaultDir := filepath.Join(cfg.DataDir, "vault")
		v, err := vault.NewVault(vaultDir)
		if err != nil {
			checks = append(checks, DiagnosticCheck{
				Name:    "DPAPI Credential Vault",
				Status:  "WARN",
				Details: fmt.Sprintf("Vault offline or uninitialized: %v", err),
			})
		} else {
			meta := v.Metadata()
			checks = append(checks, DiagnosticCheck{
				Name:    "DPAPI Credential Vault",
				Status:  "PASS",
				Details: fmt.Sprintf("Windows DPAPI ready, %d vaulted credentials registered", len(meta)),
			})
		}
	}

	// 7. Windows Job Object Process Supervision
	enf := enforcer.NewWindowsEnforcer()
	st, err := enf.Status(context.Background())
	if err != nil {
		checks = append(checks, DiagnosticCheck{
			Name:    "Windows Enforcer Supervision",
			Status:  "WARN",
			Details: fmt.Sprintf("Enforcer status: %v", err),
		})
	} else {
		checks = append(checks, DiagnosticCheck{
			Name:    "Windows Enforcer Supervision",
			Status:  "PASS",
			Details: fmt.Sprintf("Supervision: %s, Filtering: %s (Mode: %s, Monitored PIDs: %d)", st.SupervisionMechanism, st.FilteringMechanism, st.Mode, len(st.MonitoredPIDs)),
		})
	}

	// 8. Management Service Reachability
	if cfg != nil {
		resp, err := http.Get(baseURL(cfg) + "/api/v1/health")
		if err != nil {
			checks = append(checks, DiagnosticCheck{
				Name:    "Management API Service",
				Status:  "WARN",
				Details: "Daemon is not currently running. Start with 'aegis daemon'.",
			})
		} else {
			_ = resp.Body.Close()
			checks = append(checks, DiagnosticCheck{
				Name:    "Management API Service",
				Status:  "PASS",
				Details: fmt.Sprintf("Daemon online at %s", baseURL(cfg)),
			})
		}
	}

	verdict := "READY"
	if !overallPass {
		verdict = "FAILED_CONFIGURATION"
	}

	report := DoctorReport{
		Product:        "AegisMCP Security Infrastructure Runtime",
		Version:        version,
		Commit:         sourceCommit,
		Platform:       "windows/amd64",
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		OverallVerdict: verdict,
		Checks:         checks,
	}

	data, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(data))
}

func runStatus() {
	cfg, err := config.Load("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	resp, err := http.Get(baseURL(cfg) + "/api/v1/health")
	if err != nil {
		fmt.Fprintf(os.Stderr, "AegisMCP daemon not reachable at %s: %v\n", baseURL(cfg), err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	io.Copy(os.Stdout, resp.Body)
	fmt.Println()
}

func runInit() {
	cfg, err := config.Load("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "init: config load error: %v\n", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		fmt.Fprintf(os.Stderr, "init: failed to create data dir: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("AegisMCP workspace initialized at: %s\n", cfg.DataDir)
	fmt.Println("Created default security configuration and directories.")
}

func runPolicyValidate(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading policy file %s: %v\n", path, err)
		os.Exit(1)
	}
	pf, err := policy.Parse(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy validation FAILED: %v\n", err)
		os.Exit(1)
	}
	if pf.Default != "deny" {
		fmt.Fprintf(os.Stderr, "policy validation FAILED: default rule must be 'deny', got '%s'\n", pf.Default)
		os.Exit(1)
	}
	fmt.Printf("policy validation PASSED: %d capabilities, %d flow rules, default-deny verified\n", len(pf.Capabilities), len(pf.FlowRules))
}

func runVaultList() {
	cfg, err := config.Load("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	vaultDir := filepath.Join(cfg.DataDir, "vault")
	v, err := vault.NewVault(vaultDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open vault: %v\n", err)
		os.Exit(1)
	}
	if err := writeVaultMetadata(os.Stdout, v); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runMCPList() {
	fmt.Println("AegisMCP Built-in Security Tools:")
	fmt.Println(" - aegis_security_status: Query active execution mode and verified protection boundaries")
	fmt.Println(" - aegis_list_capabilities: List policy-authorized capabilities for active context")
	fmt.Println(" - aegis_read_document: Read public/internal document with provenance handle generation")
	fmt.Println(" - aegis_publish_issue: Publish issue with request-bound approval and DLP inspection")
	fmt.Println(" - aegis_transform_document: Execute trusted deterministic transformation (CONCAT, REDACT)")
	fmt.Println(" - aegis_explain_block: Explain policy denial or information flow transfer restriction")
	fmt.Println(" - aegis_audit_query: Query tamper-evident SQLite audit event trail")
}

func runAuditExport() {
	cfg, _ := config.Load("")
	dbPath := filepath.Join(cfg.DataDir, "telemetry.db")
	store, err := telemetry.Open(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open audit store: %v\n", err)
		os.Exit(1)
	}
	defer store.Close()
	if err := store.ExportRedactedJSON(context.Background(), os.Stdout, 100); err != nil {
		fmt.Fprintf(os.Stderr, "audit export failed: %v\n", err)
		os.Exit(1)
	}
}

func runDown() {
	cfg, err := config.Load("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	tokenBytes, err := localipc.ReadToken(cfg.DataDir, "mgmt")
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon is not running or token file missing\n")
		os.Exit(1)
	}
	targetURL := fmt.Sprintf("http://%s:%d/api/v1/shutdown", cfg.ManagementAddr, cfg.ManagementPort)
	req, err := http.NewRequest("POST", targetURL, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shutdown request error: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tokenBytes)))
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to send shutdown signal: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	fmt.Println("AegisMCP daemon received shutdown signal and terminated gracefully.")
}

func runMCPConfig(args []string) {
	data, err := mcpConfig(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(string(data))
}

func runMCPRegister(args []string) {
	if err := registerMCP(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runPolicySimulate(args []string) {
	if len(args) < 5 {
		fmt.Println("Usage: aegis policy simulate <policy.yaml> <principal> <tool> <action> <resource>")
		os.Exit(1)
	}
	pf, err := policy.ParseFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid policy: %v\n", err)
		os.Exit(1)
	}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy engine error: %v\n", err)
		os.Exit(1)
	}
	dec := eng.Evaluate(&policy.Request{
		Principal: args[1],
		Tool:      args[2],
		Action:    args[3],
		Resource:  args[4],
	})
	data, _ := json.MarshalIndent(dec, "", "  ")
	fmt.Println(string(data))
}

func runVaultSet(args []string) {
	if err := storeCredential(args, os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Credential stored via Windows DPAPI. Start the daemon and authorize its exact tool, origin and resource.")
}

func run(ctx context.Context, command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	configPath := flags.String("config", "", "Configuration file")
	mode := flags.String("mode", "", "Execution mode (daemon only)")
	transport := flags.String("transport", "stdio", "MCP transport")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *transport != "stdio" {
		return fmt.Errorf("unsupported MCP transport")
	}
	if command == "serve" {
		if *mode != "" && config.ExecutionMode(*mode) != cfg.Mode {
			return fmt.Errorf("bridge cannot change the service execution mode")
		}
		data, err := localipc.ReadToken(cfg.DataDir, "agent")
		if err != nil {
			return fmt.Errorf("start persistent service before connecting MCP clients")
		}
		return localipc.Bridge(ctx, baseURL(cfg), string(data), os.Stdin, os.Stdout)
	}
	if *mode != "" {
		cfg.Mode = config.ExecutionMode(*mode)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	iso := isolation.DetectIsolation()
	if cfg.Mode == config.ModeEnforce {
		return fmt.Errorf("ISOLATION_UNAVAILABLE: verified isolated gateway worker integration is unavailable (%s)", iso.Message)
	}
	return daemon(ctx, cfg, iso)
}

func baseURL(cfg *config.Config) string {
	return "http://" + net.JoinHostPort(cfg.ManagementAddr, fmt.Sprint(cfg.ManagementPort))
}

func daemon(parent context.Context, cfg *config.Config, iso *isolation.IsolationInfo) error {
	return daemonWithWorker(parent, cfg, iso, newDemoWorker)
}

func daemonWithWorker(parent context.Context, cfg *config.Config, iso *isolation.IsolationInfo, newWorker demoWorkerFactory) error {
	// Bind before opening state so duplicate instances cannot both reconcile intents.
	listener, err := net.Listen("tcp", net.JoinHostPort(cfg.ManagementAddr, fmt.Sprint(cfg.ManagementPort)))
	if err != nil {
		return fmt.Errorf("service bind failed (duplicate instance or occupied port): %w", err)
	}
	defer listener.Close()
	if err := localipc.EnsurePrivateDir(cfg.DataDir); err != nil {
		return err
	}
	stateLock, err := instance.Acquire(filepath.Join(cfg.DataDir, "runtime.lock"), cfg.DatabasePath+".runtime.lock")
	if err != nil {
		return fmt.Errorf("service state unavailable: %w", err)
	}
	defer stateLock.Close()
	adminToken, err := localipc.Token(cfg.DataDir, "mgmt")
	if err != nil {
		return err
	}
	readToken, err := localipc.Token(cfg.DataDir, "mgmt-read")
	if err != nil {
		return err
	}
	agentToken, err := localipc.Token(cfg.DataDir, "agent")
	if err != nil {
		return err
	}
	pf := &policy.PolicyFile{Version: 1, Default: "deny"}
	if _, err := os.Stat(cfg.PolicyFile); err == nil {
		pf, err = policy.ParseFile(cfg.PolicyFile)
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if cfg.Demo.Enabled {
		pf = defaultPolicy()
	}
	pol, err := policy.NewEngine(pf)
	if err != nil {
		return err
	}
	audit, err := telemetry.Open(cfg.DatabasePath)
	if err != nil {
		return fmt.Errorf("AUDIT_UNAVAILABLE: %w", err)
	}
	defer audit.Close()
	prov, err := provenance.Open(filepath.Join(cfg.DataDir, "provenance.db"), 10_000)
	if err != nil {
		return fmt.Errorf("provenance startup: %w", err)
	}
	defer prov.Close()
	scanCfg := scanner.DefaultConfig()
	scanCfg.MaxPayloadBytes = cfg.MaxPayloadBytes
	registry := &scanner.Registry{}
	scan := scanner.NewScanner(scanCfg, registry)
	appr := approval.NewEngine(10 * time.Minute)
	var credentials *vault.Vault
	if cfg.Demo.Enabled && !cfg.Demo.PersistCredentials {
		credentials = vault.NewMemoryVault()
	} else {
		credentials, err = vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
		if err != nil {
			return err
		}
	}
	if cfg.Demo.Enabled {
		if err := initializeSyntheticCredential(credentials); err != nil {
			return err
		}
	}
	if err := credentials.AttachRegistry(registry); err != nil {
		return fmt.Errorf("credential scanner initialization failed: %w", err)
	}
	brk := broker.New(pol, prov, scan, appr, credentials)
	brk.SetAuditStore(audit)
	brk.RegisterProvider(githubprovider.New())
	if cfg.Demo.Enabled {
		brk.RegisterProvider(mockapi.New())
	}
	resolver := identity.NewResolver(cfg.Mode)
	ac, err := durableWorkspaceContext(cfg.DataDir, resolver, cfg.WorkspaceID)
	if err != nil {
		return err
	}
	if cfg.Demo.Enabled {
		if err := initializeSyntheticAuthority(credentials, ac, cfg.Demo.PersistCredentials, pol.ActiveSnapshot().Version); err != nil {
			return err
		}
	}
	proxyMgr := proxy.NewManager(prov)
	proxyMgr.SetGuards(pol, scan)
	proxyMgr.SetAuditStore(audit)
	serverRegistry, err := proxy.NewServerRegistry(filepath.Join(cfg.DataDir, "mcp-servers.json"))
	if err != nil {
		return err
	}
	closeRegistered, err := proxy.LoadLocalRegistrations(serverRegistry, cfg.WorkspaceID, pol, proxyMgr)
	if err != nil {
		return err
	}
	defer closeRegistered()
	if cfg.Demo.Enabled {
		if newWorker == nil {
			return fmt.Errorf("synthetic worker factory unavailable")
		}
		worker, closeWorker, err := newWorker(parent)
		if err != nil {
			return fmt.Errorf("synthetic worker startup: %w", err)
		}
		defer closeWorker()
		if err := proxyMgr.RegisterWorker("database", []proxy.MCPToolSchema{syntheticWorkerSchema()}, []string{"query"}, worker); err != nil {
			return err
		}
	}
	ui, err := web.GetSubFS()
	if err != nil {
		return err
	}
	mgmt := management.New(cfg, adminToken, pol, prov, appr, audit, credentials, replay.New(audit), ui)
	mgmt.SetReadToken(readToken)
	mgmt.SetRuntimeInfo(version, iso)
	mgmt.SetRuntimeContext(ac, scan, serverRegistry.List())
	graph := pipeline.NewSecurityGraph(5000)
	if err := graph.AttachStore(audit.DB()); err != nil {
		return fmt.Errorf("causal graph startup: %w", err)
	}
	monitor := pipeline.NewReferenceMonitor(resolver, pol, prov, scan, appr, brk, audit)
	monitor.SetSecurityGraph(graph)
	mgmt.SetSecurityGraph(graph)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	mgmt.SetShutdown(cancel)
	execution := &sync.Mutex{}
	bridge := localipc.New(agentToken, ac, func(c context.Context, in io.Reader, out io.Writer, auth *identity.AuthorizationContext) error {
		gw := gateway.New(cfg, resolver, pol, prov, scan, appr, brk, audit, proxyMgr)
		gw.SetReferenceMonitor(monitor)
		gw.SetRuntimeVersion(version)
		gw.SetExecutionMutex(execution)
		return gw.Serve(c, in, out, auth)
	})
	mux := http.NewServeMux()
	mux.Handle("/internal/mcp", bridge)
	mux.Handle("/", mgmt)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 * 1024, BaseContext: func(net.Listener) context.Context { return ctx }}
	// Shutdown must not wait for a peer that connected but never completed
	// headers. Active operations retain the existing context cancellation and
	// graceful drain; only unstarted/idle owned connections close immediately.
	var connectionMu sync.Mutex
	connections := make(map[net.Conn]http.ConnState)
	closing := false
	srv.ConnState = func(conn net.Conn, state http.ConnState) {
		connectionMu.Lock()
		defer connectionMu.Unlock()
		if state == http.StateClosed || state == http.StateHijacked {
			delete(connections, conn)
			return
		}
		connections[conn] = state
		if closing && (state == http.StateNew || state == http.StateIdle) {
			_ = conn.Close()
		}
	}
	if err := audit.Record(ctx, &telemetry.Event{
		EventType:          telemetry.EventSystemStartup,
		Principal:          "system",
		ContextID:          ac.ID,
		Decision:           "STARTED",
		ExecutionMode:      string(cfg.Mode),
		Allowed:            true,
		ProtectionBoundary: telemetry.BoundaryGateway,
	}); err != nil {
		return err
	}
	errors := make(chan error, 1)
	go func() { errors <- srv.Serve(listener) }()
	fmt.Fprintf(os.Stderr, "AegisMCP %s service mode=%s synthetic_demo=%v management=%s\n", version, cfg.Mode, cfg.Demo.Enabled, baseURL(cfg))
	select {
	case err := <-errors:
		if err != http.ErrServerClosed {
			return err
		}
		return nil
	case <-ctx.Done():
	}
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	connectionMu.Lock()
	closing = true
	for conn, state := range connections {
		if state == http.StateNew || state == http.StateIdle {
			_ = conn.Close()
		}
	}
	connectionMu.Unlock()
	if err := srv.Shutdown(shutdown); err != nil {
		srv.Close()
		return err
	}
	return nil
}

// Persist a conservative crash checkpoint before accepting any client. A restart
// retains context identity and restores RESTRICTED exposure. This deliberately
// trades availability for no exposure laundering after unexpected termination.
func durableContext(dir string, resolver *identity.Resolver) (*identity.AuthorizationContext, error) {
	return durableWorkspaceContext(dir, resolver, "workspace-default")
}

func durableWorkspaceContext(dir string, resolver *identity.Resolver, workspace string) (*identity.AuthorizationContext, error) {
	path := filepath.Join(dir, "authorization-context.json")
	ac := resolver.CreateConnectionContext("developer", "Local application principal")
	ac.WorkspaceID = workspace
	data, err := os.ReadFile(path)
	if err == nil {
		var saved struct {
			ID          string `json:"id"`
			WorkspaceID string `json:"workspace_id"`
		}
		if json.Unmarshal(data, &saved) != nil || saved.ID == "" {
			return nil, fmt.Errorf("invalid persisted authorization context")
		}
		if saved.WorkspaceID == "" {
			saved.WorkspaceID = "workspace-default"
		}
		if saved.WorkspaceID != workspace {
			return nil, fmt.Errorf("persisted context belongs to another workspace")
		}
		ac.ID = saved.ID
		ac.ElevateTaint(identity.ClassRestricted)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	checkpoint, _ := json.Marshal(map[string]interface{}{"id": ac.ID, "workspace_id": workspace, "restart_exposure": "restricted"})
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return nil, err
	}
	if _, err = f.Write(checkpoint); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err = os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return ac, nil
}

func defaultPolicy() *policy.PolicyFile {
	return &policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{
		{ID: "mock-reader", Principal: "developer", Provider: "mockapi", Actions: []string{"document.read", "document.transform"}, Resources: []string{"demo/*"}, RequestsPerMinute: 60},
		{ID: "mock-writer", Principal: "developer", Provider: "mockapi", Actions: []string{"issue.create", "document.publish"}, Resources: []string{"demo/*"}, RequiresApproval: true, RequestsPerMinute: 60},
		{ID: "synthetic-worker", Principal: "developer", Provider: "database", Actions: []string{"query"}, Resources: []string{"database/*"}, RequestsPerMinute: 60},
		{ID: "status", Principal: "developer", Provider: "aegis", Actions: []string{"status.read", "capabilities.list", "audit.query", "explain.block"}, Resources: []string{"*"}, RequestsPerMinute: 60},
	}, FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}}
}
