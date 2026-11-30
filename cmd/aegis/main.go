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
	"sync"
	"syscall"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/enforcer"
	"github.com/intern_ali/aegismcp/internal/gateway"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/isolation"
	"github.com/intern_ali/aegismcp/internal/localipc"
	"github.com/intern_ali/aegismcp/internal/management"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/providers/mockapi"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/replay"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
	"github.com/intern_ali/aegismcp/web"
)

var version = "4.0.0"
var sourceCommit = "32cbbef"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	if os.Args[1] == "synthetic-worker" {
		if len(os.Args) != 2 {
			usage()
			os.Exit(1)
		}
		if err := serveSyntheticWorker(context.Background(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "synthetic worker protocol failed")
			os.Exit(1)
		}
		return
	}
	if os.Args[1] == "version" {
		fmt.Printf("AegisMCP %s source=%s\n", version, sourceCommit)
		return
	}
	if os.Args[1] == "doctor" {
		iso := isolation.DetectIsolation()
		data, _ := json.MarshalIndent(iso, "", "  ")
		fmt.Println(string(data))
		return
	}
	if os.Args[1] == "status" {
		cfg, _ := config.Load("")
		resp, err := http.Get(baseURL(cfg) + "/api/v1/health")
		if err != nil {
			fmt.Fprintf(os.Stderr, "AegisMCP daemon not reachable: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		io.Copy(os.Stdout, resp.Body)
		fmt.Println()
		return
	}
	if os.Args[1] == "enforce" {
		enf := enforcer.NewWindowsEnforcer()
		st, _ := enf.Status(context.Background())
		data, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(data))
		return
	}
	if os.Args[1] == "audit" && len(os.Args) >= 3 && os.Args[2] == "export" {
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
		return
	}
	if os.Args[1] != "serve" && os.Args[1] != "daemon" {
		usage()
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "AegisMCP: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: aegis version | doctor | status | enforce status | audit export | daemon [--config path] [--mode broker|observe|enforce] | serve --transport stdio [--config path]")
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
		data, err := os.ReadFile(filepath.Join(cfg.DataDir, "agent.token"))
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
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return err
	}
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
	if cfg.Demo.Enabled {
		credentials = vault.NewMemoryVault()
		if err := credentials.Set("mockapi-demo", "mockapi", "document.read,issue.create,document.publish", "mock-token-not-real-do-not-use"); err != nil {
			return err
		}
	} else {
		credentials, err = vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
		if err != nil {
			return err
		}
	}
	if err := credentials.AttachRegistry(registry); err != nil {
		return fmt.Errorf("credential scanner initialization failed: %w", err)
	}
	brk := broker.New(pol, prov, scan, appr, credentials)
	brk.SetAuditStore(audit)
	if cfg.Demo.Enabled {
		brk.RegisterProvider(mockapi.New())
	}
	resolver := identity.NewResolver(cfg.Mode)
	ac, err := durableContext(cfg.DataDir, resolver)
	if err != nil {
		return err
	}
	proxyMgr := proxy.NewManager(prov)
	proxyMgr.SetGuards(pol, scan)
	proxyMgr.SetAuditStore(audit)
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
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	mgmt.SetShutdown(cancel)
	execution := &sync.Mutex{}
	bridge := localipc.New(agentToken, ac, func(c context.Context, in io.Reader, out io.Writer, auth *identity.AuthorizationContext) error {
		gw := gateway.New(cfg, resolver, pol, prov, scan, appr, brk, audit, proxyMgr)
		gw.SetExecutionMutex(execution)
		return gw.Serve(c, in, out, auth)
	})
	mux := http.NewServeMux()
	mux.Handle("/internal/mcp", bridge)
	mux.Handle("/", mgmt)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 * 1024, BaseContext: func(net.Listener) context.Context { return ctx }}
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
	path := filepath.Join(dir, "authorization-context.json")
	ac := resolver.CreateConnectionContext("developer", "Local application principal")
	data, err := os.ReadFile(path)
	if err == nil {
		var saved struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(data, &saved) != nil || saved.ID == "" {
			return nil, fmt.Errorf("invalid persisted authorization context")
		}
		ac.ID = saved.ID
		ac.ElevateTaint(identity.ClassRestricted)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	checkpoint, _ := json.Marshal(map[string]interface{}{"id": ac.ID, "restart_exposure": "restricted"})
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
