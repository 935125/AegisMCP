package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/instance"
	"github.com/intern_ali/aegismcp/internal/localipc"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// selectedConfig is shared by read-only CLI onboarding commands. It preserves
// the caller's chosen runtime instead of silently targeting the default one.
func selectedConfig(name string, args []string) (*config.Config, string, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "Configuration file")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return nil, "", fmt.Errorf("usage: aegis %s [--config file]", name)
	}
	if *path != "" {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return nil, "", fmt.Errorf("invalid configuration path")
		}
		*path = absolute
	}
	cfg, err := config.Load(*path)
	return cfg, *path, err
}

func mcpConfig(args []string) ([]byte, error) {
	cfg, path, err := selectedConfig("mcp config", args)
	if err != nil {
		return nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("MCP executable path unavailable")
	}
	commandArgs := []string{"serve", "--transport", "stdio", "--mode", string(cfg.Mode)}
	if path != "" {
		commandArgs = append(commandArgs, "--config", path)
	}
	return json.MarshalIndent(map[string]interface{}{"mcpServers": map[string]interface{}{"aegismcp": map[string]interface{}{"command": executable, "args": commandArgs, "env": map[string]string{}}}}, "", "  ")
}

func checkedConfig(args []string) ([]byte, error) {
	cfg, _, err := selectedConfig("config check", args)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]interface{}{"mode": cfg.Mode, "management_addr": cfg.ManagementAddr, "management_port": cfg.ManagementPort, "data_dir": cfg.DataDir, "policy_file": cfg.PolicyFile, "database_path": cfg.DatabasePath, "workspace_id": cfg.WorkspaceID})
}

// storeCredential is human-only offline provisioning. Secret input never appears
// in argv, an environment variable, a response or a diagnostic message.
func storeCredential(args []string, input io.Reader) error {
	return storeCredentialMode(args, input, false)
}

func storeCredentialMode(args []string, input io.Reader, rotation bool) error {
	flags := flag.NewFlagSet("vault set", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "Configuration file")
	if flags.Parse(args) != nil || flags.NArg() != 3 {
		return fmt.Errorf("usage: aegis vault set [--config file] <alias> <provider> <scope>; provide the secret on stdin, then EOF")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if err := localipc.EnsurePrivateDir(cfg.DataDir); err != nil {
		return fmt.Errorf("credential storage unavailable")
	}
	lock, err := instance.Acquire(filepath.Join(cfg.DataDir, "runtime.lock"), cfg.DatabasePath+".runtime.lock")
	if err != nil {
		return fmt.Errorf("stop the daemon before offline credential provisioning")
	}
	defer lock.Close()
	parts := flags.Args()
	v, err := vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
	if err != nil {
		return fmt.Errorf("credential storage unavailable")
	}
	if rotation {
		meta, err := v.GetMetadata(parts[0])
		if err != nil || meta.Provider != parts[1] || meta.Scope != parts[2] {
			return fmt.Errorf("rotation requires an existing alias with unchanged provider and scope")
		}
	}
	if input == nil {
		return fmt.Errorf("credential input unavailable")
	}
	raw, handled, err := consoleCredential(input)
	if !handled {
		raw, err = io.ReadAll(io.LimitReader(input, (64<<10)+3))
	}
	defer clear(raw)
	if err != nil {
		return fmt.Errorf("credential input unavailable")
	}
	value := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if len(value) == 0 || len(value) > 64<<10 {
		return fmt.Errorf("credential input empty or exceeds limit")
	}
	if v.Set(parts[0], parts[1], parts[2], value) != nil {
		return fmt.Errorf("credential storage rejected")
	}
	return nil
}

func revokeCredential(args []string) error {
	flags := flag.NewFlagSet("agentvault revoke", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "Configuration file")
	if flags.Parse(args) != nil || flags.NArg() != 1 {
		return fmt.Errorf("usage: aegis agentvault revoke [--config file] <alias>")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	if err := localipc.CheckPrivateDir(cfg.DataDir); err != nil {
		return fmt.Errorf("private runtime state required")
	}
	lock, err := instance.Acquire(filepath.Join(cfg.DataDir, "runtime.lock"), cfg.DatabasePath+".runtime.lock")
	if err != nil {
		return fmt.Errorf("stop the daemon before offline credential revocation")
	}
	defer lock.Close()
	v, err := vault.NewVault(filepath.Join(cfg.DataDir, "vault"))
	if err != nil {
		return fmt.Errorf("credential storage unavailable")
	}
	if err := v.Remove(flags.Arg(0)); err != nil {
		return fmt.Errorf("local credential revocation rejected")
	}
	fmt.Println("Credential locally revoked; this does not revoke the provider's token.")
	return nil
}

func listMCP(args []string) error {
	flags := flag.NewFlagSet("mcp list", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	path := flags.String("config", "", "Configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	token, err := os.ReadFile(filepath.Join(cfg.DataDir, "mgmt-read.token"))
	if err != nil {
		return fmt.Errorf("authenticated daemon must be running")
	}
	req, err := http.NewRequest(http.MethodGet, baseURL(cfg)+"/api/v1/mcp", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("runtime inventory unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("runtime inventory request rejected")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return fmt.Errorf("runtime inventory exceeds limit")
	}
	fmt.Println(string(data))
	return nil
}

func registerMCP(args []string) error {
	flags := flag.NewFlagSet("mcp register", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	configPath := flags.String("config", "", "Configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	parts := flags.Args()
	if len(parts) != 4 {
		return fmt.Errorf("usage: aegis mcp register [--config file] <name> <filesystem|sqlite> <absolute-path> <capability-id>")
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	server, err := proxy.NewLocalRegistration(parts[0], parts[1], parts[2], cfg.WorkspaceID, parts[3])
	if err != nil {
		return err
	}
	registry, err := proxy.NewServerRegistry(filepath.Join(cfg.DataDir, "mcp-servers.json"))
	if err != nil {
		return err
	}
	if err := registry.Register(server); err != nil {
		return err
	}
	fmt.Printf("Stored reviewed local worker %q (%d tools). Restart the daemon to validate policy, fingerprint and activate.\n", server.Name, len(server.ToolManifest))
	return nil
}

func authorizeVault(args []string) error {
	flags := flag.NewFlagSet("vault authorize", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	configPath := flags.String("config", "", "Configuration file")
	tool := flags.String("tool", "", "Exact tool identity")
	origin := flags.String("origin", "", "Exact destination origin")
	resource := flags.String("resource", "", "Exact resource")
	ttl := flags.Duration("ttl", time.Hour, "Authority lifetime")
	maxUses := flags.Int("max-uses", 1, "Maximum durable reservations; zero explicitly selects unlimited until expiry")
	capability := flags.String("capability", "", "Optional exact capability identity")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if len(flags.Args()) != 1 || *tool == "" || *origin == "" || *resource == "" || *ttl < 30*time.Second || *ttl > 24*time.Hour || *maxUses < 0 || *maxUses > 10000 {
		return fmt.Errorf("usage: aegis vault authorize [--config file] --tool name --origin https://host --resource owner/repo [--ttl 1h] <alias>")
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	token, err := localipc.ReadToken(cfg.DataDir, "mgmt")
	if err != nil {
		return fmt.Errorf("authenticated daemon must be running")
	}
	body, _ := json.Marshal(map[string]interface{}{"alias": flags.Args()[0], "tool": *tool, "origin": *origin, "resources": []string{*resource}, "expires_at": time.Now().Add(*ttl), "max_uses": *maxUses, "capability_id": *capability})
	req, err := http.NewRequest(http.MethodPost, baseURL(cfg)+"/api/v1/vault/authority", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	req.Header.Set("Content-Type", "application/json")
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("management service unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("authority request rejected (HTTP %d)", response.StatusCode)
	}
	fmt.Println("Credential authority bound by authenticated management to the active context and workspace.")
	return nil
}
