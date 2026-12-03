// Package config defines typed runtime configuration for AegisMCP.
package config

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ExecutionMode controls the security mode.
type ExecutionMode string

const (
	ModeObserve ExecutionMode = "observe"
	ModeBroker  ExecutionMode = "broker"
	ModeEnforce ExecutionMode = "enforce"
)

// Config is the root configuration structure loaded from aegis.yaml.
type Config struct {
	Version         int           `yaml:"version"`
	Mode            ExecutionMode `yaml:"mode"`
	ManagementAddr  string        `yaml:"management_addr"`
	ManagementPort  int           `yaml:"management_port"`
	PolicyFile      string        `yaml:"policy_file"`
	DatabasePath    string        `yaml:"database_path"`
	LogLevel        string        `yaml:"log_level"`
	MaxPayloadBytes int64         `yaml:"max_payload_bytes"`
	DataDir         string        `yaml:"data_dir"`
	WorkspaceID     string        `yaml:"workspace_id"`
	Demo            DemoConfig    `yaml:"demo"`
}

// DemoConfig controls synthetic demo/testing data.
type DemoConfig struct {
	Enabled            bool   `yaml:"enabled"`
	Label              string `yaml:"label"`
	PersistCredentials bool   `yaml:"persist_credentials"`
}

// Defaults returns a secure-by-default configuration.
func Defaults() *Config {
	home, _ := os.UserHomeDir()
	dataDir := filepath.Join(home, ".aegismcp")
	return &Config{
		Version:         1,
		Mode:            ModeBroker,
		ManagementAddr:  "127.0.0.1",
		ManagementPort:  8787,
		PolicyFile:      filepath.Join(dataDir, "policy.yaml"),
		DatabasePath:    filepath.Join(dataDir, "aegis.db"),
		LogLevel:        "info",
		MaxPayloadBytes: 1 * 1024 * 1024, // 1 MiB
		DataDir:         dataDir,
		WorkspaceID:     "workspace-default",
		Demo: DemoConfig{
			Enabled: false,
			Label:   "[SYNTHETIC DEMO DATA]",
		},
	}
}

// Load reads a YAML configuration file at the given path and merges it
// over the defaults. Unknown top-level YAML keys are rejected.
func Load(path string) (*Config, error) {
	cfg := Defaults()
	if path == "" {
		return cfg, cfg.Validate()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}
	// Strict parsing — unknown keys are rejected.
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("config: parse %q: %w", path, err)
	}
	var trailing interface{}
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("config: exactly one YAML document is required")
	}
	return cfg, cfg.Validate()
}

// Validate rejects settings that would misrepresent the active trust boundary.
func (c *Config) Validate() error {
	if c.Demo.PersistCredentials && !c.Demo.Enabled {
		return fmt.Errorf("config: persist_credentials requires an explicit synthetic demo")
	}
	if c == nil {
		return fmt.Errorf("config: configuration unavailable")
	}
	if c.WorkspaceID == "" || len(c.WorkspaceID) > 256 || strings.ContainsAny(c.WorkspaceID, "\x00\r\n") {
		return fmt.Errorf("config: valid workspace identity required")
	}
	if c.Version != 1 {
		return fmt.Errorf("config: unsupported version")
	}
	switch c.Mode {
	case ModeObserve, ModeBroker, ModeEnforce:
	default:
		return fmt.Errorf("config: invalid execution mode")
	}
	ip := net.ParseIP(c.ManagementAddr)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("config: management_addr must be a loopback IP address")
	}
	if c.ManagementPort < 1 || c.ManagementPort > 65535 {
		return fmt.Errorf("config: invalid management port")
	}
	if c.MaxPayloadBytes < 1024 || c.MaxPayloadBytes > 1024*1024 {
		return fmt.Errorf("config: payload limit must be between 1 KiB and 1 MiB")
	}
	if !filepath.IsAbs(c.DataDir) || !filepath.IsAbs(c.DatabasePath) || !filepath.IsAbs(c.PolicyFile) {
		return fmt.Errorf("config: storage paths must be absolute")
	}
	return nil
}
