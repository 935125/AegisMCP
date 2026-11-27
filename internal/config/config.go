// Package config defines typed runtime configuration for AegisMCP.
package config

import (
	"fmt"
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
	Version        int           `yaml:"version"`
	Mode           ExecutionMode `yaml:"mode"`
	ManagementAddr string        `yaml:"management_addr"`
	ManagementPort int           `yaml:"management_port"`
	PolicyFile     string        `yaml:"policy_file"`
	DatabasePath   string        `yaml:"database_path"`
	LogLevel       string        `yaml:"log_level"`
	MaxPayloadBytes int64        `yaml:"max_payload_bytes"`
	Demo           DemoConfig    `yaml:"demo"`
}

// DemoConfig controls synthetic demo/testing data.
type DemoConfig struct {
	Enabled bool   `yaml:"enabled"`
	Label   string `yaml:"label"`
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
		Demo: DemoConfig{
			Enabled: true,
			Label:   "[SYNTHETIC DEMO DATA]",
		},
	}
}

// Load reads a YAML configuration file at the given path and merges it
// over the defaults. Unknown top-level YAML keys are rejected.
func Load(path string) (*Config, error) {
	cfg := Defaults()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}
	// Strict parsing — unknown keys are rejected.
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("config: parse %q: %w", path, err)
	}
	return cfg, nil
}
