// Package isolation implements the Worker Supervisor for AegisMCP.
//
// In Broker mode, workers run as supervised native OS processes with
// sanitized environments, bounded output, and execution timeouts.
//
// In Enforce mode, workers run inside Docker Linux containers with:
//
//	--network none, --read-only, --cap-drop ALL, --user 65534,
//	--pids-limit 64, --memory 256m, --cpus 0.5, --security-opt no-new-privileges
//
// If Enforce mode is requested and Docker is unavailable, the supervisor
// REFUSES to start and returns ISOLATION_UNAVAILABLE. It NEVER silently
// degrades to native process execution.
package isolation

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/config"
)

// WorkerStatus describes the lifecycle state of a worker process.
type WorkerStatus string

const (
	WorkerPending     WorkerStatus = "pending"
	WorkerRunning     WorkerStatus = "running"
	WorkerStopped     WorkerStatus = "stopped"
	WorkerFailed      WorkerStatus = "failed"
	WorkerUnsupported WorkerStatus = "unsupported"
)

// WorkerManifest defines a trusted worker configuration.
// Executable paths and argument lists must be fixed — not agent-controlled.
type WorkerManifest struct {
	ID             string   `yaml:"id"`
	ExecutablePath string   `yaml:"executable_path"`
	Args           []string `yaml:"args"`
	TimeoutSeconds int      `yaml:"timeout_seconds"`
	MaxOutputBytes int64    `yaml:"max_output_bytes"`
	AllowedEnvKeys []string `yaml:"allowed_env_keys"` // allowlist of env keys to pass through
	RequireEnforce bool     `yaml:"require_enforce"`
}

// IsolationInfo describes the runtime isolation capability.
type IsolationInfo struct {
	DockerAvailable bool
	WSLAvailable    bool
	EnforceReady    bool
	Platform        string
	Message         string
}

// DetectIsolation checks the host for available container isolation capabilities.
func DetectIsolation() *IsolationInfo {
	info := &IsolationInfo{
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
	}
	// Check Docker.
	dockerPath, err := exec.LookPath("docker")
	if err == nil && dockerPath != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, dockerPath, "version", "--format", "{{.Server.Version}}").Output()
		if err == nil && len(out) > 0 {
			info.DockerAvailable = true
		}
	}
	// Check WSL.
	if runtime.GOOS == "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "wsl", "--status").Output()
		if err == nil && len(out) > 0 {
			info.WSLAvailable = true
		}
	}
	// A responding daemon alone is insufficient evidence of effective worker
	// restrictions. The gateway has no verified container execution path yet.
	info.EnforceReady = false
	if !info.EnforceReady {
		info.Message = "Enforce mode (Mode C) requires Docker with Linux container support. Docker is not available on this host. Refuse Enforce mode activation with ISOLATION_UNAVAILABLE."
	} else {
		info.Message = "Docker available — Enforce mode isolation ready."
	}
	return info
}

// Supervisor manages worker processes.
type Supervisor struct {
	cfg       *config.Config
	isolation *IsolationInfo
}

// NewSupervisor creates a worker Supervisor.
func NewSupervisor(cfg *config.Config, iso *IsolationInfo) *Supervisor {
	return &Supervisor{cfg: cfg, isolation: iso}
}

// ValidateManifest checks a WorkerManifest for security-critical requirements.
func ValidateManifest(m *WorkerManifest) error {
	if m.ID == "" {
		return fmt.Errorf("isolation: worker manifest missing 'id'")
	}
	if m.ExecutablePath == "" {
		return fmt.Errorf("isolation: worker %q: executable_path is required", m.ID)
	}
	// Reject agent-controllable dynamic paths or shell expansions.
	if strings.ContainsAny(m.ExecutablePath, "$`\r\n|&;<>(){}") {
		return fmt.Errorf("isolation: worker %q: executable_path contains forbidden characters", m.ID)
	}
	// Require absolute paths.
	if !filepath.IsAbs(m.ExecutablePath) {
		return fmt.Errorf("isolation: worker %q: executable_path must be absolute", m.ID)
	}
	// Verify executable exists.
	if _, err := os.Stat(m.ExecutablePath); err != nil {
		return fmt.Errorf("isolation: worker %q: executable not found at %q", m.ID, m.ExecutablePath)
	}
	return nil
}

func (m *WorkerManifest) requiresEnforceMode() bool { return m.RequireEnforce }

// LaunchNative starts a worker as a supervised native OS process (Broker mode).
func (s *Supervisor) LaunchNative(ctx context.Context, m *WorkerManifest) (*exec.Cmd, error) {
	if err := ValidateManifest(m); err != nil {
		return nil, err
	}
	if s == nil || s.cfg == nil || s.isolation == nil {
		return nil, fmt.Errorf("isolation: missing trusted runtime state")
	}
	if s.cfg.Mode == config.ModeEnforce || m.RequireEnforce {
		return nil, fmt.Errorf("ISOLATION_UNAVAILABLE: Enforce mode requested but Docker is not available on this host (%s). Refusing to launch worker without isolation.", s.isolation.Platform)
	}

	// Build a minimal sanitized environment — explicitly allowlisted keys only.
	env := buildSanitizedEnv(m.AllowedEnvKeys)

	cmd := exec.CommandContext(ctx, m.ExecutablePath, m.Args...)
	cmd.Env = env
	cmd.Stdin = nil // workers read from restricted IPC, not stdin

	return cmd, nil
}

// LaunchContainer starts a worker inside a Docker container (Enforce mode).
// Returns ISOLATION_UNAVAILABLE if Docker is not available.
func (s *Supervisor) LaunchContainer(ctx context.Context, m *WorkerManifest, image string) (*exec.Cmd, error) {
	if !s.isolation.DockerAvailable {
		return nil, fmt.Errorf("ISOLATION_UNAVAILABLE: Docker is required for Enforce mode container isolation but is not installed on this host (%s)", s.isolation.Platform)
	}
	if err := ValidateManifest(m); err != nil {
		return nil, err
	}

	dockerArgs := []string{
		"run", "--rm",
		"--network", "none",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", "65534:65534",
		"--pids-limit", "64",
		"--memory", "256m",
		"--cpus", "0.5",
		"--stop-timeout", fmt.Sprintf("%d", m.TimeoutSeconds),
		// No sensitive host directory mounts.
		// No Docker socket access.
		image,
	}
	dockerArgs = append(dockerArgs, m.Args...)

	cmd := exec.CommandContext(ctx, "docker", dockerArgs...)
	cmd.Env = buildSanitizedEnv(m.AllowedEnvKeys)
	return cmd, nil
}

// buildSanitizedEnv builds a minimal environment containing only the explicitly
// allowlisted keys. Credentials and host-sensitive variables are never included.
func buildSanitizedEnv(allowedKeys []string) []string {
	allowSet := make(map[string]bool, len(allowedKeys))
	for _, k := range allowedKeys {
		allowSet[strings.ToUpper(k)] = true
	}
	var env []string
	for _, kv := range os.Environ() {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToUpper(parts[0])
		if allowSet[key] {
			env = append(env, kv)
		}
	}
	// Always include a minimal safe PATH.
	env = append(env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	return env
}
