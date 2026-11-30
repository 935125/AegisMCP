package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// TransportType defines the protocol transport for an MCP worker.
type TransportType string

const (
	TransportStdio TransportType = "stdio"
	TransportSSE   TransportType = "sse"
	TransportLocal TransportType = "local"
)

// ResourceLimits specifies resource quotas for a worker process.
type ResourceLimits struct {
	MaxMemoryBytes   int64 `json:"max_memory_bytes"`
	MaxExecutionSecs int   `json:"max_execution_secs"`
	MaxPayloadBytes  int64 `json:"max_payload_bytes"`
}

// ServerRegistration defines a fully specified, approved MCP server configuration.
type ServerRegistration struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name"`
	ExecutableOrEndpoint  string            `json:"executable_or_endpoint"`
	Transport             TransportType     `json:"transport"`
	ApprovedArgs          []string          `json:"approved_args"`
	Environment           map[string]string `json:"environment,omitempty"`
	ToolManifest          []MCPToolSchema   `json:"tool_manifest"`
	SchemaFingerprint     string            `json:"schema_fingerprint"`
	WorkspaceID           string            `json:"workspace_id"`
	Capability            string            `json:"capability"`
	CredentialRequirement string            `json:"credential_requirement,omitempty"`
	IsolationRequirement string            `json:"isolation_requirement"` // "cooperative", "isolated", "sandboxed"
	ResourceLimits        ResourceLimits    `json:"resource_limits"`
	RegisteredAt          string            `json:"registered_at"`
}

// ComputeManifestFingerprint computes a deterministic SHA-256 fingerprint for a list of tools.
func ComputeManifestFingerprint(tools []MCPToolSchema) string {
	hasher := sha256.New()
	for _, t := range tools {
		hasher.Write([]byte(t.Name))
		hasher.Write([]byte(t.Description))
		hasher.Write(t.InputSchema)
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

// ServerRegistry manages approved MCP server registrations with optional JSON persistence.
type ServerRegistry struct {
	mu       sync.RWMutex
	filePath string
	servers  map[string]ServerRegistration
}

// NewServerRegistry creates an in-memory or file-backed server registry.
func NewServerRegistry(filePath string) (*ServerRegistry, error) {
	reg := &ServerRegistry{
		filePath: filePath,
		servers:  make(map[string]ServerRegistration),
	}

	if filePath != "" {
		if err := reg.load(); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("server registry load: %w", err)
		}
	}

	return reg, nil
}

// Register adds or updates an approved server registration.
func (r *ServerRegistry) Register(server ServerRegistration) error {
	if server.ID == "" || server.Name == "" {
		return fmt.Errorf("server registration: ID and Name are required")
	}
	if server.Transport == "" {
		server.Transport = TransportStdio
	}
	if server.ResourceLimits.MaxPayloadBytes <= 0 {
		server.ResourceLimits.MaxPayloadBytes = 10 * 1024 * 1024
	}
	if server.ResourceLimits.MaxExecutionSecs <= 0 {
		server.ResourceLimits.MaxExecutionSecs = 30
	}
	if server.SchemaFingerprint == "" && len(server.ToolManifest) > 0 {
		server.SchemaFingerprint = ComputeManifestFingerprint(server.ToolManifest)
	}
	if server.RegisteredAt == "" {
		server.RegisteredAt = time.Now().UTC().Format(time.RFC3339)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.servers[server.Name] = server

	if r.filePath != "" {
		return r.saveLocked()
	}
	return nil
}

// Get returns the registration for a named server.
func (r *ServerRegistry) Get(name string) (ServerRegistration, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.servers[name]
	return s, ok
}

// List returns all registered servers.
func (r *ServerRegistry) List() []ServerRegistration {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]ServerRegistration, 0, len(r.servers))
	for _, s := range r.servers {
		list = append(list, s)
	}
	return list
}

// Remove unregisters a server.
func (r *ServerRegistry) Remove(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.servers, name)
	if r.filePath != "" {
		return r.saveLocked()
	}
	return nil
}

func (r *ServerRegistry) load() error {
	data, err := os.ReadFile(r.filePath)
	if err != nil {
		return err
	}
	var list []ServerRegistration
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, s := range list {
		r.servers[s.Name] = s
	}
	return nil
}

func (r *ServerRegistry) saveLocked() error {
	dir := filepath.Dir(r.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	list := make([]ServerRegistration, 0, len(r.servers))
	for _, s := range r.servers {
		list = append(list, s)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(r.filePath, data, 0600)
}
