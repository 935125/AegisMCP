package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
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
	IsolationRequirement  string            `json:"isolation_requirement"` // "cooperative", "isolated", "sandboxed"
	ResourceLimits        ResourceLimits    `json:"resource_limits"`
	RegisteredAt          string            `json:"registered_at"`
}

// ComputeManifestFingerprint computes a deterministic SHA-256 fingerprint for a list of tools.
func ComputeManifestFingerprint(tools []MCPToolSchema) string {
	copy := append([]MCPToolSchema(nil), tools...)
	sort.Slice(copy, func(i, j int) bool { return copy[i].Name < copy[j].Name })
	encoded, err := json.Marshal(copy)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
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
	if len(r.servers) >= 128 {
		if _, exists := r.servers[server.Name]; !exists {
			return fmt.Errorf("registry: capacity exceeded")
		}
	}
	previous, existed := r.servers[server.Name]
	r.servers[server.Name] = cloneRegistration(server)

	if r.filePath != "" {
		if err := r.saveLocked(); err != nil {
			if existed {
				r.servers[server.Name] = previous
			} else {
				delete(r.servers, server.Name)
			}
			return err
		}
	}
	return nil
}

// Get returns the registration for a named server.
func (r *ServerRegistry) Get(name string) (ServerRegistration, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.servers[name]
	return cloneRegistration(s), ok
}

// List returns all registered servers.
func (r *ServerRegistry) List() []ServerRegistration {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]ServerRegistration, 0, len(r.servers))
	for _, s := range r.servers {
		list = append(list, cloneRegistration(s))
	}
	return list
}

// Remove unregisters a server.
func (r *ServerRegistry) Remove(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	previous, existed := r.servers[name]
	delete(r.servers, name)
	if r.filePath != "" {
		if err := r.saveLocked(); err != nil {
			if existed {
				r.servers[name] = previous
			}
			return err
		}
	}
	return nil
}

func (r *ServerRegistry) load() error {
	file, err := os.Open(r.filePath)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return fmt.Errorf("registry: input exceeds limit")
	}
	var list []ServerRegistration
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	if len(list) > 128 {
		return fmt.Errorf("registry: capacity exceeded")
	}
	for _, s := range list {
		if !validName.MatchString(s.Name) {
			return fmt.Errorf("registry: invalid name")
		}
		if _, exists := r.servers[s.Name]; exists {
			return fmt.Errorf("registry: duplicate registration")
		}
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
	tmp := r.filePath + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, r.filePath)
}

func cloneRegistration(s ServerRegistration) ServerRegistration {
	raw, _ := json.Marshal(s)
	var copy ServerRegistration
	_ = json.Unmarshal(raw, &copy)
	return copy
}
