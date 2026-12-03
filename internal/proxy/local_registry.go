package proxy

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
)

type localWorker interface {
	WorkerExecutor
	Schemas() []MCPToolSchema
	Close() error
}

func openLocal(kind, path string) (localWorker, error) {
	switch kind {
	case "filesystem":
		return NewFilesystemWorker(path)
	case "sqlite":
		return NewSQLiteWorker(path)
	default:
		return nil, fmt.Errorf("registry: unsupported local worker")
	}
}

func NewLocalRegistration(name, kind, path, workspace, capability string) (ServerRegistration, error) {
	if !validName.MatchString(name) || strings.Contains(name, "__") || name == "aegis" || !filepath.IsAbs(path) || workspace == "" || capability == "" {
		return ServerRegistration{}, fmt.Errorf("registry: explicit name, absolute path, workspace and capability required")
	}
	w, err := openLocal(kind, path)
	if err != nil {
		return ServerRegistration{}, err
	}
	defer w.Close()
	tools := w.Schemas()
	return ServerRegistration{ID: "srv-" + name, Name: name, ExecutableOrEndpoint: "builtin:" + kind, Transport: TransportLocal, ApprovedArgs: []string{path}, ToolManifest: tools,
		SchemaFingerprint: ComputeManifestFingerprint(tools), WorkspaceID: workspace, Capability: capability, IsolationRequirement: "cooperative", ResourceLimits: ResourceLimits{MaxExecutionSecs: 15, MaxPayloadBytes: 1 << 20}}, nil
}

// LoadLocalRegistrations activates only reviewed built-in adapters. It never
// executes an executable/endpoint string or caller-provided shell arguments.
func LoadLocalRegistrations(registry *ServerRegistry, workspace string, pol *policy.Engine, mgr *Manager) (func(), error) {
	workers := []localWorker{}
	closeAll := func() {
		for _, w := range workers {
			_ = w.Close()
		}
	}
	fail := func() (func(), error) {
		closeAll()
		return nil, fmt.Errorf("registry: unsupported, unauthorized or changed registration")
	}
	for _, server := range registry.List() {
		if server.WorkspaceID != workspace || server.Transport != TransportLocal || !strings.HasPrefix(server.ExecutableOrEndpoint, "builtin:") || len(server.ApprovedArgs) != 1 || !filepath.IsAbs(server.ApprovedArgs[0]) || len(server.Environment) != 0 || server.CredentialRequirement != "" || server.IsolationRequirement != "cooperative" || server.ResourceLimits.MaxMemoryBytes != 0 || server.ResourceLimits.MaxPayloadBytes != 1<<20 || server.ResourceLimits.MaxExecutionSecs != 15 {
			return fail()
		}
		capFound := false
		for _, cap := range pol.ActiveSnapshot().Caps {
			if cap.ID == server.Capability && cap.Provider == server.Name && cap.Principal == "developer" {
				capFound = true
			}
		}
		if !capFound {
			return fail()
		}
		worker, err := openLocal(strings.TrimPrefix(server.ExecutableOrEndpoint, "builtin:"), server.ApprovedArgs[0])
		if err != nil {
			return fail()
		}
		workers = append(workers, worker)
		if ComputeManifestFingerprint(worker.Schemas()) != server.SchemaFingerprint || ComputeManifestFingerprint(server.ToolManifest) != server.SchemaFingerprint {
			return fail()
		}
		allow := []string{}
		for _, tool := range server.ToolManifest {
			allow = append(allow, tool.Name)
		}
		if err := mgr.RegisterWorker(server.Name, server.ToolManifest, allow, worker); err != nil {
			return fail()
		}
		mgr.mu.Lock()
		mgr.workers[server.Name].WorkspaceID = workspace
		mgr.mu.Unlock()
	}
	return closeAll, nil
}

func (w *FilesystemWorker) ResponseClassification() identity.Classification {
	return identity.ClassRestricted
}
func (w *SQLiteWorker) ResponseClassification() identity.Classification {
	return identity.ClassRestricted
}
