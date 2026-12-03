// Package provenance implements information flow control, DAG lineage tracking, and workspace boundaries for AegisMCP 4.0.
package provenance

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

// WorkspaceBoundary defines security and information-flow rules for a local project workspace.
type WorkspaceBoundary struct {
	ID                  string                  `json:"id"`
	RootPath            string                  `json:"root_path"`
	AllowedDestinations []string                `json:"allowed_destinations"`
	MaxClassification   identity.Classification `json:"max_classification"`
	AllowCrossWorkspace bool                    `json:"allow_cross_workspace"`
}

// DeclassificationRecord records auditable proof of authorized declassification.
type DeclassificationRecord struct {
	ID            string                  `json:"id"`
	ParentHandle  string                  `json:"parent_handle"`
	NewHandle     string                  `json:"new_handle"`
	Principal     string                  `json:"principal"`
	OriginalClass identity.Classification `json:"original_class"`
	TargetClass   identity.Classification `json:"target_class"`
	Justification string                  `json:"justification"`
	Timestamp     time.Time               `json:"timestamp"`
	PolicyVersion int                     `json:"policy_version"`
}

// WorkspaceManager enforces workspace boundaries and cross-MCP information flow.
type WorkspaceManager struct {
	mu          sync.RWMutex
	workspaces  map[string]*WorkspaceBoundary
	declassLogs []DeclassificationRecord
	crossMCPMap map[string][]string // handle -> list of target workers it has touched
}

// NewWorkspaceManager creates a new WorkspaceManager.
func NewWorkspaceManager() *WorkspaceManager {
	return &WorkspaceManager{
		workspaces:  make(map[string]*WorkspaceBoundary),
		crossMCPMap: make(map[string][]string),
	}
}

// RegisterWorkspace adds a workspace boundary definition.
func (wm *WorkspaceManager) RegisterWorkspace(wb *WorkspaceBoundary) error {
	wm.mu.Lock()
	defer wm.mu.Unlock()

	if wb == nil || strings.TrimSpace(wb.ID) == "" || len(wb.ID) > 256 || wb.MaxClassification > identity.ClassSecret {
		return fmt.Errorf("provenance: workspace ID cannot be empty")
	}
	copy := *wb
	copy.AllowedDestinations = append([]string(nil), wb.AllowedDestinations...)
	wm.workspaces[wb.ID] = &copy
	return nil
}

// EvaluateWorkspaceFlow ensures that data originating from sourceWorkspace can only flow
// to targetWorkspace if cross-workspace sharing is explicitly enabled.
func (wm *WorkspaceManager) EvaluateWorkspaceFlow(sourceWorkspace, targetWorkspace string) error {
	if sourceWorkspace == "" || targetWorkspace == "" {
		return fmt.Errorf("WORKSPACE_VIOLATION: explicit source and destination required")
	}

	wm.mu.RLock()
	defer wm.mu.RUnlock()

	src, exists := wm.workspaces[sourceWorkspace]
	if !exists {
		return fmt.Errorf("WORKSPACE_VIOLATION: unknown source workspace %q", sourceWorkspace)
	}
	target, exists := wm.workspaces[targetWorkspace]
	if !exists {
		return fmt.Errorf("WORKSPACE_VIOLATION: unknown destination workspace")
	}
	if sourceWorkspace == targetWorkspace {
		return nil
	}

	if !src.AllowCrossWorkspace || !target.AllowCrossWorkspace {
		return fmt.Errorf("WORKSPACE_VIOLATION: workspace %q strictly forbids cross-workspace data transfer to %q", sourceWorkspace, targetWorkspace)
	}
	return nil
}

// RecordDeclassification persists an auditable declassification entry.
func (wm *WorkspaceManager) RecordDeclassification(rec DeclassificationRecord) {
	wm.mu.Lock()
	defer wm.mu.Unlock()
	wm.declassLogs = append(wm.declassLogs, rec)
}

// Declassifications returns all logged declassifications.
func (wm *WorkspaceManager) Declassifications() []DeclassificationRecord {
	wm.mu.RLock()
	defer wm.mu.RUnlock()
	out := make([]DeclassificationRecord, len(wm.declassLogs))
	copy(out, wm.declassLogs)
	return out
}

// LinkCrossMCPOperation records when an opaque handle is passed into a downstream MCP worker.
func (wm *WorkspaceManager) LinkCrossMCPOperation(handle, targetWorker string) {
	wm.mu.Lock()
	defer wm.mu.Unlock()
	wm.crossMCPMap[handle] = append(wm.crossMCPMap[handle], targetWorker)
}

// DownstreamWorkersForHandle returns all downstream workers that have processed this handle.
func (wm *WorkspaceManager) DownstreamWorkersForHandle(handle string) []string {
	wm.mu.RLock()
	defer wm.mu.RUnlock()
	workers := wm.crossMCPMap[handle]
	out := make([]string, len(workers))
	copy(out, workers)
	return out
}

// EvaluateDestinationClearance checks if destination host is cleared for the given classification.
func (wm *WorkspaceManager) EvaluateDestinationClearance(workspaceID, destinationHost string, class identity.Classification) error {
	if class >= identity.ClassSecret {
		return fmt.Errorf("IFC_VIOLATION: ClassSecret credentials are strictly non-exportable to any external destination")
	}

	wm.mu.RLock()
	defer wm.mu.RUnlock()

	ws, ok := wm.workspaces[workspaceID]
	if !ok {
		// Default deny if workspace not registered and data is sensitive
		return fmt.Errorf("IFC_VIOLATION: sensitive data (%s) cannot be exported without registered workspace clearance", class)
	}
	if destinationHost == "" || class > ws.MaxClassification {
		return fmt.Errorf("IFC_VIOLATION: destination or classification is not cleared")
	}

	for _, allowed := range ws.AllowedDestinations {
		if allowed == "*" || allowed == destinationHost || (strings.HasPrefix(allowed, "*.") && strings.HasSuffix(destinationHost, allowed[1:])) {
			return nil
		}
	}
	return fmt.Errorf("IFC_VIOLATION: destination %q is not authorized to receive %s data from workspace %q", destinationHost, class, workspaceID)
}
