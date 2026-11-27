// Package policy implements fine-grained capability validation, single-use grants, and revocation for AegisMCP 4.0.
package policy

import (
	"fmt"
	"strings"
	"sync"
)

// CapabilityManager tracks dynamic capability usage, single-use consumption, and revocations.
type CapabilityManager struct {
	mu             sync.RWMutex
	executionCount map[string]int
	revocations    map[string]string // capabilityID -> reason
}

// NewCapabilityManager creates a CapabilityManager.
func NewCapabilityManager() *CapabilityManager {
	return &CapabilityManager{
		executionCount: make(map[string]int),
		revocations:    make(map[string]string),
	}
}

// RevokeCapability permanently revokes a capability ID.
func (cm *CapabilityManager) RevokeCapability(id, reason string) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if reason == "" {
		reason = "Administrative capability revocation"
	}
	cm.revocations[id] = reason
}

// IsRevoked checks if a capability has been revoked.
func (cm *CapabilityManager) IsRevoked(id string) (bool, string) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	reason, revoked := cm.revocations[id]
	return revoked, reason
}

// RecordExecution increments the execution count and enforces single-use or execution limits.
func (cm *CapabilityManager) RecordExecution(cap Capability) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	if reason, revoked := cm.revocations[cap.ID]; revoked {
		return fmt.Errorf("CAPABILITY_REVOKED: capability %q was revoked (%s)", cap.ID, reason)
	}

	count := cm.executionCount[cap.ID]
	if cap.SingleUse && count >= 1 {
		return fmt.Errorf("CAPABILITY_EXHAUSTED: single-use capability %q has already been executed", cap.ID)
	}

	if cap.MaxExecutionCount > 0 && count >= cap.MaxExecutionCount {
		return fmt.Errorf("CAPABILITY_EXHAUSTED: capability %q exceeded maximum execution limit of %d", cap.ID, cap.MaxExecutionCount)
	}

	cm.executionCount[cap.ID] = count + 1
	return nil
}

// ValidateFineGrained evaluates HTTP method, URL path, and workspace constraints.
func ValidateFineGrained(cap Capability, method, path, workspace string) error {
	// 1. HTTP Method constraint
	if len(cap.HTTPMethods) > 0 && method != "" {
		matched := false
		for _, m := range cap.HTTPMethods {
			if strings.EqualFold(m, method) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("CAPABILITY_DENIED: HTTP method %q is not authorized by capability %q (allowed: %v)", method, cap.ID, cap.HTTPMethods)
		}
	}

	// 2. URL Path constraint
	if len(cap.URLPaths) > 0 && path != "" {
		matched := false
		for _, p := range cap.URLPaths {
			if matchesResource([]string{p}, path) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("CAPABILITY_DENIED: URL path %q is not authorized by capability %q (allowed: %v)", path, cap.ID, cap.URLPaths)
		}
	}

	// 3. Workspace constraint
	if cap.Workspace != "" && workspace != "" {
		if cap.Workspace != "*" && cap.Workspace != workspace {
			return fmt.Errorf("CAPABILITY_DENIED: workspace %q does not match authorized capability workspace %q", workspace, cap.Workspace)
		}
	}

	return nil
}
