// Package enforcer provides OS-level network egress enforcement and process supervision abstractions for AegisMCP 4.0.
package enforcer

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

// EnforcementMode defines whether the runtime is in Cooperative or OS-Enforced mode.
type EnforcementMode string

const (
	ModeCooperative EnforcementMode = "cooperative"
	ModeEnforced    EnforcementMode = "enforced"
)

// DestinationRule defines a network destination authorization rule.
type DestinationRule struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"` // "tcp", "udp"
	Allowed  bool     `json:"allowed"`
	Methods  []string `json:"methods,omitempty"`
}

// EnforcementPolicy configures OS-level and application-level network restrictions.
type EnforcementPolicy struct {
	Mode             EnforcementMode   `json:"mode"`
	AllowedHosts     []string          `json:"allowed_hosts"`
	Rules            []DestinationRule `json:"rules"`
	BlockPrivateIPs  bool              `json:"block_private_ips"`
	ProxyPort        int               `json:"proxy_port"`
	RequireAdminAuth bool              `json:"require_admin_auth"`
}

// EnforcementStatus reports the live state and mechanism of the OS enforcer.
type EnforcementStatus struct {
	Mode                  EnforcementMode                  `json:"mode"`
	Active                bool                             `json:"active"`
	OSMechanism           string                           `json:"os_mechanism"`
	SupervisionMechanism  string                           `json:"supervision_mechanism"`
	FilteringMechanism    string                           `json:"filtering_mechanism"`
	KernelFilteringActive bool                             `json:"kernel_filtering_active"`
	RulesActive           int                              `json:"rules_active"`
	MonitoredPIDs         []int                            `json:"monitored_pids"`
	Limitations           []string                         `json:"limitations"`
	LastError             string                           `json:"last_error,omitempty"`
	CheckedAt             time.Time                        `json:"checked_at"`
	ProcessEntities       map[int]identity.ProcessIdentity `json:"process_entities,omitempty"`
}

// NetworkEnforcer abstracts platform-specific network isolation mechanisms.
type NetworkEnforcer interface {
	Install(ctx context.Context, policy EnforcementPolicy) error
	RegisterProcess(ctx context.Context, identity identity.ProcessIdentity) error
	UpdatePolicy(ctx context.Context, policy EnforcementPolicy) error
	Status(ctx context.Context) (EnforcementStatus, error)
	Remove(ctx context.Context) error
}

// BaseEnforcer provides thread-safe common bookkeeping for enforcer implementations.
type BaseEnforcer struct {
	mu        sync.RWMutex
	policy    EnforcementPolicy
	processes map[int]identity.ProcessIdentity
	installed bool
	mechanism string
}

func NewBaseEnforcer(mechanism string) *BaseEnforcer {
	return &BaseEnforcer{
		processes: make(map[int]identity.ProcessIdentity),
		mechanism: mechanism,
		policy: EnforcementPolicy{
			Mode:            ModeCooperative,
			BlockPrivateIPs: true,
		},
	}
}

func (b *BaseEnforcer) RegisterProcess(ctx context.Context, p identity.ProcessIdentity) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.PID <= 0 {
		return fmt.Errorf("enforcer: invalid PID %d", p.PID)
	}
	b.processes[p.PID] = p
	return nil
}
