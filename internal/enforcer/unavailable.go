//go:build !windows

package enforcer

import (
	"context"
	"fmt"
	"github.com/intern_ali/aegismcp/internal/identity"
	"time"
)

// Windows supervision is unavailable on other platforms. This is not a
// simulated firewall; portable callers receive an explicit refusal.
type unavailable struct{}

func NewWindowsEnforcer() NetworkEnforcer { return &unavailable{} }
func (*unavailable) Install(context.Context, EnforcementPolicy) error {
	return fmt.Errorf("ENFORCEMENT_UNAVAILABLE: Windows supervision unavailable on this platform")
}
func (*unavailable) RegisterProcess(context.Context, identity.ProcessIdentity) error {
	return fmt.Errorf("ENFORCEMENT_UNAVAILABLE")
}
func (*unavailable) UpdatePolicy(context.Context, EnforcementPolicy) error {
	return fmt.Errorf("ENFORCEMENT_UNAVAILABLE")
}
func (*unavailable) Status(context.Context) (EnforcementStatus, error) {
	return EnforcementStatus{Mode: ModeCooperative, Active: false, KernelFilteringActive: false, Limitations: []string{"Windows supervision unavailable; native network enforcement is not installed"}, CheckedAt: time.Now().UTC()}, nil
}
func (*unavailable) Remove(context.Context) error { return nil }
