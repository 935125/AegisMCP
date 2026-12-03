//go:build windows

package enforcer_test

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/enforcer"
	"github.com/intern_ali/aegismcp/internal/identity"
)

func TestEnforcerLifecycleCooperative(t *testing.T) {
	enf := enforcer.NewWindowsEnforcer()
	ctx := context.Background()

	policy := enforcer.EnforcementPolicy{
		Mode:            enforcer.ModeCooperative,
		AllowedHosts:    []string{"api.github.com", "mockapi.internal"},
		BlockPrivateIPs: true,
		ProxyPort:       8888,
	}

	// 1. Install cooperative policy
	if err := enf.Install(ctx, policy); err != nil {
		t.Fatalf("Install failed: %v", err)
	}

	// A trusted waiting fixture is supervised; never assign the test runner to
	// a kill-on-close job, and never claim this post-launch API is a sandbox.
	child := exec.Command(os.Args[0], "-test.run=^TestSupervisionChildFixture$")
	child.Env = append(os.Environ(), "AEGIS_SUPERVISION_FIXTURE=1")
	child.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	p := identity.ProcessIdentity{PID: child.Process.Pid, ExecutablePath: os.Args[0]}
	if err := enf.RegisterProcess(ctx, p); err != nil {
		t.Fatalf("RegisterProcess failed: %v", err)
	}

	// 3. Status inspect
	st, err := enf.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if !st.Active {
		t.Error("expected enforcer to be active")
	}
	if st.Mode != enforcer.ModeCooperative {
		t.Errorf("expected ModeCooperative, got %v", st.Mode)
	}
	if len(st.MonitoredPIDs) != 1 || st.MonitoredPIDs[0] != child.Process.Pid {
		t.Errorf("expected managed child PID in monitored list, got %v", st.MonitoredPIDs)
	}

	if st.SupervisionMechanism == "" {
		t.Error("expected non-empty SupervisionMechanism")
	}
	if st.FilteringMechanism == "" {
		t.Error("expected non-empty FilteringMechanism")
	}

	// 4. Cleanup and remove
	if err := enf.Remove(ctx); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("job removal did not terminate managed child")
	}
	stAfter, _ := enf.Status(ctx)
	if stAfter.Active {
		t.Error("expected enforcer to be inactive after Remove")
	}
}

func TestSupervisionChildFixture(t *testing.T) {
	if os.Getenv("AEGIS_SUPERVISION_FIXTURE") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestEnforcerRefusesEnforcedModeWithoutAdmin(t *testing.T) {
	enf := enforcer.NewWindowsEnforcer()
	ctx := context.Background()

	policy := enforcer.EnforcementPolicy{
		Mode: enforcer.ModeEnforced, // Requests OS-level firewall enforcement
	}

	err := enf.Install(ctx, policy)
	// In standard non-elevated user execution, this must fail closed honestly
	if err == nil {
		t.Fatal("unimplemented OS enforcement accepted")
	} else {
		if !hasSubstring(err.Error(), "ENFORCEMENT_UNAVAILABLE") {
			t.Errorf("expected ENFORCEMENT_UNAVAILABLE error, got: %v", err)
		}
	}
}

func hasSubstring(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || stringContains(s, sub))
}

func stringContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
