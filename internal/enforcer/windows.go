//go:build windows

package enforcer

import (
	"context"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"github.com/intern_ali/aegismcp/internal/identity"
)

const (
	processSetQuota                   = 0x0100
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x2000
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type joxLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
	IoInfo                  ioCounters
	ProcessMemoryLimit      uintptr
	JobMemoryLimit          uintptr
	PeakProcessMemoryUsed   uintptr
	PeakJobMemoryUsed       uintptr
}

var (
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObject         = kernel32.NewProc("CreateJobObjectW")
	procAssignProcessToJob      = kernel32.NewProc("AssignProcessToJobObject")
	procSetInformationJobObject = kernel32.NewProc("SetInformationJobObject")
	procCloseHandle             = kernel32.NewProc("CloseHandle")
)

// WindowsEnforcer implements NetworkEnforcer on Windows systems using
// Windows Job Objects for process lifecycle bounding and cooperative proxy redirection.
// If Enforced mode is requested without Administrator privileges, it honestly reports
// ENFORCEMENT_UNAVAILABLE rather than falsifying security guarantees.
type WindowsEnforcer struct {
	*BaseEnforcer
	jobHandle syscall.Handle
	isAdmin   bool
}

// NewWindowsEnforcer creates an enforcer instance configured for the Windows platform.
func NewWindowsEnforcer() *WindowsEnforcer {
	admin := checkWindowsAdmin()
	mechanism := "Windows Job Object Supervision (network filtering unavailable)"
	return &WindowsEnforcer{
		BaseEnforcer: NewBaseEnforcer(mechanism),
		isAdmin:      admin,
	}
}

func (w *WindowsEnforcer) Install(ctx context.Context, policy EnforcementPolicy) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	// If Enforce mode is explicitly requested but we lack administrative privileges,
	// fail closed with ENFORCEMENT_UNAVAILABLE per non-negotiable invariant.
	if policy.Mode == ModeEnforced {
		return fmt.Errorf("ENFORCEMENT_UNAVAILABLE: no verified OS network filtering implementation is installed")
	}
	if w.installed {
		return fmt.Errorf("enforcer: already installed")
	}

	// Create a native Windows Job Object for managed process supervision
	h, _, err := procCreateJobObject.Call(0, 0)
	if h == 0 {
		return fmt.Errorf("enforcer: CreateJobObject failed: %v", err)
	}
	w.jobHandle = syscall.Handle(h)

	// Configure Kill-On-Job-Close to prevent orphaned background processes
	var info joxLimitInfo
	info.LimitFlags = jobObjectLimitKillOnJobClose
	configured, _, configErr := procSetInformationJobObject.Call(
		uintptr(w.jobHandle),
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	if configured == 0 {
		procCloseHandle.Call(uintptr(w.jobHandle))
		w.jobHandle = 0
		return fmt.Errorf("enforcer: configure job limits failed: %v", configErr)
	}

	w.policy = policy
	w.installed = true
	return nil
}

func (w *WindowsEnforcer) RegisterProcess(ctx context.Context, p identity.ProcessIdentity) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.installed || w.jobHandle == 0 || p.PID <= 0 {
		return fmt.Errorf("enforcer: active supervision and valid process required")
	}
	hProc, err := syscall.OpenProcess(processSetQuota|syscall.PROCESS_TERMINATE, false, uint32(p.PID))
	if err != nil || hProc == 0 {
		return fmt.Errorf("enforcer: process handle unavailable")
	}
	defer syscall.CloseHandle(hProc)
	assigned, _, assignErr := procAssignProcessToJob.Call(uintptr(w.jobHandle), uintptr(hProc))
	if assigned == 0 {
		return fmt.Errorf("enforcer: process was not assigned to supervision job: %v", assignErr)
	}
	w.processes[p.PID] = p
	return nil
}

func (w *WindowsEnforcer) UpdatePolicy(ctx context.Context, policy EnforcementPolicy) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if policy.Mode == ModeEnforced {
		return fmt.Errorf("ENFORCEMENT_UNAVAILABLE: no verified OS network filtering implementation is installed")
	}
	w.policy = policy
	return nil
}

func (w *WindowsEnforcer) Status(ctx context.Context) (EnforcementStatus, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()

	var pids []int
	for pid := range w.processes {
		pids = append(pids, pid)
	}

	supervisionMech := "Windows Job Object (Process Tree & Lifecycle Termination)"
	filteringMech := "Unavailable; no network rules installed"
	kernelActive := false

	limitations := []string{
		"Job Objects manage process lifecycle and limits, but do not block raw socket calls without WFP/Firewall drivers.",
	}
	if !w.isAdmin {
		limitations = append(limitations, "Unprivileged execution: Direct raw network egress cannot be blocked at the kernel layer without Administrator rights.")
	}

	reportedMode := w.policy.Mode
	if reportedMode == ModeEnforced && !kernelActive {
		reportedMode = ModeCooperative
	}

	return EnforcementStatus{
		Mode:                  reportedMode,
		Active:                w.installed,
		OSMechanism:           w.mechanism,
		SupervisionMechanism:  supervisionMech,
		FilteringMechanism:    filteringMech,
		KernelFilteringActive: kernelActive,
		RulesActive:           0,
		MonitoredPIDs:         pids,
		Limitations:           limitations,
		CheckedAt:             time.Now().UTC(),
	}, nil
}

func (w *WindowsEnforcer) Remove(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.jobHandle != 0 {
		procCloseHandle.Call(uintptr(w.jobHandle))
		w.jobHandle = 0
	}
	w.installed = false
	w.processes = make(map[int]identity.ProcessIdentity)
	return nil
}

func checkWindowsAdmin() bool {
	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	procCheckTokenMembership := advapi32.NewProc("CheckTokenMembership")
	procAllocateAndInitializeSid := advapi32.NewProc("AllocateAndInitializeSid")
	procFreeSid := advapi32.NewProc("FreeSid")

	var sid uintptr
	ntAuth := [6]byte{0, 0, 0, 0, 0, 5}
	r, _, _ := procAllocateAndInitializeSid.Call(
		uintptr(unsafe.Pointer(&ntAuth[0])),
		2,
		0x20,  // SECURITY_BUILTIN_DOMAIN_RID
		0x220, // DOMAIN_ALIAS_RID_ADMINS
		0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&sid)),
	)
	if r == 0 {
		return false
	}
	defer procFreeSid.Call(sid)

	var isMember uint32
	procCheckTokenMembership.Call(0, sid, uintptr(unsafe.Pointer(&isMember)))
	return isMember != 0
}
