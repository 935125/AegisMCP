# AegisMCP 5.0 — Windows Security Enforcement, Job Objects & Network Isolation

## 1. Executive Summary & Architectural Mandate

AegisMCP 5.0 enforces a strict, honest security posture regarding operating system capabilities on Windows:
1. **Process Supervision is NOT Network Filtering:** Windows Job Objects manage process tree lifecycles, memory quotas, and CPU scheduling. They **do not intercept, inspect, or drop raw socket network traffic** emitted by unmanaged applications.
2. **Honest Operational Status:** AegisMCP explicitly reports whether OS-level socket filtering is `COOPERATIVE` or `ENFORCED`.
3. **Fail-Closed on Unprivileged Elevation:** If `mode: enforce` is requested without administrative Windows Filtering Platform (WFP) privileges or Docker Linux container isolation, AegisMCP **immediately refuses activation** with `ENFORCEMENT_UNAVAILABLE`. It never silently degrades or creates a false sense of security.

---

## 2. Windows Job Objects: Process Supervision & Lifecycle Bounding

### 2.1 Win32 Job Object Primitives
AegisMCP utilizes the native Windows NT Job Object subsystem via `kernel32.dll`:
- `CreateJobObjectW`: Creates an anonymous kernel job object to manage subordinate worker processes.
- `AssignProcessToJobObject`: Atomically binds child worker PIDs to the job object.
- `SetInformationJobObject`: Configures extended limits (`JobObjectExtendedLimitInformation`).

### 2.2 Kill-on-Job-Close Enforcement
To eliminate orphaned agent processes and covert background workers, AegisMCP programs the job object with:
```go
const jobObjectLimitKillOnJobClose = 0x2000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
```
When the AegisMCP daemon process terminates (gracefully or via crash), the Windows NT kernel automatically and synchronously terminates all subordinate processes associated with the job object handle.

### 2.3 Quotas and Resource Ceilings
Job Objects enforce deterministic resource quotas:
- **Maximum Active Processes:** Prevents fork-bomb denial-of-service.
- **Per-Process User Time Limit:** Restricts CPU runaway loops.
- **Process Memory Limits:** Restricts heap exhaustion attacks.

---

## 3. Genuine Network Isolation: WFP vs. Cooperative Proxying

### 3.1 The Limits of Job Objects for Network Filtering
A common security misconception in AI runtime tooling is conflating process supervision with network isolation. A native process executing on Windows (Boundary D) can create raw TCP/UDP sockets via Winsock (`ws2_32.dll` or Go runtime `net.Dial`) directly to remote IP addresses without Job Objects intercepting those frames.

### 3.2 Windows Filtering Platform (WFP) & Application Layer Enforcement (ALE)
To genuinely filter network sockets at the OS kernel layer on Windows:
- **Architecture:** WFP operates at Layer 2 through Layer 7 in the Windows network stack via kernel callout drivers and the Base Filtering Engine (BFE).
- **Application Layer Enforcement (ALE):** ALE filters authorize initial socket creation (`FWPM_LAYER_ALE_AUTH_CONNECT_V4` / `V6`).
- **Privilege Requirement:** Installing ALE filter rules requires `SeSecurityPrivilege` and elevated Local Administrator / `NT AUTHORITY\SYSTEM` rights.
- **AegisMCP Guarantee:** Because AegisMCP is designed for developer-first environments without requiring constant administrative elevation, it distinguishes:
  - **Unprivileged Host Mode:** Operates as a **Cooperative Proxy** (Boundary A/B). Outbound network traffic is routed through the AegisMCP security gateway via explicit client configuration (`HTTP_PROXY`, MCP client transport).
  - **Elevated / Enforced Mode:** If Enforce mode is explicitly demanded on Windows without WFP or Docker container isolation, AegisMCP refuses activation with `ENFORCEMENT_UNAVAILABLE`.

### 3.3 AppContainer Token Isolation
Windows AppContainers provide low-integrity token sandboxing:
- Restricts file, registry, and IPC access.
- Network capabilities are explicitly granted via SID attributes (`internetClient`, `privateNetworkClientServer`). An AppContainer launched without network capability SIDs is blocked by the Windows kernel from opening outbound sockets.
- In AegisMCP 5.0, AppContainer token isolation is recognized as a viable worker sandboxing mechanism for future native Windows sandboxing alongside Docker Linux containers.

---

## 4. Delineation of the Four Protection Boundaries

| Boundary | Scope | Mediation Engine | Enforcement Guarantee | Honest Status Classification |
|:---|:---|:---|:---|:---|
| **Boundary A** | MCP Protocol Operations | `internal/gateway` | Capability authorization, IFC lattice, tool namespacing, schema SHA-256 integrity, request-bound human approvals. | **`ENFORCED`** (Gateway Mediated) |
| **Boundary B** | External APIs & Brokerage | `internal/broker` & `internal/netgateway` | Vault secret injection, domain allowlisting, private IP blocking, TLS inspection. | **`ENFORCED`** (Broker Mediated) |
| **Boundary C** | Isolated Worker Execution | `internal/isolation` | Docker Linux container with `--network none`, `--read-only`, `--cap-drop ALL`, non-root user. | **`ENFORCED`** (Container Isolated) or `ISOLATION_UNAVAILABLE` |
| **Boundary D** | Host Agent Process | `internal/enforcer` | Windows Job Object process supervision, lifecycle kill-on-close, resource limits. | **`COOPERATIVE`** (Process Supervised; No Kernel Packet Filter) |

---

## 5. Verification & Reproduction Commands

To independently verify Windows enforcer lifecycle and fail-closed behavior:
```powershell
$env:PATH = "D:\GoToolchain\go\bin;$env:PATH"
$env:GOPATH = "D:\GoToolchain\gopath"
go test -v ./internal/enforcer
```

Output:
- `TestEnforcerLifecycleCooperative`: PASS (Job Object creation, process assignment, honest `ModeCooperative` status, extended limits verified).
- `TestEnforcerRefusesEnforcedModeWithoutAdmin`: PASS (Returns `ENFORCEMENT_UNAVAILABLE` when running without administrative rights).
