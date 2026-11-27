# Environment and Repository Audit (`docs/ENVIRONMENT_AUDIT.md`)

**Date:** 2026-11-27  
**Workspace:** `D:\AegisMCP`

---

## 1. Repository State

- **Git Repository:** Initialized (`master` branch, 0 commits, working tree clean).
- **Existing Codebase:** Empty workspace (`.git` directory only). No prior `v0.1.0` source files or manifests exist in `D:\AegisMCP`.
- **Action Taken:** Clean project initialization for AegisMCP 2.0 following the target repository layout.

---

## 2. Hardware and Operating System

| Component | Detected Value | Notes |
|---|---|---|
| **OS** | Microsoft Windows 11 Pro (Build 10.0.26100) | Native Windows development host |
| **CPU** | 13th Gen Intel Core i5-13420H (8 Cores, 12 Logical Processors) | Adequate for concurrent gateway, broker, and benchmark workloads |
| **Total RAM** | ~15.70 GiB (`16,461,688 KiB`) | Meets 16 GB requirement |
| **Free Physical RAM** | ~2.11 GiB (`2,215,460 KiB`) at audit time | Concurrency benchmarks must respect memory thresholds |
| **Storage (`D:\`)** | 213.43 GiB Free / 30.71 GiB Used | Sufficient for toolchain, SQLite databases, and build artifacts |

---

## 3. Toolchain and Runtime Availability

| Tool / Runtime | Status | Version / Details | Impact |
|---|---|---|---|
| **PowerShell** | Available | `5.1.26100.2161` | Primary automation and launch scripting shell |
| **Git** | Available | `2.56.0.windows.2` | Version control available |
| **Node.js** | Available | `v24.12.0` | Frontend (React/TypeScript/Vite) & Playwright E2E testing |
| **npm** | Available | `11.6.2` | Frontend dependency management |
| **Python** | Available | `3.15.1` | Auxiliary scripting if needed |
| **WinGet / Chocolatey** | Available | WinGet `v1.29.380`, Choco `2.6.0` | Available package managers |
| **Go (`go.exe`)** | **Missing on Host** | Not installed in `PATH` or local drives | **Critical Blocker for Phase 1+ Go compilation** unless installed or portable Go toolchain provisioned |
| **Docker** | **Not Installed** | `docker` command not found | Mode C (`Enforce`) container isolation unavailable on this host; must refuse activation fail-closed |
| **WSL 2** | **Not Installed** | Windows Subsystem for Linux not installed | Linux container execution tests must be marked `BLOCKED` |

---

## 4. Network Ports Audit

Checked listening TCP ports (`8080`, `8443`, `3000`, `5173`, `9090`):
- **All checked ports are currently free** (no conflicting local listeners).
- Default Management API port: `127.0.0.1:8787` (configurable).
- Default Frontend Dev/Preview port: `127.0.0.1:5173`.

---

## 5. Key Findings and Blockers

1. **Missing Go Toolchain (`go.exe`):**
   - Go is not currently installed on the machine.
   - To compile, test, fuzz, and benchmark the Go backend (`cmd/aegis`, `internal/...`), we must either install Go (requiring user permission for system-wide installation) or download the official Go Windows `.zip` archive into a local project toolchain directory (or user-scoped directory) if permitted.
2. **Missing Docker & WSL (`Enforce` Mode):**
   - Neither Docker nor WSL is installed.
   - Per specification Sections 2, 7, and Phase 7:
     - The core application runs natively on Windows in **Observe** and **Broker** modes.
     - **Enforce** mode (`Mode C`) must detect the absence of Docker/Linux container runtime and **refuse to activate (fail-closed)** with decision code `ISOLATION_UNAVAILABLE` and an explicit diagnostic reason, never silently degrading to Broker or Observe mode.
     - Container isolation runtime tests in Phase 7 are recorded as `BLOCKED` due to missing Docker/WSL.
