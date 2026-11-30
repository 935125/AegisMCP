# AegisMCP 5.0 — Threat Model (`docs/THREAT_MODEL.md`)

## 1. System Scope and Assets

AegisMCP 5.0 operates as a local reference monitor, capability authorization broker, and information flow firewall mediating interactions between untrusted or semi-trusted AI agents (such as LLM coding assistants and autonomous MCP clients) and sensitive developer tools, local file repositories, credential vaults, and remote service providers (e.g., GitHub).

### High-Value Protected Assets

1. **Provider Credentials & API Secrets:** GitHub Personal Access Tokens (PATs) and service API keys managed in DPAPI-encrypted local vaults (`internal/vault`).
2. **Confidential & Restricted Data Objects:** Local source files, system configuration secrets, and proprietary intellectual property imported into agent memory.
3. **Authorization Policy & Approval Integrity:** Active capability policies (`policies.yaml`), HMAC session tickets, and request-bound human approval challenge states.
4. **Audit Trail & Provenance Graph Integrity:** Append-only, hash-chained SQLite audit records (`telemetry.db`), causal incident trees, and directed acyclic provenance graphs.
5. **Host Operating System Resources:** Local network loopback interfaces (`127.0.0.1`), Windows Job Objects, and local file storage outside explicit capability scopes.

---

## 2. Adversary Profiles and Threat Boundaries

AegisMCP 5.0 classifies threat actors and protection boundaries across four distinct tiers:

```text
+---------------------------------------------------------------------------------+
|  BOUNDARY D: HOST & OPERATING SYSTEM                                            |
|  - Threat: Rogue same-session processes, file tampering, runaway sub-processes  |
|  - Mitigation: Windows Job Objects, DPAPI master keys, honest mode reporting     |
|                                                                                 |
|   +-------------------------------------------------------------------------+   |
|   |  BOUNDARY A: MCP PROTOCOL GATEWAY                                       |   |
|   |  - Threat: Malicious JSON-RPC frames, prompt injection, session replay  |   |
|   |  - Mitigation: Stdio isolation, schema fingerprints, HMAC session tickets|  |
|   |                                                                         |   |
|   |   +-----------------------------------------------------------------+   |   |
|   |   |  BOUNDARY B: CREDENTIAL BROKER & REFERENCE MONITOR              |   |   |
|   |   |  - Threat: Confidential data exfiltration, SSRF, DLP bypass     |   |   |
|   |   |  - Mitigation: LUB lattice monotonicity, DLP scanner, broker    |   |   |
|   |   +-----------------------------------------------------------------+   |   |
|   |                                                                         |   |
|   |   +-----------------------------------------------------------------+   |   |
|   |   |  BOUNDARY C: WORKER & CONTAINER RUNTIME                         |   |   |
|   |   |  - Threat: Third-party worker poisoning, schema drift mutation  |   |   |
|   |   |  - Mitigation: Namespacing (<worker>__<tool>), sanitized env    |   |   |
|   |   +-----------------------------------------------------------------+   |   |
|   +-------------------------------------------------------------------------+   |
+---------------------------------------------------------------------------------+
```

### Adversary Personas

1. **Prompt-Injected / Compromised AI Agent (Primary Threat):**
   An agent consuming untrusted external content (e.g., PR comments, untrusted source files, external web pages) subjected to indirect prompt injection. The attacker attempts to leverage existing agent tools to read confidential data and exfiltrate it to external endpoints (e.g., public GitHub issues, external webhook URLs).
2. **Untrusted / Compromised MCP Tool Worker:**
   A third-party MCP worker subprocess executing community tools that attempts to inspect environment variables, mutate downstream tool schemas, or send unauthorized outbound requests.
3. **Cross-Origin Browser Attacker (Localhost CSRF / DNS Rebinding):**
   A malicious website viewed in the developer's web browser attempting cross-origin requests to `http://127.0.0.1:8787` to approve pending actions, register rogue policies, or dump security audit logs.
4. **Local Same-User Non-Root Process (Residual Risk Boundary):**
   An unprivileged native process running under the same Windows interactive desktop user.

---

## 3. STRIDE Threat Catalog & Formal Invariants

| Invariant | Threat (STRIDE) | Attack Class | Mitigation Strategy | Enforcement Module |
|---|---|---|---|---|
| **INV-01** | Spoofing / Tampering | T-01: Unauthorized invocation | Default-deny capability check matching principal, tool, and action. | `internal/pipeline`, `internal/policy` |
| **INV-02** | Spoofing | T-02: Identity claim injection | Connection-bound identity; agent-supplied identity claims are discarded. | `internal/identity` |
| **INV-03** | Information Disclosure | T-01, T-06: Classification downgrade | Lattice monotonicity ($\mathcal{L}_{out} = \bigsqcup \mathcal{L}_{in}$); handles immutable. | `internal/provenance` |
| **INV-04** | Information Disclosure | T-01: Cross-workspace transfer | Workspace boundary clearance checks; transfers across boundaries fail closed. | `internal/provenance` |
| **INV-05** | Elevation of Privilege | T-04: Revoked capability use | Dynamic policy cache invalidation; revoked rules immediately deny calls. | `internal/policy` |
| **INV-06** | Repudiation / Tampering | T-04: Approval replay | Request-bound atomic nonces; consumption marks state `CONSUMED`. | `internal/approval` |
| **INV-07** | Information Disclosure | T-03: Credential harvesting | Zero credential leakage: secrets leased directly to outbound TLS requests. | `internal/vault`, `internal/broker` |
| **INV-08** | Tampering / Exfiltration | T-05: Loopback & SSRF abuse | Fixed destination host allowlists, RFC1918/loopback IP resolution blocking. | `internal/broker` |
| **INV-09** | Repudiation | T-10: Audit suppression | Execution intent pre-logging; audit failure halts dispatch (`fail-closed`). | `internal/telemetry` |
| **INV-10** | Spoofing | T-09: Mode misrepresentation | Honest execution mode: refuses `enforce` mode if WFP/Docker unavailable. | `internal/isolation` |
| **INV-11** | Tampering | T-04: Policy mutation replay | Idempotent, side-effect-free policy evaluation. | `internal/policy` |
| **INV-12** | Elevation of Privilege | T-08: Localhost CSRF / unauth | Loopback Bearer token required on all `/api/v1/*` endpoints; Origin checks. | `internal/management` |
| **INV-13** | Tampering | T-04: Post-approval argument swap | Cryptographic hash binding of arguments, tool, and session in approval challenge. | `internal/approval` |
| **INV-14** | Information Disclosure | T-01: Destination clearance | Destination clearance level must be $\ge$ effective data classification. | `internal/pipeline` |
| **INV-15** | Spoofing / Inconsistency | T-09: Security claim drift | Programmatic verification: formal invariant test suite enforces guarantees. | `test/adversarial` |

---

## 4. Residual Same-User Windows Risks

AegisMCP 5.0 explicitly defines and documents the following platform security boundaries on Windows 11:

1. **Same-User Process Memory Access:**
   In standard Windows desktop environments, any process running under the same user security identifier (SID) as AegisMCP possesses `PROCESS_VM_READ` and `PROCESS_VM_WRITE` rights over sibling processes unless AegisMCP runs as a Protected Process Light (PPL) or inside an isolated Windows Sandbox/Container. An attacker who has already achieved arbitrary code execution within the developer's user desktop session can read process memory.
   *Mitigation Guidance:* For high-assurance environments, AegisMCP should run under a dedicated local service account or within a Hyper-V isolated container.

2. **DPAPI Master Key Access:**
   Windows DPAPI encrypts vault master keys using credentials tied to the current Windows user login. Any native executable running in the same user session can invoke `CryptUnprotectData`.
   *Mitigation Guidance:* AegisMCP binds DPAPI keys with optional process-specific entropy and recommends enabling optional secondary passphrase protection for production deployments.

3. **Cooperative Local Loopback Mediation:**
   When running in standard `mode: cooperative`, outbound network traffic from third-party MCP workers is mediated via proxy configuration and environment sanitization. A native worker binary that ignores HTTP proxy environment variables could attempt direct socket creation.
   *Mitigation Guidance:* AegisMCP provides Windows Job Object process tree termination, and requires administrative Windows Filtering Platform (WFP) rules or Docker network namespaces for strict `mode: enforce` network containment.

---

## 5. Non-Goals

AegisMCP 5.0 is focused on securing local AI developer workflows and Model Context Protocol ecosystems. The following domains are explicitly out of scope:

1. **Enterprise Multi-Tenancy & Multi-User Hosting:**
   AegisMCP is not an enterprise multi-tenant SaaS gateway. It is designed to run locally on the developer's workstation or within a dedicated single-tenant CI/CD runner.
2. **Distributed Cloud Control Planes & Kubernetes Operators:**
   AegisMCP does not provide an external cloud-hosted control plane, etcd clusters, or Kubernetes Custom Resource Definitions (CRDs). Configuration is local, declarative, and version-controlled.
3. **Hardware Root-of-Trust (TPM) Attestation:**
   AegisMCP does not implement remote hardware attestation or TPM quote verification for tool executions.
4. **General-Purpose Antivirus / EDR Replacement:**
   AegisMCP does not inspect the host system for kernel rootkits, memory injection, or general malware unrelated to MCP tool invocations and agent information flows.
