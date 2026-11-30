# AegisMCP 5.0 — Trusted Credential Broker & Canary Secret Security

## 1. Executive Summary & Security Model

The **Trusted Credential Broker** (Boundary B) is the sole subsystem in AegisMCP authorized to access and inject authentication tokens into external provider requests.

### Core Credential Invariants:
1. **Zero Credential Exposure:** Plaintext credentials stored in `internal/vault` are **NEVER logged, printed to stdout/stderr, returned via MCP tool outputs, or passed in process environment variables**.
2. **Re-Verification at the Execution Boundary:** The broker re-verifies capability authorization, provenance information flow clearance, DLP scanning, and single-use human approvals immediately before secret retrieval.
3. **Destination-Bound Canonicalization:** External URLs are canonicalized prior to clearance checks and dispatch to prevent host-confusion and path-traversal bypasses.
4. **Active Canary Secret Tracing:** Synthetic high-entropy canary tokens are registered in the DLP matcher to proactively detect and block unintentional leakage across diagnostic outputs and error streams.

---

## 2. Windows DPAPI Vault Architecture

### 2.1 Cryptographic Storage Primitives
In production Windows environments:
- Master credentials are encrypted using the Windows Data Protection API (`CryptProtectData` in `advapi32.dll` / `crypt32.dll`).
- DPAPI keys are derived from the current Windows user credentials (`CRYPTPROTECT_UI_FORBIDDEN`), ensuring that:
  - Other OS users cannot decrypt the vault data.
  - Off-host exfiltration of the vault database yields ciphertext undecryptable without the user's DPAPI master key.
- For automated testing and CI/CD pipelines, `NewMemoryVault` provides an isolated, ephemeral in-memory vault using synthetic mock tokens clearly labeled as test fixtures.

### 2.2 Independent Broker Re-Verification Pipeline
Before the broker calls `v.vault.ResolveAuthorized(alias, provider, action)`:
1. **Admission Serialization:** Execution requests are queued and admitted sequentially to prevent race conditions.
2. **Context Binding Check:** Asserts that caller context matches the transport connection.
3. **Policy Evaluation:** Re-evaluates capabilities and holds the policy version lock during execution.
4. **Information Flow Clearance:** Asserts that taint level $\le \text{Public}$ before authorizing transfer to external sinks.
5. **Human Approval Verification:** Consumes the exact request-bound challenge hash.
6. **Execution Intent Logging:** Writes durable `EXECUTION_INTENT` before secret retrieval.

---

## 3. Destination URL Canonicalization

To prevent authorization bypass via URL encoding tricks, default port confusion, or path traversal:
```go
canonDest, err := CanonicalizeDestination(req.Resource)
```

The canonicalization algorithm enforces:
1. **Scheme Enforcement:** Strictly restricted to `http` or `https` (forces lowercase).
2. **Host Normalization:** Lowercases hostname; resolves Punycode/IDN encodings to prevent homograph attacks.
3. **Default Port Stripping:** Strips redundant default ports (`:80` on HTTP, `:443` on HTTPS).
4. **Path Traversal Resolution:** Cleans redundant slashes (`//`) and directory traversal elements (`/../`, `/./`) via path normalization.

### Canonicalization Test Matrix:
| Raw Input URL | Canonicalized Destination | Rationale |
|:---|:---|:---|
| `https://api.github.com:443/repos//demo/../test` | `https://api.github.com/repos/test` | Port 443 stripped, traversal resolved |
| `http://API.GITHUB.COM:80/path/./sub` | `http://api.github.com/path/sub` | Port 80 stripped, host lowercased |
| `api.github.com/v1/resource` | `https://api.github.com/v1/resource` | Defaulted to secure HTTPS scheme |
| `https://example.com:8443/api` | `https://example.com:8443/api` | Non-default port preserved |
| `ftp://example.com/file` | *Rejected* | Insecure scheme denied |

---

## 4. Canary Secret Tracing Subsystem

### 4.1 Concept and Purpose
A Canary Secret is a unique synthetic secret formatted as:
$$\text{Canary} = \text{"aegis\_canary\_"} + \text{Hex}_{32}(\text{CSPRNG})$$

AegisMCP generates and registers canary secrets into the vault and DLP scanner registry:
- When any process, error message, or tool output contains the canary token, the scanner immediately triggers:
  $$\text{ScanResult} = \{ \text{Blocked: true}, \text{DetectionType: CANARY\_SECRET\_LEAKAGE} \}$$
- This enables runtime leak detection without waiting for external API abuse.

### 4.2 Stream and Log Auditing
The `AuditCanaryLeakage` method scans arbitrary text corpora (audit log exports, stderr streams, error responses):
```go
findings := registry.AuditCanaryLeakage(corpus)
```
Returns zero findings on clean operations; immediately pinpoints index and line of any detected canary leakage.

---

## 5. Verification Commands

Run the comprehensive vault, broker, and canary tests:
```powershell
$env:PATH = "D:\GoToolchain\go\bin;$env:PATH"
$env:GOPATH = "D:\GoToolchain\gopath"
go test -v ./internal/vault ./internal/broker ./internal/scanner
```
All tests pass with 100% success.
