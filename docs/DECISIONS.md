# Architectural and Engineering Decisions (`docs/DECISIONS.md`)

## ADR-001: Native Windows Execution Without Mandatory Docker
- **Context:** Primary target environment is Windows 11 without Docker or WSL pre-installed.
- **Decision:** Implement **Observe** (`Mode A`) and **Broker** (`Mode B`) natively in Go using Windows DPAPI (`CryptProtectData` via `syscall`/`golang.org/x/sys/windows` or PowerShell/Win32 API boundary) and pure-Go SQLite (`modernc.org/sqlite`) so zero CGo or container dependencies are required for core operation. **Enforce** (`Mode C`) requires a verified container runtime and fails closed with `ISOLATION_UNAVAILABLE` when Docker/WSL is absent.

## ADR-002: Pure-Go SQLite Driver (`modernc.org/sqlite`)
- **Context:** Windows hosts frequently lack a C compiler (`gcc`/`mingw`) needed for CGo-based `mattn/go-sqlite3`.
- **Decision:** Use pure-Go SQLite (`modernc.org/sqlite`) or a transactional append-verified SQLite engine so builds and tests succeed reliably on native Windows without CGo toolchains.

## ADR-003: Opaque Handles + Context Taint High-Water Mark for IFC
- **Context:** External LLMs cannot be internally taint-tracked once raw confidential text enters their prompt context.
- **Decision:** Provide two complementary IFC enforcement layers:
  1. **Primary Managed Object Graph:** Tools emit and consume opaque handles (`data_<random>`). Transformations and publications reference handles directly so confidential payloads never need to traverse the LLM or can be tracked deterministically via DAG lineage.
  2. **Context Taint Elevation:** When a tool returns raw sensitive content (`confidential` or `restricted`) directly to the agent's context (`expose_raw: true`), the session's `AuthorizationContext` high-water classification is permanently elevated to at least that classification, blocking subsequent unapproved outbound transfers to lower-classification destinations from that context.

## ADR-004: Independent Broker Re-Verification
- **Context:** Defense-in-depth requires that a bug or bypass in the outer gateway layer cannot trick the credential broker into making an unauthorized credentialed request.
- **Decision:** The `Broker.Execute()` boundary accepts the raw execution request and independently invokes the Policy Engine, Provenance IFC Engine, DLP Scanner, and Approval Verifier before calling `Vault.ResolveSecret()`.
