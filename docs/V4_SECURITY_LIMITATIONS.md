# AegisMCP 4.0 — Security Boundary Limitations (`docs/V4_SECURITY_LIMITATIONS.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Transparent Architectural Limitations

AegisMCP 4.0 adheres to honest engineering and transparent limitation disclosure:

1. **Unprivileged Cooperative Mode:**
   - In Cooperative Mode, AegisMCP routes traffic via local forward proxy (`127.0.0.1:8888`).
   - If an unmanaged agent process runs with full user privileges and bypasses the proxy configuration, raw TCP network connections cannot be intercepted at the kernel layer without elevated OS permissions.
2. **Same-User Process Memory Access:**
   - Windows DPAPI protects secrets at rest on disk under the user's login credentials.
   - Any process running under the exact same Windows user account with debugging privileges (`PROCESS_VM_READ`) could theoretically inspect process memory. Running AegisMCP under a dedicated service account is recommended for multi-tenant production.
3. **Natural Language Semantic Lineage Loss:**
   - When confidential data is exposed raw into an LLM context window (`expose_raw: true`), the agent's internal neural weights blend information.
   - AegisMCP addresses this via **Connection Context Taint Elevation** (treating the entire session as confidential), but cannot provide token-by-token syntactic lineage for free-form generated text.
4. **Local Database Truncation by Root/Admin:**
   - Hash chaining detects any sequential tampering or modification of SQLite audit records.
   - However, an attacker with full local file-system write access could delete the entire database file or rewrite the chain from a chosen point unless externally anchored to a remote append-only log.
