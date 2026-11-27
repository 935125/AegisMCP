# AegisMCP 2.0 — Security Boundaries (`docs/SECURITY_BOUNDARIES.md`)

## 1. Declared Security Perimeter

AegisMCP is a **gateway-mediated security runtime**. Clearly declaring what lies inside and outside its enforcement boundary is essential for honest security engineering.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted / Semi-Trusted Zone"]
        Agent["AI Agent / LLM Client"]
        ExtContent["External Data / Prompt Inputs"]
        Workers["3rd-Party MCP Workers"]
    end

    subgraph TrustBoundary["AegisMCP Enforcement Boundary"]
        Gateway["MCP Protocol Gateway"]
        Control["Policy + IFC + DLP + Approval"]
        Broker["Trusted Credential Broker"]
        Vault["DPAPI / Credential Vault"]
        Audit["Hash-Chained Audit Store"]
    end

    subgraph External["External Targets"]
        GitHub["GitHub API / Mock API"]
        HostOS["Host OS / Direct Network"]
    end

    Agent -- "Mediated MCP Calls" --> Gateway
    Gateway --> Control --> Broker --> GitHub
    Broker --> Vault
    Control --> Audit
    Control --> Workers
    Agent -. "OUT OF BOUNDARY: Direct Unmediated Shell / Network Calls" .-> HostOS
```

---

## 2. What AegisMCP Guarantees (Within Boundary)

1. **Complete Mediation of Gateway-Routed MCP Operations:**
   - Every MCP tool call routed through AegisMCP undergoes principal resolution, schema validation, capability authorization, provenance IFC checks, outbound DLP scanning, approval verification, and durable audit logging.
2. **Independent Broker Re-Verification:**
   - The Credential Broker does not trust caller assertions. It independently verifies policy authorization, approval validity, and DLP clearance immediately prior to retrieving credentials from the Vault.
3. **Credential Non-Exposure to Agents and Workers:**
   - Provider secrets managed in the AegisMCP Vault are never returned in MCP tool outputs, never injected into untrusted worker environment variables, never accepted on CLI command lines, and never written to audit logs.
4. **Provenance-Aware Cross-Tool Exfiltration Prevention:**
   - Gateway-managed data objects (`data_*`) carry immutable lineage in a DAG. Any transformation or combination inherits the highest parent classification (`max`). Unauthorized export of `confidential` or `restricted` objects to lower-classification sinks (`public`) is deterministically blocked prior to credential retrieval.
5. **Fail-Closed Enforcement Mode:**
   - When `Enforce` mode (`Mode C`) is configured, AegisMCP verifies the availability and security capabilities of the Linux container runtime before launching untrusted workers. On hosts lacking Docker/WSL (such as the current Windows 11 development audit baseline), AegisMCP refuses to activate `Enforce` mode with `ISOLATION_UNAVAILABLE` rather than silently degrading to unisolated execution.

---

## 3. Explicit Non-Guarantees & Out-of-Boundary Limitations

1. **No System-Wide Network or Kernel Interception:**
   - AegisMCP is not a Windows Filtering Platform (WFP) kernel driver, firewall, or system-wide HTTPS MITM proxy. If an AI coding assistant executes direct PowerShell commands (`curl`, `Invoke-WebRequest`) or talks directly to another MCP server not wrapped by AegisMCP, those operations bypass AegisMCP completely.
   - **Observe Mode (`Mode A`)** explicitly identifies that it observes only AegisMCP-routed traffic and does not block direct network access.
2. **Same-User Malicious Process Limitation on Windows:**
   - Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`) and Windows Credential Manager scope encryption to the logged-in Windows user account (`CURRENT_USER`).
   - While this protects credentials at rest on disk and against other OS users or sandboxed containers, a malicious native executable running unrestricted under the **same Windows user account** can invoke DPAPI decryption or read local user files.
   - Stronger isolation against same-user processes requires running the AegisMCP Broker Daemon under a dedicated restricted Windows Service identity (`NT SERVICE\AegisMCP`), supported by the split daemon-bridge architecture.
3. **Impossibility of Perfect LLM Internal Taint Tracking:**
   - Once raw plaintext of a confidential document is returned into an external LLM's context window, no external system can mathematically track how the LLM's neural weights transform those tokens into arbitrary natural language paraphrases.
   - AegisMCP mitigates this via two mechanisms:
     1. **Opaque Handle Passing:** Encouraging tools to pass `data_*` handles directly between read, transform, and publish tools without exposing raw content to the LLM.
     2. **Context Taint Elevation:** When raw confidential text is exposed to an authorization context, the entire context's high-water mark (`ContextTaintClassification`) is elevated, restricting subsequent external writes from that context unless explicitly approved by a human.
4. **Local SQLite Hash-Chain Scope:**
   - The SHA-256 hash chain in SQLite detects unauthorized modification, insertion, or deletion of individual audit records. However, an attacker with full write access to the host filesystem could delete the entire SQLite file or recompute the entire chain from genesis unless root hashes are anchored externally.
