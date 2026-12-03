# Threat model

Assessment: 3 December 2026. The primary adversary is an untrusted MCP caller or prompt-injected agent operating through supported mediated tools. Assets are provider credentials, managed classified content, authorization state, exact human decisions and durable execution evidence.

Trusted components are the installed executable and its Go adapters, reviewed policy and registration files, authenticated human management, Windows account, OS, and local storage administration. An attacker with equivalent-user filesystem/process authority, administrator access, or replacement of the executable and all state can cross this deployment boundary. DPAPI and Job Objects do not exclude that attacker.

| Threat | Enforced control / material limitation |
| --- | --- |
| Caller-forged identity or workspace | Daemon-owned authorization context; matching principal/context/workspace at monitor, worker and broker boundaries |
| Unauthorized tool/resource | Default-deny capability checks; final executor admission; no permissions added for demonstrations |
| Classification downgrade / cross-tool disclosure | Immutable managed handles, parent joins, ownership, trusted transforms and conservative context taint; no automatic declassification |
| Credential misuse | Exact provider, tool, origin, resource, scope, workspace, context, expiry and version authority; no MCP credential retrieval tool |
| Approval substitution/replay | Canonical request/lineage/version binding; independent human management; atomic consumption plus durable broker reservation |
| SSRF / rebinding / redirect | Strict canonical HTTPS parser, special-use address policy, all-answer validation, numeric pinning, hostname/certificate validation and redirect rejection |
| DLP representation evasion | Bounded raw/JSON/URL/Base64 inspection and complete registered secrets reconstructed across JSON values; partial/cross-request fragments remain a limitation |
| Hostile approved worker | Schema checks, minimal environment, bounded output and cancellation; process supervision is not OS isolation |
| Resource exhaustion | Frame/argument/value/result limits, bounded admission, approval byte/count budgets, bounded object/content storage and graph retention; overload may deny legitimate work |
| Cross-origin browser | Separate Bearer roles, origin checks, no credentialed CORS, no stored browser management token and restrictive response headers |
| Audit suppression / uncertain external write | Checked durable intent/reservation before dispatch; fail closed on pre-dispatch storage failure; indeterminate post-dispatch outcome and no automatic non-idempotent retry |
| Local state replacement | Local hash/DPAPI binding detects supported corruption cases; replacing all state/checkpoints under equivalent-user authority is outside the claimed integrity boundary |

The actual reference-monitor, broker and worker call graph is described in [ARCHITECTURE.md](ARCHITECTURE.md). [The engineering report](V7_ENGINEERING_REPORT.md) separates tested properties from unverified deployment assumptions. SDK interoperability does not establish actual Antigravity execution, and a bounded abstract model is not verification of the whole program.


## V7.2 update

AgentVault does not expand the OS threat boundary. Existing insecure credential files are refused, legacy incomplete retrieval APIs deny, and local revocation does not revoke a provider token. Remaining authority/session limitations are listed in [AGENTVAULT.md](AGENTVAULT.md).
