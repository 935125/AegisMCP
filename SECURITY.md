# Security Policy

## Reporting a Vulnerability

Please report vulnerabilities privately to the maintainer before public disclosure.

Do NOT open a public GitHub issue for security vulnerabilities.

## Scope

AegisMCP's declared security perimeter is documented in `docs/SECURITY_BOUNDARIES.md`.

## Known Limitations

- AegisMCP mediates only operations routed through its MCP gateway.
- Same-Windows-user native processes share DPAPI scope.
- Enforce mode (Mode C) requires Docker + Linux container support.
- LLM internal paraphrase tracking uses opaque handles and context taint, not perfect neural-layer taint.
- Local SQLite hash chains detect partial tampering but not full database replacement.
