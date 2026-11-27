# AegisMCP 4.0 — Fine-Grained Capability Security Model (`docs/V4_CAPABILITY_MODEL.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Capability Specification & Schema

AegisMCP 4.0 capabilities define fine-grained least-privilege authorizations:

```yaml
capabilities:
  - id: github-issue-writer
    principal: developer
    provider: github
    actions:
      - issue.create
      - issue.comment
    resources:
      - "repos/aegismcp/*"
    http_methods:
      - POST
      - PATCH
    url_paths:
      - "/api/v1/repos/aegismcp/*/issues"
    credential_scope: "aegis_vault_github"
    workspace: "d:/AegisMCP"
    single_use: false
    max_execution_count: 50
    requests_per_minute: 60
    requires_approval: true
    valid_from: "2026-11-01T00:00:00Z"
    valid_until: "2027-01-01T00:00:00Z"
```

---

## 2. Fine-Grained Enforcement Dimensions

1. **HTTP Method & Path Constraints:**
   - Network tools and HTTP gateways enforce that the outbound HTTP method matches `http_methods` (case-insensitive).
   - The destination URL path is validated against normalized glob patterns in `url_paths`.

2. **Single-Use & Execution Quotas:**
   - `single_use: true`: Capability is consumed on its first execution; subsequent invocations fail closed with `CAPABILITY_EXHAUSTED`.
   - `max_execution_count`: Bounded total invocations per capability grant lifecycle.

3. **Revocation State:**
   - Capabilities can be dynamically revoked via `RevokeCapability(id, reason)`.
   - Revoked capabilities immediately fail closed with `CAPABILITY_REVOKED`.

4. **Explicit Deny Precedence:**
   - Explicit deny rules (`explicit_denies`) take unconditional precedence over any capability grant.

5. **Default Deny:**
   - Any request not explicitly covered by an active, unexpired, unrevoked capability grant evaluates to `DEFAULT_DENY`.
