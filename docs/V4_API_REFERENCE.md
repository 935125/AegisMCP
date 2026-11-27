# AegisMCP 4.0 — Management API Reference (`docs/V4_API_REFERENCE.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  
**Base URL:** `http://127.0.0.1:8787`  
**Authentication:** `Authorization: Bearer <token>` (derived from `~/.aegismcp/mgmt.token`)

---

## Endpoints

### 1. Health & Status
- **`GET /api/v1/health`**
  - **Auth:** None (Loopback health check)
  - **Response:**
    ```json
    {
      "status": "ok",
      "version": "4.0.0",
      "mode": "broker",
      "active_sessions": 2,
      "uptime_seconds": 184
    }
    ```

- **`GET /api/v1/status`**
  - **Auth:** Bearer Token
  - **Response:** Complete runtime status, policy version, and isolation state.

### 2. Telemetry & Live Events
- **`GET /api/v1/events`**
  - **Auth:** Bearer Token
  - **Query Params:** `limit=100`, `offset=0`, `event_type=TOOL_CALL`, `principal=developer`
  - **Response:** List of redacted audit records with hash-chain verification tags.

- **`GET /api/v1/events/stream`**
  - **Auth:** Bearer Token
  - **Protocol:** Server-Sent Events (SSE)
  - **Response:** Real-time push stream of sanitized security events.

### 3. Human Approval Management
- **`GET /api/v1/approvals`**
  - **Auth:** Bearer Token
  - **Response:** List of pending, approved, denied, and expired approval challenges.

- **`POST /api/v1/approvals/{id}/approve`**
  - **Auth:** Bearer Token
  - **Response:** `{"status":"approved","challenge_id":"apr_..."}`

- **`POST /api/v1/approvals/{id}/deny`**
  - **Auth:** Bearer Token
  - **Body:** `{"reason":"Unapproved destination"}`
  - **Response:** `{"status":"denied","challenge_id":"apr_..."}`

### 4. Policy Replay Simulation
- **`POST /api/v1/replay`**
  - **Auth:** Bearer Token
  - **Body:** Proposed YAML policy string
  - **Response:** Side-effect-free replay report detailing decision deltas across historical events.

### 5. Credential Metadata
- **`GET /api/v1/vault/metadata`**
  - **Auth:** Bearer Token
  - **Response:** Array of credential aliases, providers, scopes, and rotation statuses (never secret values).
