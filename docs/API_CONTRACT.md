# ZEROShield AI — REST API Contract (`/api/v1`) (`API_CONTRACT.md`)

**Status:** Phase 00 — Approved Baseline (Finalized)  
**Base Path:** `/api/v1`  
**Validation:** Strict Zod schemas on all path params, query params, request bodies, and response envelopes.

---

## 1. Global API Conventions

### 1.1 Authentication, Personal Workspace Provisioning & Workspace Resolution
- All endpoints except `GET /api/v1/health` require `Authorization: Bearer <Firebase_ID_Token>`.
- On a user's first authenticated request (`GET /api/v1/me` or any authenticated route), the server atomically upserts the `users` record and provisions a personal workspace (`is_personal = true`, role `'owner'`) if they have no existing memberships.
- **External Workspace Identifiers (`workspaceRef` / `workspaceSlug`):** Internal `tenant_id` UUIDs are **never** exposed in API paths, headers, or responses. Clients select a workspace using the `X-Workspace-Ref: <workspaceRef_or_slug>` header (optional; defaults to the user's personal workspace) or via `/api/v1/workspaces/:workspaceRef/...`. If supplied and the user lacks membership, return `403 FORBIDDEN` (without revealing whether the workspace exists).
- **Public / Error Non-Disclosure Rule:** Unauthenticated endpoints and error responses NEVER expose internal filesystem paths, stack traces, secrets, database details, or internal tenant identifiers.

### 1.2 Standard Error Envelope

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request payload failed schema validation.",
    "requestId": "9f8c2a1b-4d7e-4b3a-8c21-1a2b3c4d5e6f",
    "details": [
      { "path": "name", "message": "String must contain at least 2 characters" }
    ]
  }
}
```

### 1.3 Rate Limits (Per-Tenant / Per-IP)
- Standard Reads (`GET`): 120 req/min
- Scan Triggers & Archive Uploads (`POST /scans`): 10 req/min
- AI Debate Re-runs / Export Generations: 20 req/min

---

## 2. Endpoint Specifications

### 2.1 System, Session & Workspaces

| Method | Path | Auth | Role | Purpose |
|---|---|---|---|---|
| `GET` | `/api/v1/health` | Public | - | Liveness check (`{ status: "ok", version: "1.0.0" }`). No DB/tenant/path metadata exposed. |
| `GET` | `/api/v1/me` | Required | Any | Syncs Firebase user, auto-provisions personal workspace if needed, returns user profile & workspaces (`workspaceRef`, `slug`, `displayName`, `role`, `isPersonal`). |
| `GET` | `/api/v1/workspaces` | Required | Any | Lists workspaces the authenticated user belongs to. |
| `POST` | `/api/v1/workspaces` | Required | Any | Creates a new organization workspace (`displayName`, optional `slug`); caller becomes `owner`. |
| `GET` | `/api/v1/workspaces/:workspaceRef/members` | Required | `viewer`+ | Lists workspace members (`memberRef`, `displayName`, `email`, `role`, `joinedAt`). |
| `PATCH` | `/api/v1/workspaces/:workspaceRef/members/:memberRef` | Required | `owner`\|`admin` | Updates member role (`admin`, `analyst`, `viewer`; only `owner` may promote/transfer `owner`; last `owner` protected). |
| `DELETE` | `/api/v1/workspaces/:workspaceRef/members/:memberRef` | Required | `owner`\|`admin` | Removes member (cannot remove last `owner`; `admin` cannot remove `owner`). |
| `POST` | `/api/v1/workspaces/:workspaceRef/invitations` | Required | `owner`\|`admin` | Issues single-use, time-limited invitation (`email`, `role`), returning one-time invite token + expiry; stores only SHA-256 `tokenHash`. |
| `GET` | `/api/v1/workspaces/:workspaceRef/invitations` | Required | `owner`\|`admin` | Lists pending/revoked/accepted invitations (without token or hash). |
| `DELETE` | `/api/v1/workspaces/:workspaceRef/invitations/:invitationId` | Required | `owner`\|`admin` | Revokes a pending invitation. |
| `POST` | `/api/v1/invitations/accept` | Required | Any | Atomically validates token hash, expiry, email match (verified Firebase email), and provisions membership. |
| `GET` | `/api/v1/workspaces/:workspaceRef/audit-logs` | Required | `owner`\|`admin` | Returns paginated immutable audit log entries for workspace security events. |

---

### 2.2 Projects (Archive-Only MVP; External Probe Targets Deferred)

#### `POST /api/v1/projects`
- **Role:** `owner` | `admin` | `analyst`
- **Request Body (Zod `.strict()`):**
  ```json
  {
    "name": "payments-gateway",
    "description": "Core checkout API",
    "repositoryUrl": "https://github.com/org/payments-gateway",
    "defaultBranch": "main"
  }
  ```
- **Response (`201 Created`):** `{ "project": { "id": "uuid", "workspaceRef": "ws_...", "name": "...", "defaultBranch": "main", "createdAt": "ISO8601" } }`

#### `GET /api/v1/projects`
- **Role:** Any (`viewer`+)
- **Query:** `?limit=20&cursor=<uuid>`
- **Response (`200 OK`):** `{ "items": [...], "nextCursor": "uuid|null" }`

#### `GET /api/v1/projects/:projectId` / `DELETE /api/v1/projects/:projectId`
- **Role:** `GET` Any | `DELETE` `owner` | `admin`
- **Responses:** `200 OK` / `204 No Content` / `404 NOT_FOUND` (if missing or owned by another workspace).

---

### 2.3 Security Scans & 24-Module Telemetry

#### `POST /api/v1/projects/:projectId/scans`
- **Role:** `owner` | `admin` | `analyst`
- **Content-Type:** `multipart/form-data`
  - `archive`: `.zip` or `.tar.gz` binary stream (max 50 MB)
  - `config`: JSON string validated by `ScanConfigSchema`:
    ```json
    {
      "enableAiDebate": true,
      "enableQaEngine": true,
      "enableImprovementPlan": true
    }
    ```
- **Response (`202 Accepted`):**
  ```json
  {
    "scan": {
      "id": "uuid",
      "projectId": "uuid",
      "status": "queued",
      "createdAt": "ISO8601"
    }
  }
  ```

#### `GET /api/v1/projects/:projectId/scans`
- **Role:** Any (`viewer`+)
- **Response (`200 OK`):** Paginated list of scans with `securityScore`, `securityGrade`, `findingsSummary`, `deltaSummary`.

#### `GET /api/v1/scans/:scanId`
- **Role:** Any (`viewer`+)
- **Response (`200 OK`):** Full scan status, `engineRuns` (`E01`..`E06`), and all 24 `moduleRuns` (`M01`..`M24`) with status, duration, and safe warnings.

#### `POST /api/v1/scans/:scanId/cancel`
- **Role:** `owner` | `admin` | `analyst`
- **Purpose:** Triggers `AbortController` on active scan and guarantees M23 sandbox purge.
- **Response (`200 OK`):** `{ "scanId": "uuid", "status": "cancelled" }`

---

### 2.4 Findings, Evidence & Triage (Engine 02)

#### `GET /api/v1/scans/:scanId/findings`
- **Role:** Any (`viewer`+)
- **Query:** `?severity=critical,high&category=sast&triageStatus=open&limit=50&cursor=<uuid>`
- **Response (`200 OK`):**
  ```json
  {
    "items": [
      {
        "id": "uuid",
        "sourceModuleId": "M07",
        "contributingModules": ["M07", "M09"],
        "category": "sast",
        "ruleId": "TS-SQLI-TEMPLATE-001",
        "title": "Unsanitized template interpolation in SQL query",
        "cweId": "CWE-89",
        "owaspCategory": "A03:2021-Injection",
        "severity": "critical",
        "confidenceScore": 0.92,
        "confidenceTier": "high",
        "cvssVersion": "3.1",
        "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvssBaseScore": 9.8,
        "relativeFilePath": "src/repositories/order-repo.ts",
        "startLine": 42,
        "endLine": 44,
        "triageStatus": "open",
        "historyStatus": "new",
        "evidence": [
          {
            "relativeFilePath": "src/repositories/order-repo.ts",
            "startLine": 40,
            "endLine": 46,
            "redactedSnippet": "const res = await pool.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`);",
            "snippetSha256": "..."
          }
        ]
      }
    ],
    "nextCursor": null
  }
  ```

#### `PATCH /api/v1/scans/:scanId/findings/:findingId`
- **Role:** `owner` | `admin` | `analyst`
- **Request Body:** `{ "triageStatus": "acknowledged" | "false_positive" | "mitigated" | "open", "note": "optional reason" }`
- **Response (`200 OK`):** Updated finding record + audit log entry created.

---

### 2.5 Engine 01, 03, 04, 05 & 06 Outputs

| Method | Path | Auth/Role | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/scans/:scanId/intelligence` | `viewer`+ | Returns Engine 01 `CodeIntelligenceArtifact` (symbol stats, entry points, dependency graph, hotspots). |
| `GET` | `/api/v1/scans/:scanId/debates` | `viewer`+ | Returns Engine 03 `DebateSession[]` (Prosecutor, Defender, Judge verdicts & confidence deltas). |
| `GET` | `/api/v1/scans/:scanId/qa` | `viewer`+ | Returns Engine 04 `QaPerformanceReport` (test inventory, static perf/ReDoS issues, recommended test cases). |
| `GET` | `/api/v1/scans/:scanId/report` | `viewer`+ | Returns Engine 05 `SoftwareIntelligenceReport` (`?format=json\|markdown\|sarif`). |
| `GET` | `/api/v1/scans/:scanId/improvements` | `viewer`+ | Returns Engine 06 `ImprovementPlan` (prioritized actions + read-only advisory diff proposals). |

---

## 3. Contract Safety Checklist
- Every `:projectId`, `:scanId`, `:findingId`, `:invitationId` parameter is validated as `z.string().uuid()`. `:workspaceRef` and `:memberRef` are validated against strict slug/opaque-ref regexes.
- Internal database `tenant_id` UUIDs are **never** exposed in any response or error payload.
- Unauthenticated responses and error payloads strip all host OS paths, stack traces, database details, and raw credentials.
- All file exports (`markdown`, `sarif`) return `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` to prevent browser inline HTML execution.
