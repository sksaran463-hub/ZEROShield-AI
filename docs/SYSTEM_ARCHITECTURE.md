# ZEROShield AI — System Architecture (`SYSTEM_ARCHITECTURE.md`)

**Status:** Phase 00 — Approved Baseline (Finalized)  
**Target Stack:** React + TypeScript (SPA) | Node.js + TypeScript (Express REST `/api/v1`) | PostgreSQL (Drizzle ORM + Versioned SQL Migrations) | Firebase Authentication | Zod | Vitest | Google Gemini API (`@google/genai`, server-side only)

---

## 1. Executive Summary & Architectural Principles

ZEROShield AI is a multi-tenant, production-oriented AI-powered Software Intelligence and Cybersecurity Platform built from first principles around deterministic static analysis, adversarial multi-model AI verification, and strict non-execution guarantees.

### Non-Negotiable Architectural Invariants

1. **Zero Execution of Customer Code:** Uploaded archives (`.zip`, `.tar.gz` only in MVP; Git URL ingestion deferred), source files, lockfiles, and IaC manifests are **never** executed, imported (`require`/`import`), compiled, transpiled into runnable artifacts, or installed (`npm install`, `pip install`). All static analysis operates strictly on raw bytes, bounded text streams, AST/CST representations, and parsed structured configuration formats (JSON/YAML/TOML/HCL).
2. **Untrusted Input Boundary:** All customer uploads, archive contents, HTTP headers, and Gemini AI outputs are treated as untrusted until validated by Zod schemas and deterministic verifiers.
3. **Read-Only Source Posture:** ZEROShield AI never mutates customer repositories or uploaded source code. Engine 06 generates advisory patch proposals and unified diffs stored as database artifacts for human review only.
4. **Evidence-Backed Findings Only:** Every security finding, architecture claim, and AI judge verdict must carry deterministic evidence (relative file path, line/column span, rule ID, and redacted snippet digest/preview). Hardcoded mock scan outputs are strictly prohibited.
5. **Tenant Isolation from Day One:** Every tenant-owned resource carries an internal `tenant_id` UUID derived exclusively from verified Firebase Authentication credentials and server-side membership records—never from untrusted request payloads—enforced in both the Node.js service layer (`TenantContext`) and PostgreSQL Row-Level Security (RLS). Externally, APIs expose only opaque `workspaceRef` / `workspaceSlug` identifiers, never internal `tenant_id` UUIDs.
6. **Zero Secret & Internal Detail Leakage:** API keys (Gemini, Firebase Admin, PostgreSQL credentials) live strictly in server-side secret management (`process.env` / Cloud Secret Manager). Public and error responses strip stack traces, absolute filesystem paths, secrets, and internal tenant identifiers.
7. **Bounded Operations:** Every ingestion, parser, scanner module, workspace extraction, and Gemini model invocation enforces strict size, depth, concurrency, and timeout limits.

---

## 2. High-Level System Topology

```text
+-----------------------------------------------------------------------------------+
|                                  CLIENT TIER                                      |
|  React 19 + TypeScript SPA (Vite)                                                 |
|  - Firebase Auth Web SDK (ID Token issuance & refresh)                            |
|  - Zod client-side form/response contract validation                              |
|  - Scan Console, Findings Explorer, Debate Viewer, Intelligence & Roadmap Views   |
+-----------------------------------------+-----------------------------------------+
                                          | HTTPS / JSON (Bearer <Firebase_ID_Token>)
                                          v
+-----------------------------------------------------------------------------------+
|                              API GATEWAY & EDGE LAYER                             |
|  Node.js + Express + TypeScript (/api/v1/*)                                       |
|  - Security Headers (Helmet-equivalent CSP, HSTS, X-Content-Type-Options)         |
|  - Rate Limiter (per-IP & per-Tenant token bucket)                                |
|  - Request ID & Structured Redacting Logger                                       |
|  - Firebase Auth Middleware -> Tenant Resolution Middleware -> RBAC Guard         |
|  - Zod Request/Response Validation Middleware                                     |
+-------------------+---------------------------------------------+-----------------+
                    |                                             |
                    v                                             v
+---------------------------------------+     +-------------------------------------+
|        APPLICATION / JOB LAYER        |     |         SERVER-SIDE AI LAYER        |
|  DI Container (Typed Ports/Adapters)  |     |  Gemini Gateway (@google/genai)     |
|  - Project & Scan Service             |     |  - Prompt-Injection Sanitization    |
|  - Async Scan Job Coordinator         |     |  - Strict JSON Schema Output + Zod  |
|  - 6 Independent Analysis Engines:    |     |  - Token, Cost & Latency Budgets    |
|    [E01] Code Intelligence            |     |  - Zero Secret Pass-Through         |
|    [E02] Full Code Security (24 mods) |     +-------------------------------------+
|    [E03] 3-Model AI Debate & Judge    |
|    [E04] QA & Performance Testing     |
|    [E05] Software Intel & Reporting   |
|    [E06] Improvement Intelligence     |
+-------------------+-------------------+
                    |
        +-----------+-----------+
        |                       |
        v                       v
+-----------------------+   +-------------------------------------------------------+
|   ISOLATED SANDBOX    |   |                   DATA & AUTH TIER                    |
|   WORKSPACE STORE     |   |  PostgreSQL (Primary Store + Row-Level Security)      |
|  - Ephemeral per-scan |   |  - tenants, users, tenant_memberships                 |
|    read-only dirs     |   |  - projects, project_snapshots                        |
|  - Zip-slip & bomb    |   |  - scans, engine_runs, module_runs                    |
|    neutralized        |   |  - findings, finding_evidence, debate_sessions        |
|  - Auto-purged via    |   |  - qa_runs, intelligence_reports, improvement_plans   |
|    TTL & finally hook |   |  - audit_logs                                         |
+-----------------------+   +-------------------------------------------------------+
                            |  Firebase Authentication (Identity Provider)          |
                            +-------------------------------------------------------+
```

---

## 3. Core Subsystems & Responsibilities

### 3.1 Presentation Tier (React + TypeScript)
- **Authentication Flow:** Uses Firebase Auth client SDK to obtain short-lived JWT ID tokens (`Authorization: Bearer <token>`). Never stores raw secrets or service-account credentials.
- **Typed API Client:** Consumes `/api/v1/*` endpoints validated against shared Zod contracts (`src/shared/contracts/*`).
- **Views:**
  1. **Workspaces, Invitations & Projects:** Auto-provisions a personal workspace on first Firebase sign-in; supports workspace creation, member invitations, role management (`owner`, `admin`, `analyst`, `viewer`), project management, and `.zip` / `.tar.gz` archive uploads (Git URL ingestion deferred).
  2. **Security Scan Center (Engine 02):** Live scan pipeline status across the 24 modules, severity distribution, CVSS v3.1 scores, Security Score breakdown, and evidence inspector (showing redacted snippets only).
  3. **AI Debate & Judge Console (Engine 03):** Displays structured three-invocation Gemini Prosecutor, Defender, and Judge deliberations with confidence adjustments and evidence citations.
  4. **Code Intelligence & QA Views (Engines 01 & 04):** Dependency/architecture graph, complexity hotspots, and static QA/performance risk findings (external URL probing deferred).
  5. **Executive Reports & Improvement Roadmap (Engines 05 & 06):** Exportable JSON/Markdown/SARIF reports and human-reviewable remediation patch advisories.

### 3.2 Backend API & Orchestration Layer (Node.js + Express + TypeScript)
- **Single Process / Worker-Ready Architecture:** Built around a clean Dependency Injection (DI) container (`AppContainer`). In Phase 01–02, Express (`server.ts`) serves both the REST `/api/v1` API and dispatches asynchronous scan jobs to an in-process bounded worker queue backed by PostgreSQL job state (`scans` / `engine_runs`). Because all engine boundaries use typed interfaces (`IJobQueue`, `ISandboxStorage`, `IRepository`), the queue can be extracted to a dedicated worker service (e.g., Cloud Tasks / BullMQ) without refactoring engine logic.
- **Middleware Pipeline (Strict Order):**
  1. `correlationIdMiddleware` — Assigns UUIDv4 `X-Request-Id`.
  2. `securityHeadersMiddleware` — Enforces CSP, `noSniff`, `DENY` framing, disables `X-Powered-By`.
  3. `rateLimitMiddleware` — Bounds auth/invitation, upload, scan trigger, and AI debate endpoints.
  4. `firebaseAuthMiddleware` — Verifies Firebase ID token signature, `aud`, `iss`, `exp`, and `revocation` status via `firebase-admin`. Synchronizes `users` record and atomically auto-provisions a personal workspace on first sign-in.
  5. `tenantContextMiddleware` — Resolves `TenantContext { internalTenantId, workspaceSlug, workspaceRef, userId, role }` from PostgreSQL `tenant_memberships` using optional `X-Workspace-Ref` header or route `:workspaceRef` parameter (never internal `tenant_id` UUIDs); rejects unverified membership with `403`.
  6. `zodValidationMiddleware` — Validates `params`, `query`, and `body` using strict `.strict()` Zod schemas.
  7. `errorSanitizerMiddleware` — Maps domain errors to `{ error: { code, message, requestId } }` responses; strips stack traces, SQL errors, internal tenant UUIDs, and filesystem paths.

### 3.3 Persistence Tier (PostgreSQL + Drizzle ORM + RLS)
- **Single Source of Truth:** Managed via Drizzle ORM (`drizzle-orm/node-postgres`) with versioned SQL migrations (`drizzle-kit` + explicit RLS migration SQL).
- **Transaction-Scoped Tenant Context & Connection-Pool Safety:**
  - Because `pg.Pool` reuses physical connections across requests and tenants, session-level `SET app.current_tenant_id` is **prohibited** (a thrown query or missing reset would leak tenant state to the next pooled borrower).
  - Every tenant-scoped database operation executes inside `withTenantTransaction(tenantId, fn)`, which checks out a pooled client, starts a transaction (`BEGIN`), executes `SELECT set_config('app.current_tenant_id', $1, true)` (`is_local = true`, scoped strictly to the current transaction), runs all Drizzle queries on the transaction handle `tx`, and commits or rolls back before releasing the connection to `pg.Pool`.
  - All tenant-owned tables enable `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` using a non-`BYPASSRLS` application role (`SQL_USER`).

### 3.4 AI Services Tier (Server-Side Gemini Gateway)
- Uses `@google/genai` strictly inside `src/server/ai/gemini-gateway.ts`.
- Engine 03 uses three independent, stateless server-side Gemini invocations (Prosecutor, Defender, Judge); external third-party model adapters are deferred.
- Enforces:
  - Per-call `AbortController` timeouts (e.g., 30s–45s).
  - Token ceiling per prompt and per scan budget.
  - Content delimiting & untrusted-data framing (`<untrusted_code_snippet>` tags + system instruction hardening against prompt injection embedded in comments/strings).
  - Structured JSON output (`responseSchema`) followed by server-side Zod validation and deterministic evidence cross-checking before any AI claim is persisted.

### 3.5 Ephemeral Workspace Manager (Engine 02 Module 23)
- Manages isolated, temporary, non-executable extraction directories under a dedicated OS temp root (`/tmp/zeroshield-sandboxes/<tenant_hash>/<scan_id>` — never exposed in API responses).
- **Sandbox Isolation Clarification:** Setting POSIX file permissions (`0o444`/`0o555`) protects against accidental writes by helpers, **but file permissions alone do NOT constitute sandbox isolation** when code runs under the same OS UID. True isolation is enforced by: (1) strict non-execution (customer code is never executed, imported, compiled, or installed), (2) canonical `fs.realpathSync` + `path.sep` containment and `lstat` symlink/device rejection, (3) strict size/count/ratio quotas before disk write, (4) immediate deterministic purge in `finally` + 15-minute orphan-TTL reaper, and (5) container/worker deployment boundaries (non-root UID, dropped Linux capabilities, read-only rootfs except `/tmp/zeroshield-sandboxes`, and no secret env vars in future extracted scanner workers).

---

## 4. End-to-End Request & Scan Data Flow

```text
User (React)
  | 1. POST /api/v1/projects/:projectId/scans (multipart zip or snapshot ref + Bearer Token)
  v
Express API Gateway
  | 2. Verify Firebase JWT -> Resolve TenantContext -> Check RBAC (owner/admin/analyst)
  | 3. Validate upload headers/size -> Create `scans` row (status: 'queued') -> 202 Accepted
  v
Scan Job Coordinator (Async)
  | 4. Engine 02 Module 24 (Scan Orchestrator) initializes Module 23 (Sandbox Manager)
  | 5. Module 01 (Project Ingestion) + Module 02 (File Security) unpack & sanitize tree
  | 6. Modules 03-05 detect languages, frameworks, and project topology
  | 7. Engine 01 runs in parallel/sequence on sanitized AST/FileIndex for code intelligence
  | 8. Engine 02 Modules 06-13 execute static security analyzers -> raw candidates
  | 9. Engine 02 Modules 14-20 collect evidence, score confidence, validate, deduplicate,
  |    assign severity/CVSS, and compute Security Score
  |10. Engine 03 (optional/configured) runs 3-Model AI Debate & Judge on top findings
  |11. Engine 04 runs static QA/performance analysis (+ authorized external probe if opted-in)
  |12. Engine 05 synthesizes executive/technical reports; Engine 06 proposes read-only fixes
  |13. Module 21 & 22 persist final report & immutable scan history; Module 23 purges sandbox
  v
User polls / fetches GET /api/v1/scans/:scanId and GET /api/v1/scans/:scanId/findings
```

---

## 5. Dependency Injection & Module Boundaries

All engines and Engine 02 modules are instantiated via typed factories inside `src/server/container.ts`:
- **Ports (Interfaces):** `ITenantRepository`, `IScanRepository`, `IFindingRepository`, `ISandboxManager`, `IGeminiClient`, `IHttpProbeClient`, `IAdvisoryFeedProvider`, `IClock`, `ILogger`.
- **Benefits:**
  - Deterministic unit testing using in-memory/fake adapters without network or database calls.
  - Strict separation between domain logic (pure TypeScript) and infrastructure (PostgreSQL, filesystem sandbox, Gemini SDK, Firebase Admin).
  - Zero circular dependencies: Engines communicate exclusively via typed DTOs defined in `src/shared/contracts/` and `src/server/engines/contracts/`.

---

## 6. Operational Limits & Timeouts (Baseline Defaults)

| Resource / Operation | Default Limit | Enforcement Layer |
|---|---|---|
| Compressed Archive Upload | 50 MB max | Express / Multer streaming limit |
| Uncompressed Workspace Size | 200 MB max (max 10:1 expansion ratio) | Engine 02 Mod 01 & Mod 23 |
| Total Files per Scan | 10,000 files max | Engine 02 Mod 01 & Mod 02 |
| Single File Parsed Size | 2 MB max (larger files skipped & logged) | Engine 02 Mod 02 |
| Per-Module Execution Timeout | 30 seconds (60s for AST SAST) | Engine 02 Mod 24 |
| Total Scan Wall-Clock Budget | 5 minutes | Scan Job Coordinator |
| Gemini API Call Timeout | 45 seconds, max 2 retries (backoff) | Server-Side Gemini Gateway |
| AI Debate Findings Cap per Scan | Top 20 high/critical/ambiguous findings | Engine 03 Coordinator |
| External Staging Probe Timeout | Deferred post-MVP | Engine 04 (deferred) |
| Sandbox Workspace Retention | Immediate purge on completion; 15m TTL reaper | Engine 02 Mod 23 |
