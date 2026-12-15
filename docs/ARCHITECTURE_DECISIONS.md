# ZEROShield AI — Architecture Decision Records (`ARCHITECTURE_DECISIONS.md`)

**Status:** Phase 00 — Approved Baseline (Finalized)

---

### ADR-001: Express Monolith with DI Container & Worker-Extractable Scan Queue
- **Context:** The platform runs inside Node.js + TypeScript serving a React SPA and `/api/v1` REST API, while executing multi-engine static analysis pipelines asynchronously.
- **Decision:** Run Express (`server.ts`) as the HTTP + async job coordinator backed by PostgreSQL state and a strict DI container (`AppContainer`) using port interfaces (`IJobQueue`, `ISandboxManager`).
- **Consequences:** Enables clean single-service deployment in Phase 01–06 while preserving clean extraction of scan workers to an independent background worker/queue (e.g., Cloud Run Jobs / BullMQ) in scale-out deployments without touching engine code.

### ADR-002: Drizzle ORM, Versioned SQL Migrations & Transaction-Scoped PostgreSQL RLS
- **Context:** Multi-tenant cybersecurity data requires airtight tenant isolation across a pooled `pg.Pool` backend, while preserving TypeScript schema-to-query type safety.
- **Decision:** Standardize on **Drizzle ORM** (`drizzle-orm/node-postgres`) with `pg.Pool` Object Method configuration (`SQL_HOST`, `SQL_USER`, `SQL_PASSWORD`, `SQL_DB_NAME`) and versioned SQL migrations (`drizzle-kit` + custom RLS SQL). Enforce `FORCE ROW LEVEL SECURITY` using transaction-local `SELECT set_config('app.current_tenant_id', $1, true)` inside `withTenantTransaction(tenantId, fn)`. Session-level `SET` is banned to prevent connection-pool tenant poisoning. Externally expose only opaque `workspaceRef`/`slug`, never internal `tenants.id` UUIDs.
- **Consequences:** Even if a query omits a `WHERE tenant_id = ...` predicate, PostgreSQL fails closed.

### ADR-003: Absolute Non-Execution Policy & Static-Only Engine 04 MVP
- **Context:** Mandatory rule: *"Never execute, import, compile or install uploaded customer code."*
- **Decision:** Engine 04 MVP operates exclusively via static QA/test-inventory and static performance/ReDoS/N+1 analysis over the AST/project map. External URL black-box probing is deferred post-MVP, and M01 MVP ingestion supports `.zip`/`.tar.gz` archives only (Git URL ingestion deferred).
- **Consequences:** Eliminates RCE and SSRF surfaces in MVP while preserving clean static QA & performance intelligence.

### ADR-004: Engine 03 "Three-Model AI Debate & Judge" via Three Independent Server-Side Gemini Invocations
- **Context:** Platform AI integration standardizes on the Gemini API (`@google/genai`) through server-side services.
- **Decision:** Implement Engine 03 using three independent, stateless server-side Gemini invocations per debated finding—**Prosecutor**, **Defender**, and **Judge**—each with isolated system prompts, no shared mutable chat history, strict JSON schemas, and deterministic evidence anchoring. External third-party model adapters are deferred.
- **Consequences:** Preserves true adversarial deliberation inside the server-side Gemini architecture without requiring external non-Gemini API keys.

### ADR-005: Ephemeral Workspace Confinement (`M23`) — Beyond File Permissions
- **Context:** File permissions (`0o444`/`0o555`) alone do **not** constitute sandbox isolation when code runs under the same OS UID.
- **Decision:** `M23 Sandbox Manager` provides bounded, path-confined ephemeral workspaces (`/tmp/zeroshield-sandboxes/<tenantHash>/<scanId>`) enforced by: (1) strict zero execution of customer code, (2) canonical `fs.realpathSync` + `path.sep` boundary checks and `lstat` symlink rejection, (3) byte/file/ratio quotas, (4) immediate `finally` purge + 15-minute TTL reaper, and (5) unprivileged container/worker deployment boundaries.
- **Consequences:** Fast random-access static parsing with zero persistent customer source code at rest and honest defense-in-depth guarantees.

### ADR-006: Shared Zod Contracts (`src/shared/contracts`) Across Client, API & Engines
- **Context:** Prevent drift between React UI types, Express `/api/v1` validation, and Engine outputs.
- **Decision:** Define canonical Zod schemas once in `src/shared/contracts/` and derive TypeScript types via `z.infer<typeof ...>`.
- **Consequences:** Single source of truth for validation, type safety, and error messages.

### ADR-007: Firebase Auth JWT, Personal Workspace Auto-Provisioning & Invitation Security
- **Context:** Users authenticate via Firebase Auth, while workspaces, invitations, and RBAC live in PostgreSQL.
- **Decision:** Verify Firebase ID tokens via `firebase-admin`, upsert `users`, and atomically auto-provision a personal workspace (`is_personal = true`, `owner`) on first sign-in. Support organization workspace creation, role management (`owner`, `admin`, `analyst`, `viewer`), and SHA-256-hashed single-use time-limited invitations bound to verified Firebase email. Record all workspace, invitation, role, project, scan, and triage mutations in `audit_logs`.
- **Consequences:** Seamless first-login UX with enterprise-grade multi-tenant governance and auditability.

### ADR-008: Two-Pass Secret Redaction & Evidence Hashing
- **Context:** A security scanner must never become a secondary secret-leak vector.
- **Decision:** `M06 Secret Detection` redacts secret values immediately upon match, and `M14 Evidence Collector` runs a second-pass secret scrubber across *all* snippet windows before persistence, AI handoff, or export. Deduplication uses `SHA-256` fingerprints.
- **Consequences:** Raw customer secrets are never stored in PostgreSQL, logs, or sent to Gemini.

### ADR-009: Live OSV.dev Advisory Queries with Cached Offline Fallback (`M10`)
- **Context:** Dependency security scanning needs up-to-date vulnerability intelligence without running customer package managers or failing offline.
- **Decision:** `M10 Dependency Security` queries live OSV.dev (`/v1/querybatch`) via bounded server-side HTTPS using only public `(ecosystem, name, version)` tuples, with automatic fallback to a cached local offline vulnerability index on network failure or timeout.
- **Consequences:** Accurate CVE/GHSA coverage with resilient offline behavior and zero proprietary code disclosure.
