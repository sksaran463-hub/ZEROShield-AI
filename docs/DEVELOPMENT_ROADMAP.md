# ZEROShield AI — Development Roadmap (`DEVELOPMENT_ROADMAP.md`)

**Status:** Phase 00 — Approved Baseline (Finalized)

---

## Phase 00: Architecture Foundation (Approved)
- Produced and finalized the 10 architecture specification documents.

---

## Phase 01: Core Platform, Security Middleware & Database Foundation (Current Phase)
- **Scope:**
  - `src/shared/contracts/*` Zod schemas (common, auth, workspace/invitations/roles/audit, projects).
  - `server.ts` & `src/server/app.ts` Express `/api/v1` scaffold, security headers, rate limiter, correlation ID, error sanitizer.
  - Firebase Admin token verification middleware + personal workspace auto-provisioning + `TenantContext` (`X-Workspace-Ref` / `:workspaceRef`) + RBAC guard.
  - Drizzle ORM (`drizzle-orm/node-postgres` + `pg.Pool` Object Method), versioned SQL migrations (`DATABASE_SCHEMA.md`), transaction-scoped `withTenantTransaction` (`set_config('app.current_tenant_id', ..., true)` + `FORCE ROW LEVEL SECURITY`), and core repositories (`tenants`, `users`, `tenant_memberships`, `workspace_invitations`, `projects`, `audit_logs`).
  - DI container (`src/server/container.ts`) and `/api/v1/health`, `/api/v1/me`, `/api/v1/workspaces/*`, `/api/v1/invitations/accept`, `/api/v1/projects/*` endpoints.
- **Exit Gate:** Vitest unit and PostgreSQL RLS integration suites verify cross-tenant isolation (`Tenant A` cannot read/write `Tenant B` records), invitation security, personal workspace provisioning, and strict Zod rejection of malformed payloads.

---

## Phase 02: Engine 02 Ingestion, Discovery & Sandbox Core (Modules 01–05, 23, 24)
- **Scope:**
  - Implement `M23 Sandbox Manager` (canonical path confinement, `lstat` symlink block, read-only lock, TTL reaper).
  - Implement `M01 Project Ingestion` (`.zip` / `.tar.gz` archive-only stream validation, zip-slip & zip-bomb guards; Git URL ingestion deferred) and `M02 File Security`.
  - Implement `M03 Language Detection`, `M04 Framework Detection`, `M05 Project Mapper`.
  - Implement initial `M24 Scan Orchestrator` DAG runner + `module_runs` persistence.
- **Exit Gate:** Zip-slip, zip-bomb, symlink escape, and oversized minified file regression tests pass 100%; sandbox directories are always purged in `finally`.

---

## Phase 03: Engine 02 Security Analyzers (Modules 06–13)
- **Scope:**
  - Implement `M06 Secret Detection` (vendor signatures + entropy + mandatory immediate redaction).
  - Implement `M07 SAST Scanner` (TypeScript AST + Tree-sitter WASM safe parsing + taint rules).
  - Implement `M08 API Security`, `M09 Database Security`, `M10 Dependency Security` (static lockfiles + live OSV.dev client with cached offline fallback), `M11 Configuration Security`, `M12 Authentication Security`, `M13 Infrastructure Security`.
- **Exit Gate:** Every analyzer passes unit tests against vulnerable + hardened synthetic fixtures with zero customer code execution.

---

## Phase 04: Engine 02 Verification, Scoring & History (Modules 14–22)
- **Scope:**
  - Implement `M14 Evidence Collector` (two-pass redaction), `M15 Confidence Engine`, `M16 Finding Validator`, `M17 Deduplication Engine`, `M18 Severity Engine`, `M19 CVSS Mapper` (FIRST v3.1 formula), `M20 Security Score Engine`, `M21 Report Generator` (JSON/SARIF/MD), and `M22 Scan History`.
  - Expose `GET /api/v1/scans/:scanId/findings` and `PATCH /findings/:findingId`.
- **Exit Gate:** End-to-end 24-module Engine 02 integration test produces deterministic scores, valid CVSS vectors, redacted evidence, and accurate scan-to-scan deltas.

---

## Phase 05: Engine 01 (Code Intelligence) & Engine 04 (QA & Performance)
- **Scope:**
  - Implement Engine 01 (`CodeIntelligenceEngine`): symbol index, dependency graph, entry points, complexity hotspots.
  - Wire Engine 01 enrichment into Engine 02 (`M07`, `M08`, `M12`, `M15`, `M18`).
  - Implement Engine 04 (`QaPerformanceEngine`): static test inventory and N+1/ReDoS/blocking I/O analyzer (external URL probing deferred post-MVP).
- **Exit Gate:** Engine 01 graph builds cleanly with zero `tsc`/plugin code execution; Engine 04 static QA/performance fixtures pass 100%.

---

## Phase 06: Server-Side Gemini Gateway & Engines 03, 05, 06
- **Scope:**
  - Implement `src/server/ai/gemini-gateway.ts` using `@google/genai` with timeouts, token budgets, prompt-injection framing, and Zod output parsing.
  - Implement Engine 03 (`Three-Model AI Debate & Judge`): three independent server-side Gemini invocations (Prosecutor, Defender, Judge) anchored to deterministic M14 evidence.
  - Implement Engine 05 (`Software Intelligence & Reporting`) and Engine 06 (`Improvement Intelligence` read-only patch proposals).
- **Exit Gate:** Prompt-injection tests confirm AI cannot suppress deterministic Critical findings or fabricate ungrounded file paths; all API endpoints `/intelligence`, `/debates`, `/qa`, `/report`, `/improvements` verified.

---

## Phase 07: React Frontend & Production Readiness
- **Scope:**
  - Build React + TypeScript SPA: Firebase Auth flow, Project Workspace, Upload & Scan Monitor (24-module live progress), Findings & Evidence Inspector, AI Debate Viewer, Code Intelligence & QA views, Executive Reports & Read-Only Improvement Roadmap.
  - Full E2E verification, security audit, and performance/load testing of API boundaries.
- **Exit Gate:** Clean `npm run build`, `npm run lint`, full Vitest unit + integration green suite, zero secrets or internal paths exposed in browser bundle or network payloads.
