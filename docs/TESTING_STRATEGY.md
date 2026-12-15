# ZEROShield AI — Testing Strategy (`TESTING_STRATEGY.md`)

**Status:** Phase 00 — Approved Baseline (Finalized)  
**Test Framework:** Vitest + Supertest (HTTP) + Isolated Test PostgreSQL + Synthetic Code Fixtures

---

## 1. Testing Pyramid & Principles

1. **No Mocked Security Results in Production:** Tests may use deterministic fake adapters (`IGeminiClient`, `IAdvisoryFeedProvider`, `IHttpProbeClient`) via DI in unit/integration suites, while production runtime *never* falls back to mock security findings.
2. **Fixture-Driven Determinism:** Every analyzer module (M06–M13) and Engine (E01–E06) is tested against paired `vulnerable` and `hardened` synthetic code fixtures in `tests/fixtures/` to measure both detection recall and false-positive resistance.
3. **Security Controls as First-Class Tests:** Zip-slip, zip-bombs, symlink escapes, secret redaction, SSRF blocking, and PostgreSQL RLS cross-tenant isolation have dedicated mandatory regression tests.

---

## 2. Test Layers

### 2.1 Unit Tests (`tests/unit/`)
- **Target:** Pure domain logic, Zod schemas, CVSS v3.1 math, Security Score caps, deduplication hashing, prompt-injection delimiter escaping, SSRF IP/CIDR validator, and each Engine 02 module (M01–M24) in isolation with injected fakes.
- **Speed Target:** Full unit suite executes in `< 10 seconds` with zero network or DB dependencies.

### 2.2 Integration Tests (`tests/integration/`)
- **Database & Tenant Isolation:**
  - Executes versioned Drizzle + RLS SQL migrations against an isolated PostgreSQL instance using a non-`BYPASSRLS` role.
  - Seeds Tenant A and Tenant B; verifies `withTenantTransaction` + `FORCE ROW LEVEL SECURITY` blocks cross-tenant `SELECT`, `INSERT`, `UPDATE`, `DELETE`, and fails closed outside a transaction or after connection reuse in `pg.Pool`.
- **Workspace Onboarding, Invitations & Audit Logs:**
  - Verifies atomic personal workspace creation on first Firebase sign-in, opaque `workspaceRef`/`slug` responses (zero internal `tenant_id` UUID leaks), SHA-256 invite token hashing, email-bound single-use acceptance, last-`owner` protection, and immutable `audit_logs`.
- **24-Module Engine 02 Pipeline:**
  - Executes `M24 Scan Orchestrator` end-to-end on synthetic `.zip` / `.tar.gz` fixtures, verifying all 24 `module_runs` telemetry records, accurate findings, OSV.dev live + cached offline fallback (`M10`), CVSS mapping, scan history delta, and guaranteed M23 sandbox deletion.
- **HTTP API Contract Tests (`/api/v1`):**
  - Uses Supertest against the Express app with injected test Firebase token verifier.
  - Asserts `401` on missing/invalid tokens, `403` on mismatched `X-Workspace-Ref` or insufficient RBAC role, `400` on Zod violations, and absence of stack traces / internal paths / internal tenant UUIDs in error envelopes.
- **AI Gateway & Engine 03 Contract Tests:**
  - Uses deterministic `IGeminiClient` test doubles returning valid structured deliberations, malformed JSON, prompt-injected responses, and hallucinated file paths—verifying strict Zod rejection and deterministic anchoring.

### 2.3 Security & Adversarial Regression Suite (`tests/integration/security/`)
- Malicious archives: `../` zip-slip, symlink pointing to `/etc/passwd`, 100:1 compression ratio zip-bomb, polyglot binary disguised as `.ts`.
- Secret leak prevention: Scans fixture containing synthetic AWS/GCP/Stripe/PEM credentials; asserts raw credential strings do **not** appear anywhere in PostgreSQL rows, API JSON responses, SARIF exports, Markdown exports, or mocked Gemini prompts.
- Invitation & RBAC escalation defense: Replayed/expired/wrong-email invite tokens rejected; `admin` cannot promote to or remove `owner`.

---

## 3. Quality Gates (CI & Pre-Merge)
- **Type-check:** `tsc --noEmit` must pass with 0 errors.
- **Lint:** `npm run lint` must pass with 0 errors.
- **Unit & Integration Suites:** 100% pass rate; minimum coverage targets:
  - Engine 02 Modules M01, M02, M06, M14, M16, M19, M20, M23, M24: `>= 90%` line/branch coverage.
  - Security & Tenant Isolation Middleware: `>= 95%` branch coverage.
