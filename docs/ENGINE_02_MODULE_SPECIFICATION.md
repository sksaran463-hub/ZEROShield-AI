# ZEROShield AI — Engine 02: Full Code Security Scanner (24-Module Specification)

**Document:** `ENGINE_02_MODULE_SPECIFICATION.md`  
**Status:** Phase 00 — Approved Baseline (Finalized)

---

## 1. Shared Engine 02 Conventions & Contracts

Every module in Engine 02 implements the typed module interface:

```typescript
export interface ScannerModule<TInput, TOutput> {
  readonly moduleId: ModuleId; // 'M01'..'M24'
  readonly name: string;
  readonly version: string;
  run(ctx: ModuleExecutionContext, input: TInput): Promise<ModuleResult<TOutput>>;
}
```

### Global Engine 02 Rules
- **Non-Execution:** No module may `eval`, `import()`, `require()`, `spawn`, `exec`, compile into runnable artifacts, or install packages from customer inputs.
- **Relative Paths Only:** All emitted file paths must be POSIX-normalized paths relative to the project root (e.g., `src/routes/auth.ts`). Host OS paths are strictly forbidden outside `SandboxManager` (M23).
- **Evidence-Backed Candidates:** Analyzers (M06–M13) emit `RawFindingCandidate` records containing rule ID, relative path, line/column span, matched AST/pattern context, and preliminary rationale. Candidates without a verifiable location are rejected by M14/M16.
- **Timeout & Error Isolation:** Each module runs under an `AbortSignal` managed by M24 (`Scan Orchestrator`). Non-critical analyzer failures produce degraded `partial` telemetry rather than crashing the entire scan.

---

## 2. Module Specifications (Modules 01–24)

---

### Module 01: Project Ingestion

- **Purpose:** Safely accept and extract customer `.zip` and `.tar.gz` source archives into the ephemeral scan workspace (Git URL ingestion deferred post-MVP).
- **Responsibilities:**
  - Stream compressed archives (`.zip`, `.tar.gz`).
  - Validate magic bytes (not just file extensions) and archive structural headers before extraction.
  - Enforce compressed size cap (50 MB), uncompressed total cap (200 MB), max file count (10,000), max directory depth (25), and compression ratio cap (10:1) to defeat zip bombs.
  - Normalize all entry paths and reject `..` traversal, absolute paths, and null bytes before writing bytes via M23.
- **Input:** `IngestionInput { scanId, tenantId, sourceType: 'archive_stream', archiveStream, archiveFormat: 'zip' | 'tar.gz', maxBytes, maxFiles }`
- **Output:** `IngestionOutput { sandboxId, ingestedFiles: IngestedFileEntry[], skippedEntries: SkippedEntry[], totalBytes, extractionDurationMs }`
- **Dependencies:** `M23 Sandbox Manager`, `ILogger`, `IClock`.
- **Security Considerations:** Zip-slip (`../../etc/passwd`), zip bombs (42.zip), symlink/hardlink entries inside tar/zip archives (must be rejected immediately), filename encoding tricks (UTF-8 overlong / control chars).
- **Failure Handling:** Oversized or malformed archives abort extraction cleanly, instruct M23 to purge partial files, and fail the scan with deterministic `INGESTION_LIMIT_EXCEEDED` or `INVALID_ARCHIVE_FORMAT` error codes.
- **Unit Test Requirements:** Magic-byte mismatch rejection; zip-slip path traversal rejection (`../`, `\..\`, leading `/`); expansion ratio bomb detection; file count & depth limit enforcement.
- **Integration Test Requirements:** End-to-end streaming extraction of fixture `.zip` and `.tar.gz` archives into M23 sandbox with verification that files are locked read-only and partial files are cleaned on aborted streams.

---

### Module 02: File Security

- **Purpose:** Inspect every ingested file for safety, binary/executable hazards, encoding anomalies, and resource-exhaustion risks before any parser touches it.
- **Responsibilities:**
  - Verify real file types via magic bytes and null-byte ratio checks (classify `source_text`, `config_text`, `lockfile`, `binary_ignored`, `suspicious_ignored`).
  - Quarantine/exclude binaries, compiled `.wasm`/`.so`/`.dll`/`.exe`, media assets, and oversized minified/generated blobs (> 2 MB single file, > 5,000 chars per line).
  - Verify absence of symlinks/FIFOs/device nodes inside the workspace.
  - Compute SHA-256 content hashes for deduplication, caching, and evidence integrity.
- **Input:** `FileSecurityInput { sandboxId, ingestedFiles: IngestedFileEntry[] }`
- **Output:** `FileSecurityOutput { safeTextFiles: SafeFileDescriptor[], ignoredFiles: IgnoredFileReason[], contentHashes: Record<string, string> }`
- **Dependencies:** `M23 Sandbox Manager` (read-only descriptor access).
- **Security Considerations:** Prevents parser DoS via 50 MB minified JS bundles or polyglot binaries disguised as `.ts`/`.json`; ensures no symlink escapes survived extraction.
- **Failure Handling:** Unreadable or corrupted UTF-8 files are flagged in `ignoredFiles` with reason `ENCODING_INVALID` or `BINARY_SKIPPED` without halting the scan.
- **Unit Test Requirements:** Polyglot ELF/PE binary renamed to `.js` rejection; oversized single-line minified file exclusion; SHA-256 determinism; symlink rejection.
- **Integration Test Requirements:** Process mixed fixture repo containing valid TypeScript, PNGs, `.exe` disguised as `.txt`, and 3 MB minified bundle; verify only safe text files pass downstream.

---

### Module 03: Language Detection

- **Purpose:** Accurately identify programming, markup, query, and infrastructure languages per file and aggregate project-level language composition.
- **Responsibilities:**
  - Combine extension rules, filename conventions (`Dockerfile`, `Makefile`, `.env*`), shebang inspection (`#!/usr/bin/env python3`), and lightweight syntactic heuristics.
  - Calculate byte/line distribution across detected languages.
- **Input:** `LanguageDetectionInput { safeTextFiles: SafeFileDescriptor[] }`
- **Output:** `LanguageDetectionOutput { fileLanguages: Record<string, DetectedLanguage>, languageSummary: LanguageStats[] }`
- **Dependencies:** `M23 Sandbox Manager` (bounded header reads, first 4 KB per file).
- **Security Considerations:** Bounded header read prevents memory spikes; shebang parsing treats strings strictly as inert text (never resolves interpreter binaries).
- **Failure Handling:** Unknown extensions fall back to `unknown_text` so generic secret/config scanners can still inspect them safely.
- **Unit Test Requirements:** Extension vs. shebang precedence; extensionless `Dockerfile` / `.env.production` detection; multi-language percentage math.
- **Integration Test Requirements:** Run against polyglot fixture repo (TS + Python + SQL + Terraform + YAML) and assert accurate per-file routing map.

---

### Module 04: Framework Detection

- **Purpose:** Identify web frameworks, ORMs, auth libraries, cloud SDKs, and build tools to inform context-aware security rules.
- **Responsibilities:**
  - Inspect dependency manifests (`package.json`, `requirements.txt`, `pyproject.toml`, `go.mod`, `pom.xml`, `Cargo.toml`) using safe data-only parsers (JSON/TOML/line parsers—never `setup.py` execution).
  - Match import patterns and config signatures (e.g., Express, NestJS, Next.js, FastAPI, Django, Prisma, Drizzle, TypeORM, Firebase Admin).
- **Input:** `FrameworkDetectionInput { sandboxId, safeTextFiles, fileLanguages }`
- **Output:** `FrameworkDetectionOutput { frameworks: DetectedFramework[], orms: string[], authLibraries: string[], runtimeTargets: string[] }`
- **Dependencies:** `M03 Language Detection`, `M23 Sandbox Manager`.
- **Security Considerations:** Malformed `package.json` or YAML anchors (billion-laughs YAML bomb) must be parsed with safe strict JSON/YAML parsers (max alias expansion disabled).
- **Failure Handling:** Corrupt manifest logs a `MANIFEST_PARSE_WARNING` and falls back to import-signature detection.
- **Unit Test Requirements:** Safe parsing of malformed JSON/YAML; YAML alias bomb rejection; accurate detection of Express + Drizzle + Firebase vs. Django + SQLAlchemy.
- **Integration Test Requirements:** Run on full-stack fixture projects and verify detected framework metadata feeds M08, M09, and M12.

---

### Module 05: Project Mapper

- **Purpose:** Construct a normalized structural topology of the project (modules, service boundaries, API directories, IaC roots, test directories, and public assets).
- **Responsibilities:**
  - Classify directory roles (`api_routes`, `auth_layer`, `db_layer`, `infra`, `config`, `tests`, `frontend`, `vendor_ignored`).
  - Build a unified `SanitizedProjectIndex` consumed by Engines 01, 02 (M06–M13), and 04.
  - Detect monorepo workspace boundaries (`apps/*`, `packages/*`).
- **Input:** `ProjectMapperInput { safeTextFiles, fileLanguages, frameworks }`
- **Output:** `SanitizedProjectIndex { projectTopology, roleBuckets, monorepoPackages, totalScannableLoc }`
- **Dependencies:** `M02`, `M03`, `M04`.
- **Security Considerations:** Filters out `.git/` object internals or accidental cache folders if present; enforces path canonicalization.
- **Failure Handling:** Unusual flat folder layouts default cleanly to `unclassified_source` so all scanners still run.
- **Unit Test Requirements:** Monorepo workspace mapping; test vs. production code classification; LOC calculation accuracy.
- **Integration Test Requirements:** Verify `SanitizedProjectIndex` consistency across M01–M05 output chain on a multi-package repository.

---

### Module 06: Secret Detection

- **Purpose:** Detect hardcoded credentials, API keys, private keys, cloud tokens, and high-entropy secrets across source, config, and environment files.
- **Responsibilities:**
  - Execute deterministic vendor signature patterns (AWS, GCP, Firebase service account JSON, GitHub, Stripe, JWT signing keys, PEM private keys, PostgreSQL connection strings with embedded passwords).
  - Apply Shannon entropy analysis scoped to credential-like variable assignments (`secret`, `token`, `apiKey`, `password`) with test/example allowlists to minimize noise.
  - **Mandatory Immediate Redaction:** Mask matched secret values (e.g., `AIzaSy***REDACTED***9fA`) before creating any candidate record; compute SHA-256 fingerprint of secret for deduplication without storing raw secret material.
- **Input:** `AnalyzerInput { sandboxId, projectIndex }`
- **Output:** `RawFindingCandidate[]` (category: `'secret'`)
- **Dependencies:** `M05 Project Mapper`, `M23 Sandbox Manager`.
- **Security Considerations:** **Zero plaintext secret persistence**—raw secret bytes must never enter logs, DB rows, API responses, or Gemini prompts. Use ReDoS-safe regexes (linear-time / RE2-equivalent bounds).
- **Failure Handling:** Per-file regex timeout (500 ms) skips pathological lines and emits a `SCANNER_LINE_TIMEOUT` warning.
- **Unit Test Requirements:** PEM private key, GCP service account, DB URI credential, high-entropy assignment detection; verification that raw secret never appears in output object; ReDoS safety benchmark.
- **Integration Test Requirements:** Scan fixture repo with real-looking synthetic credentials in `.env`, `.ts`, and `.json` files plus benign test placeholders; confirm findings exist and raw secrets are masked everywhere.

---

### Module 07: SAST Scanner

- **Purpose:** Perform Static Application Security Testing across source code ASTs and dataflows to detect injection, XSS, SSRF, path traversal, insecure deserialization, and weak cryptography.
- **Responsibilities:**
  - Parse supported languages into ASTs (TypeScript/JavaScript via TS compiler parse-only AST; Python/Go/etc. via safe Tree-sitter WASM grammars).
  - Run intra-procedural and lightweight inter-procedural taint/sink rules (SQLi, NoSQLi, OS command injection `exec`/`spawn` with unsanitized input, `eval`/dynamic `Function`, `dangerouslySetInnerHTML`, `fs.readFile` path traversal, `fetch(userUrl)` SSRF, weak hashes MD5/SHA1 for passwords, hardcoded IVs).
- **Input:** `AnalyzerInput { sandboxId, projectIndex, codeIntelligenceContext? }`
- **Output:** `RawFindingCandidate[]` (category: `'sast'`)
- **Dependencies:** `M05 Project Mapper`, `M23 Sandbox Manager`, optional `E01` symbol hints.
- **Security Considerations:** AST parser memory and recursion depth caps prevent stack-overflow crashes on deeply nested adversarial ASTs (`(((((...)))))`).
- **Failure Handling:** Syntax errors in a single file record a `PARTIAL_AST_FALLBACK` warning and run safe pattern fallback on that file while continuing all other files.
- **Unit Test Requirements:** Positive & negative (sanitized/parameterized) test cases for SQLi, Command Injection, XSS, Path Traversal, SSRF, and Weak Crypto; deep-nesting DoS guard.
- **Integration Test Requirements:** Run against vulnerable vs. hardened reference TypeScript/Express and Python/FastAPI fixtures; verify precision and line-span accuracy.

---

### Module 08: API Security

- **Purpose:** Audit REST/GraphQL/RPC endpoint definitions for missing validation, broken authorization patterns, mass assignment, unsafe CORS, and missing rate limits.
- **Responsibilities:**
  - Inspect route registrations (`app.get/post`, Next.js route handlers, FastAPI decorators, OpenAPI/Swagger specs).
  - Detect wildcard CORS (`Access-Control-Allow-Origin: *` combined with `credentials: true`), missing schema validation on request bodies, direct spreading of `req.body` into DB writes (mass assignment), missing rate-limiting on auth/upload routes, and GraphQL introspection/depth risks.
- **Input:** `AnalyzerInput { sandboxId, projectIndex, frameworks, codeIntelligenceContext? }`
- **Output:** `RawFindingCandidate[]` (category: `'api_security'`)
- **Dependencies:** `M04 Framework Detection`, `M05 Project Mapper`, `M23`.
- **Security Considerations:** Operates strictly statically on route ASTs and OpenAPI YAML/JSON (never sends live requests or executes route handlers).
- **Failure Handling:** Unrecognized custom router wrappers emit a lower-confidence informational note rather than crashing.
- **Unit Test Requirements:** CORS + credentials misconfiguration; unvalidated `req.body` spread into ORM `.create()`; GraphQL missing depth limit; valid Zod-guarded route passes cleanly.
- **Integration Test Requirements:** Scan Express `/api/v1` fixture containing both properly Zod-validated/auth-guarded endpoints and unprotected mass-assignment routes.

---

### Module 09: Database Security

- **Purpose:** Analyze database schemas, ORM usage, raw SQL queries, migrations, and connection configurations for injection, privilege, and tenant-isolation risks.
- **Responsibilities:**
  - Detect string interpolation/concatenation inside SQL queries (`prisma.$queryRawUnsafe`, `pool.query(\`...${x}\`)`, Django `.raw()`).
  - Audit PostgreSQL/ORM schemas and migrations for missing tenant scoping (`tenant_id`), disabled SSL (`sslmode=disable`, `rejectUnauthorized: false`), overly broad `GRANT ALL`, and unencrypted sensitive column patterns.
  - Check Firestore rules (`firestore.rules`) if present for `allow read, write: if true;`.
- **Input:** `AnalyzerInput { sandboxId, projectIndex, frameworks }`
- **Output:** `RawFindingCandidate[]` (category: `'database_security'`)
- **Dependencies:** `M04`, `M05`, `M23`.
- **Security Considerations:** Never connects to any customer database; strictly static inspection of `.sql`, ORM files, and rules files.
- **Failure Handling:** Dialect differences in `.sql` files fall back to dialect-agnostic dangerous-pattern matching with logged parser warning.
- **Unit Test Requirements:** Template literal SQL injection vs. parameterized `$1` query; `rejectUnauthorized: false` detection; insecure `firestore.rules` detection.
- **Integration Test Requirements:** Scan PostgreSQL migration + Drizzle/pg repository fixture and verify accurate detection of SQLi and TLS-disable configs.

---

### Module 10: Dependency Security

- **Purpose:** Identify vulnerable third-party packages, unpinned dependencies, typosquatting/malicious script risks, and lockfile integrity issues purely from manifest and lockfile data.
- **Responsibilities:**
  - Parse `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`, `poetry.lock`, `go.mod`, `Cargo.lock` as static data.
  - Query live **OSV.dev** (`/v1/querybatch`) via bounded server-side HTTPS requests sending only `(ecosystem, package, resolvedVersion)` tuples for public dependencies, falling back cleanly to a local cached offline vulnerability index if OSV.dev is unreachable or times out.
  - Flag wildcard/git/unpinned versions, missing lockfiles, and suspicious `preinstall`/`postinstall` lifecycle scripts in `package.json`.
- **Input:** `DependencySecurityInput { sandboxId, projectIndex, advisoryFeedRef }`
- **Output:** `RawFindingCandidate[]` (category: `'dependency_security'`)
- **Dependencies:** `M04`, `M05`, `M23`, injected `IAdvisoryFeedProvider` (OSV.dev live client + cached offline fallback).
- **Security Considerations:** **Never runs `npm audit`, `pip`, or package managers** on customer manifests; outbound advisory lookup sends only `(ecosystem, packageName, version)` tuples—never proprietary code, and private/internal scoped packages (`private: true`) are excluded from external OSV queries.
- **Failure Handling:** If live OSV.dev API is unreachable or exceeds timeout (5s), falls back to cached offline vulnerability index and records `advisoryFeedStatus: 'offline_cache_fallback'` without failing the scan.
- **Unit Test Requirements:** Semver range matching against OSV advisories; lockfile parser accuracy; `postinstall` curl/bash detection; automatic cached offline fallback when OSV.dev errors or times out.
- **Integration Test Requirements:** Scan fixture `package-lock.json` containing known vulnerable package version (via live-mocked OSV HTTP adapter + offline fallback test) and verify CVE/GHSA evidence attachment.

---

### Module 11: Configuration Security

- **Purpose:** Audit application, web server, container runtime, and security header configurations for insecure defaults and debug exposure.
- **Responsibilities:**
  - Inspect `.env*`, `config/*.json|yaml|ts`, `next.config.*`, `vite.config.*`, `nginx.conf`, and `tsconfig.json`.
  - Detect `NODE_ENV=development` or `DEBUG=true` in production configs, missing Helmet/CSP/HSTS headers, `TLS_REJECT_UNAUTHORIZED=0`, permissive cookie flags (`httpOnly: false`, `secure: false`, `sameSite: 'none'`), and exposed source maps in production build configs.
- **Input:** `AnalyzerInput { sandboxId, projectIndex, frameworks }`
- **Output:** `RawFindingCandidate[]` (category: `'configuration_security'`)
- **Dependencies:** `M04`, `M05`, `M23`.
- **Security Considerations:** Any `.env` values inspected must remain redacted in finding evidence; never prints sensitive env values.
- **Failure Handling:** Dynamic TS/JS config files that cannot be statically evaluated via AST literals are safely skipped with `DYNAMIC_CONFIG_UNRESOLVED` note instead of being executed.
- **Unit Test Requirements:** Insecure cookie flag detection; `NODE_TLS_REJECT_UNAUTHORIZED='0'`; missing `httpOnly`; dynamic JS config safe-skip test.
- **Integration Test Requirements:** Scan Express + Vite + Nginx config fixture and verify accurate detection of weak cookie and TLS settings.

---

### Module 12: Authentication Security

- **Purpose:** Verify authentication, session management, JWT/Firebase token validation, password hashing, and authorization guard patterns.
- **Responsibilities:**
  - Audit JWT verification (`jwt.decode()` used instead of `jwt.verify()`, `algorithms: ['none']`, hardcoded weak HMAC secrets).
  - Verify Firebase Admin token checks (`verifyIdToken` missing revocation check or trusting unverified client-supplied `uid`/`tenantId` from `req.body` instead of `req.auth.uid`).
  - Detect weak password hashing (MD5/SHA256 instead of Argon2/bcrypt/scrypt), missing `auth` middleware on mutating routes, and insecure password reset token generation (`Math.random()`).
- **Input:** `AnalyzerInput { sandboxId, projectIndex, frameworks, codeIntelligenceContext? }`
- **Output:** `RawFindingCandidate[]` (category: `'authentication_security'`)
- **Dependencies:** `M04`, `M05`, `M23`, optional `E01`.
- **Security Considerations:** Prevents privilege-escalation blind spots by cross-checking route entry points against auth middleware attachment.
- **Failure Handling:** Custom auth middleware names not recognized by heuristic patterns trigger a `MANUAL_AUTH_REVIEW_HINT` informational item rather than false-negative silence.
- **Unit Test Requirements:** `jwt.decode` without verification; `Math.random()` token generation; client-body `tenantId` trust detection; valid `verifyIdToken` + server membership check passes cleanly.
- **Integration Test Requirements:** Scan auth middleware fixtures representing both secure Firebase verification and broken JWT `none` algorithm handlers.

---

### Module 13: Infrastructure Security

- **Purpose:** Audit Infrastructure-as-Code (IaC), containers, CI/CD workflows, and cloud manifests for privilege, network, and supply-chain misconfigurations.
- **Responsibilities:**
  - Inspect `Dockerfile`, `docker-compose.yml`, Kubernetes YAML, Terraform (`.tf` HCL), and GitHub Actions (`.github/workflows/*.yml`).
  - Detect root containers (`USER root` or missing `USER`), `:latest` base images, `privileged: true`, hostPath mounts, public S3/GCS buckets, `0.0.0.0/0` SSH/DB ingress rules, unpinned GitHub Actions (`uses: org/action@main` instead of commit SHA), and `pull_request_target` script injection.
- **Input:** `AnalyzerInput { sandboxId, projectIndex }`
- **Output:** `RawFindingCandidate[]` (category: `'infrastructure_security'`)
- **Dependencies:** `M03`, `M05`, `M23`.
- **Security Considerations:** Uses safe HCL/YAML AST parsers; YAML anchors/aliases capped to prevent memory exhaustion.
- **Failure Handling:** Complex Terraform interpolations unresolved statically emit a `PARTIAL_IAC_EVAL` warning while still evaluating literal blocks.
- **Unit Test Requirements:** Dockerfile `USER root` & `curl | bash`; K8s `privileged: true`; Terraform `0.0.0.0/0` on port 22/5432; GitHub Actions `${{ github.event.issue.title }}` injection.
- **Integration Test Requirements:** Scan multi-file infra fixture (`Dockerfile` + `k8s.yaml` + `main.tf` + `.github/workflows/ci.yml`) and verify all 4 categories produce evidence-backed candidates.

---

### Module 14: Evidence Collector

- **Purpose:** Attach immutable, normalized, secret-redacted deterministic proof artifacts to every `RawFindingCandidate`.
- **Responsibilities:**
  - Read exact line windows (`targetLine ± 3` lines, capped at 500 chars/line) from M23 sandbox.
  - Apply second-pass secret redaction across *all* captured snippet lines (even for SAST/Config findings that happen to sit next to a secret).
  - Record relative file path, start/end line & column, rule ID, AST/regex match fingerprint, and SHA-256 hash of the snippet.
  - Reject any candidate lacking a verifiable file path or valid line range in the workspace.
- **Input:** `EvidenceCollectorInput { sandboxId, candidates: RawFindingCandidate[] }`
- **Output:** `EvidenceEnrichedCandidate[]`
- **Dependencies:** `M23 Sandbox Manager`.
- **Security Considerations:** Second-pass redaction acts as defense-in-depth so no secret ever leaks through a SAST snippet. Strips any accidental host path prefix.
- **Failure Handling:** If a file cannot be re-read or line bounds exceed EOF, candidate is rejected and logged to `rejectedCandidates` telemetry.
- **Unit Test Requirements:** Line-window slicing; second-pass secret redaction inside SAST snippet; rejection of fabricated/out-of-bounds line numbers.
- **Integration Test Requirements:** Enrich mixed candidates from M06–M13 and verify 100% of surviving candidates contain valid, redacted evidence objects.

---

### Module 15: Confidence Engine

- **Purpose:** Compute a calibrated deterministic confidence score (`0.00` to `1.00`) for each evidence-backed candidate based on signal quality and contextual mitigators.
- **Responsibilities:**
  - Score signals: AST taint-flow proof (`+0.35`), framework sink match (`+0.25`), known CVE exact lockfile version (`+0.40`), regex-only heuristic (`0.45` base).
  - Apply contextual modifiers: inside test/fixture folder (`-0.25`), presence of sanitizer/Zod validator in scope (`-0.30`), confirmed production entry-point reachability from E01 (`+0.15`).
  - Assign deterministic confidence tier (`high >= 0.80`, `medium 0.50–0.79`, `low < 0.50`).
- **Input:** `ConfidenceEngineInput { candidates: EvidenceEnrichedCandidate[], projectIndex, codeIntelligenceContext? }`
- **Output:** `ScoredCandidate[]`
- **Dependencies:** `M05`, `M14`, optional `E01`.
- **Security Considerations:** Deterministic math only—prevents opaque or non-reproducible confidence inflation.
- **Failure Handling:** Missing E01 reachability data defaults reachability modifier to `0.00` cleanly.
- **Unit Test Requirements:** Boundary math (`clamp(0, 1)`); test-file downgrade logic; exact lockfile CVE vs. unpinned range scoring.
- **Integration Test Requirements:** Score candidates across test files vs. production API handlers and verify expected confidence tier separation.

---

### Module 16: Finding Validator

- **Purpose:** Enforce strict structural, semantic, and anti-false-positive validation gates before a candidate becomes a persisted `ValidatedFinding`.
- **Responsibilities:**
  - Validate candidate against canonical `ValidatedFindingSchema` (Zod).
  - Verify evidence non-emptiness, valid CWE/OWASP mapping, non-blank title/description, and absence of unredacted secret patterns.
  - Filter out known benign patterns (e.g., example UUIDs, documentation snippets in `*.md` unless explicit secret leak) or mark them `suppressed_noise` according to policy.
- **Input:** `FindingValidatorInput { candidates: ScoredCandidate[], policyConfig }`
- **Output:** `FindingValidatorOutput { validatedFindings: ValidatedFinding[], rejectedFindings: RejectedFindingAudit[] }`
- **Dependencies:** `M14`, `M15`, Zod schemas.
- **Security Considerations:** Acts as the final deterministic firewall against ungrounded findings, malformed paths, or secret leakage before database persistence.
- **Failure Handling:** Schema violations quarantine the single malformed candidate in `rejectedFindings` with diagnostic reason while preserving all valid findings.
- **Unit Test Requirements:** Rejection of empty evidence; rejection of unredacted PEM header in snippet; test-noise suppression policy rules.
- **Integration Test Requirements:** Feed valid and intentionally malformed/ungrounded candidates through M14→M15→M16 and verify only valid, redacted findings exit M16.

---

### Module 17: Deduplication Engine

- **Purpose:** Collapse duplicate or overlapping findings produced by multiple analyzers on the same root cause into unified canonical findings with merged evidence.
- **Responsibilities:**
  - Compute deterministic `fingerprintHash = SHA256(ruleFamily + canonicalRelativePath + startLineBucket + sinkSymbolOrSecretHash)`.
  - Merge duplicate detections (e.g., M07 SAST and M09 DB Security both flagging the same SQLi line) by retaining highest confidence/severity and appending secondary analyzer attribution & evidence references.
- **Input:** `DeduplicationInput { validatedFindings: ValidatedFinding[] }`
- **Output:** `DeduplicationOutput { uniqueFindings: ValidatedFinding[], mergedCount: number }`
- **Dependencies:** `M16 Finding Validator`.
- **Security Considerations:** Fingerprint uses hashed secret digests (never raw secret text) and relative paths.
- **Failure Handling:** Deterministic tie-breaking by `(severity desc, confidence desc, moduleId asc)` ensures identical scan outputs across runs.
- **Unit Test Requirements:** Identical finding from M07 & M09 merges cleanly; same rule on two distinct lines remains two distinct findings; deterministic tie-breaker.
- **Integration Test Requirements:** Run M07 + M08 + M09 on overlapping Express SQL route fixture and verify exact deduplicated finding count.

---

### Module 18: Severity Engine

- **Purpose:** Assign final business/technical severity (`critical`, `high`, `medium`, `low`, `info`) combining base vulnerability impact, exposure context, and confidence.
- **Responsibilities:**
  - Map vulnerability class + exposure (public entry point vs. internal helper vs. test-only file) to severity level.
  - Enforce policy overrides (e.g., verified live-format private keys or unauthenticated RCE/SQLi on public routes cannot be downgraded below `high`).
- **Input:** `SeverityEngineInput { uniqueFindings: ValidatedFinding[], projectIndex, codeIntelligenceContext? }`
- **Output:** `SeverityAssignedFinding[]`
- **Dependencies:** `M17`, `M05`, optional `E01`.
- **Security Considerations:** Prevents critical security gaps from being hidden by overly aggressive automated downgrades.
- **Failure Handling:** Unmapped CWEs fall back safely to rule-default severity with `SEVERITY_FALLBACK_APPLIED` tag.
- **Unit Test Requirements:** Public route SQLi -> `critical`; test-only mock secret -> downgraded/low; missing context fallback.
- **Integration Test Requirements:** Verify severity matrix consistency across all 8 analyzer categories (M06–M13).

---

### Module 19: CVSS Mapper

- **Purpose:** Compute standardized CVSS v3.1 (and optional v4.0) vector strings and base scores (`0.0–10.0`) for each finding.
- **Responsibilities:**
  - Map CWE + attack vector (`AV:N`/`AV:L`), attack complexity (`AC:L`/`AC:H`), privileges required (`PR:N`/`PR:L`/`PR:H`), user interaction (`UI:N`/`UI:R`), scope, and CIA impact triples to standard CVSS v3.1 vector strings.
  - Use CVE-provided CVSS vectors directly for M10 Dependency Security findings when present in advisory metadata.
  - Compute exact CVSS v3.1 mathematical base score using the official FIRST formula.
- **Input:** `CvssMapperInput { findings: SeverityAssignedFinding[] }`
- **Output:** `CvssEnrichedFinding[]` (`cvssVersion`, `cvssVector`, `cvssBaseScore`)
- **Dependencies:** `M18 Severity Engine`.
- **Security Considerations:** Pure mathematical function; validates generated vector strings against official CVSS regex.
- **Failure Handling:** Missing advisory CVSS vector falls back to CWE-based canonical CVSS mapping table.
- **Unit Test Requirements:** Known FIRST CVSS v3.1 test vectors match exact expected scores to 1 decimal place (e.g., `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = `9.8`).
- **Integration Test Requirements:** Enrich mixed SAST + Dependency findings and verify valid CVSS vectors on 100% of findings.

---

### Module 20: Security Score Engine

- **Purpose:** Calculate a transparent, reproducible overall project Security Score (`0–100`), letter grade (`A–F`), and category sub-scores.
- **Responsibilities:**
  - Apply weighted penalty deductions by severity, confidence, and finding density normalized by scannable KLOC (so large repos aren't unfairly zeroed out by minor info items, while critical/secret issues strongly cap maximum achievable grade).
  - Enforce hard grade caps (e.g., any open `critical` finding caps grade at `C` / max score `69`; active production private key caps score at `49`).
  - Emit full score breakdown explaining every deduction.
- **Input:** `SecurityScoreInput { findings: CvssEnrichedFinding[], totalScannableLoc: number, moduleCoverage: ModuleStatus[] }`
- **Output:** `SecurityScoreResult { overallScore, grade: 'A'|'B'|'C'|'D'|'F', categoryScores, hardCapsApplied, breakdown }`
- **Dependencies:** `M19 CVSS Mapper`, `M05 Project Mapper`.
- **Security Considerations:** Score calculation is 100% deterministic; partial/failed critical analyzer modules mark `scoreConfidence: 'degraded'` so missing coverage is never misrepresented as a clean `A` score.
- **Failure Handling:** Zero-LOC edge case (empty/config-only project) uses fixed-base scoring without division-by-zero.
- **Unit Test Requirements:** Clean project = 100 (`A`); single critical cap enforcement; zero-LOC safety; partial-scan degraded confidence flag.
- **Integration Test Requirements:** Verify score progression across 3 fixture states (vulnerable -> partially fixed -> remediated).

---

### Module 21: Report Generator

- **Purpose:** Serialize Engine 02 scan outputs into canonical structured report payloads and standard export formats.
- **Responsibilities:**
  - Generate Engine 02 Scan Summary, Severity/Category breakdown, Security Score summary, and module execution ledger.
  - Produce exportable SARIF v2.1.0, Markdown, and canonical JSON artifacts with all internal paths and secrets stripped.
- **Input:** `ReportGeneratorInput { scanMeta, findings: CvssEnrichedFinding[], score: SecurityScoreResult, moduleRuns }`
- **Output:** `Engine02ReportArtifact { jsonReport, sarifReport, markdownReport }`
- **Dependencies:** `M19`, `M20`.
- **Security Considerations:** Escapes Markdown/HTML characters in filenames or code snippets to prevent Markdown/XSS injection when rendered; validates SARIF schema compliance.
- **Failure Handling:** SARIF serialization error on an edge-case finding logs warning and still preserves canonical JSON output.
- **Unit Test Requirements:** SARIF v2.1.0 schema validation; Markdown escaping of `<script>` in filenames; zero secret leakage in exports.
- **Integration Test Requirements:** Generate all 3 export formats from a full M01–M20 test scan and validate outputs.

---

### Module 22: Scan History

- **Purpose:** Persist immutable scan snapshots and compute longitudinal security posture deltas across scans of the same project.
- **Responsibilities:**
  - Store scan summary metrics, finding fingerprint sets, and Security Score in PostgreSQL via `IScanRepository` (strictly tenant-scoped).
  - Compare current scan `fingerprintHash` set against the previous completed scan of the same `projectId` to classify findings as `new`, `persisting`, or `resolved`.
- **Input:** `ScanHistoryInput { tenantId, projectId, scanId, findings, score }`
- **Output:** `ScanHistoryOutput { persistedRecordId, delta: { newCount, persistingCount, resolvedCount, scoreDelta } }`
- **Dependencies:** `IScanRepository` (PostgreSQL), `M20`, `M21`.
- **Security Considerations:** Strict `tenant_id` + `project_id` ownership verification; never returns historical data belonging to another tenant.
- **Failure Handling:** Transient DB write errors retry with bounded exponential backoff (max 3 attempts) before surfacing `HISTORY_PERSIST_FAILED`.
- **Unit Test Requirements:** Fingerprint diffing (`new`, `persisting`, `resolved`); score delta sign math; first-scan baseline handling.
- **Integration Test Requirements:** Run two sequential scans against test PostgreSQL (with RLS active) on modified fixture project and assert accurate `resolved`/`new` counts and tenant isolation.

---

### Module 23: Sandbox Manager

- **Purpose:** Provision, enforce path/filesystem confinement and strict read-only data access over, and deterministically destroy ephemeral per-scan workspaces.
- **Responsibilities:**
  - Create unique isolated temp workspace directory per scan (`/tmp/zeroshield-sandboxes/<tenantHash>/<scanId>`).
  - Provide `SandboxFileWriter` (used *only* by M01 during ingestion, validating canonical path containment with `fs.realpathSync` + trailing `path.sep` boundary checks) and `ISandboxFileReader` (used read-only by M02–M14, E01, E04).
  - Apply `0o444`/`0o555` read-only permissions immediately after M01 completes as defense-in-depth against accidental mutation.
  - Execute deterministic `destroySandbox(sandboxId)` in `finally` blocks and run periodic orphan-TTL cleanup (15 min max age).
- **Input:** `CreateSandboxRequest { tenantId, scanId, maxBytes, maxFiles }` / `ReadFileRequest { sandboxId, relativePath, maxBytes }`
- **Output:** `SandboxHandle` / bounded `Buffer` or `string`.
- **Dependencies:** Node `fs/promises`, `path`, `crypto`, `ILogger`.
- **Security Considerations (Critical Correction):** **File permissions (`0o444`/`0o555`) alone do NOT constitute sandbox isolation**—any code executing under the same OS UID could `chmod` files, read host files outside the directory, or access process memory/env secrets. Real isolation is achieved through:
  1. **Zero Execution:** Customer code is never executed, imported, compiled, or installed anywhere in the platform.
  2. **Canonical Confinement:** Rejects `..` traversal, symlinks/hardlinks (`lstat` checks), and `realpath` escapes outside `<sandboxRoot>/`.
  3. **Quota & TTL Bounding:** Enforces disk/file caps and deterministic `finally` + TTL cleanup.
  4. **Deployment Runtime Isolation (Production/Extracted Worker):** Scanner workers run under an unprivileged non-root OS user, dropped Linux capabilities, read-only container rootfs (except ephemeral `/tmp/zeroshield-sandboxes`), and zero access to database/API secrets when extracted to dedicated worker containers.
- **Failure Handling:** Cleanup failures log critical internal alert and retry via background reaper without leaking workspace path to API clients.
- **Unit Test Requirements:** Path traversal escape rejection (`realpath` + `path.sep` boundary); `lstat` symlink rejection; read-only lock verification; `destroySandbox` idempotency.
- **Integration Test Requirements:** Lifecycle test (create -> write -> lock -> concurrent reads -> purge -> verify directory deleted); simulated crash triggers TTL reaper purge.

---

### Module 24: Scan Orchestrator

- **Purpose:** Coordinate the deterministic execution DAG across Modules 01–23, enforce timeouts/resource budgets, handle partial failures, and emit live progress telemetry.
- **Responsibilities:**
  - Execute Engine 02 phases in strict dependency order:
    - Phase A (Setup & Sanitize): M23 -> M01 -> M02
    - Phase B (Discover & Map): M03 -> M04 -> M05
    - Phase C (Analyze, bounded concurrency pool e.g. 4): M06, M07, M08, M09, M10, M11, M12, M13
    - Phase D (Verify & Score): M14 -> M15 -> M16 -> M17 -> M18 -> M19 -> M20
    - Phase E (Report & Persist): M21 -> M22 -> M23 (`destroySandbox` in `finally`)
  - Enforce per-module timeout (30s–60s) and scan-level `AbortSignal`.
  - Persist per-module `module_runs` status (`queued`, `running`, `completed`, `partial`, `failed`, `timed_out`) for UI observability.
- **Input:** `OrchestrateScanInput { tenantContext, scanId, projectId, sourceInput, scanConfig }`
- **Output:** `EngineResult<SecurityScanOutput>`
- **Dependencies:** DI-injected instances of M01–M23, `IModuleRunRepository`, `ILogger`, `IClock`.
- **Security Considerations:** Guarantees `M23.destroySandbox` executes in `finally` even on cancellation, timeout, or unhandled analyzer error; ensures tenant context flows unchanged to every module.
- **Failure Handling:** Failure in Phase A aborts scan safely; failure in a single Phase C analyzer marks that module `failed` and proceeds with remaining analyzers while flagging score confidence as `degraded`.
- **Unit Test Requirements:** DAG ordering verification with mocked modules; Phase C single-module timeout isolation; guaranteed M23 cleanup on simulated M07 throw; abort signal propagation.
- **Integration Test Requirements:** Full 24-module orchestration against a realistic vulnerable + clean multi-file repository fixture, verifying all 24 `module_runs` rows persisted and sandbox directory fully removed afterward.
