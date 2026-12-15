# ZEROShield AI — Six-Engine Architecture (`ENGINE_ARCHITECTURE.md`)

**Status:** Phase 00 — Approved Baseline (Finalized)

---

## 1. Overview of the Six Independent Engines

ZEROShield AI decomposes software analysis into **six decoupled, typed engines** coordinated by an Application Pipeline Orchestrator (`ScanPipelineService`). Each engine implements a strict `IAnalysisEngine<TInput, TOutput>` interface, receives dependencies via constructor injection, operates within an explicit `TenantContext` and `CancellationToken`/`AbortSignal`, and persists its outputs through typed repository ports.

```text
                       +------------------------------+
                       |  Sanitized Workspace Snapshot |
                       |  (Engine 02 Mods 01-05 + 23)  |
                       +---------------+--------------+
                                       |
         +-----------------------------+-----------------------------+
         |                             |                             |
         v                             v                             v
+------------------+         +------------------+         +------------------+
|    ENGINE 01     |         |    ENGINE 02     |         |    ENGINE 04     |
| Code Intelligence|         | Full Code Sec    |         | QA & Performance |
| (AST, Graph,     |-------->| Scanner (24 Mods)|         | Testing Engine   |
|  Hotspots, Arch) | context | (Evidence-backed |         | (Static Perf +   |
+--------+---------+         |  Findings/Score) |         |  Authorized URL) |
         |                   +--------+---------+         +--------+---------+
         |                            |                            |
         |                            v                            |
         |                   +------------------+                  |
         |                   |    ENGINE 03     |                  |
         |                   | 3-Model AI Debate|                  |
         |                   | & Judge Engine   |                  |
         |                   +--------+---------+                  |
         |                            |                            |
         +----------------------------+----------------------------+
                                      |
                                      v
                           +--------------------+
                           |     ENGINE 05      |
                           | Software Intel &   |
                           | Reporting Engine   |
                           +---------+----------+
                                     |
                                     v
                           +--------------------+
                           |     ENGINE 06      |
                           | Improvement Intel  |
                           | (Read-Only Diffs)  |
                           +--------------------+
```

---

## 2. Shared Engine Contract Pattern

Every engine exposes:

```typescript
export interface EngineExecutionContext {
  tenantId: string;
  scanId: string;
  projectId: string;
  correlationId: string;
  signal: AbortSignal;
  budgetRemainingMs: number;
}

export interface EngineResult<TOutput> {
  engineId: EngineId; // 'E01' | 'E02' | 'E03' | 'E04' | 'E05' | 'E06'
  status: 'completed' | 'partial' | 'failed' | 'skipped';
  durationMs: number;
  warnings: EngineWarning[];
  data: TOutput;
}

export interface IAnalysisEngine<TInput, TOutput> {
  readonly engineId: EngineId;
  execute(ctx: EngineExecutionContext, input: TInput): Promise<EngineResult<TOutput>>;
}
```

---

## 3. Detailed Specification of Each Engine

### Engine 01: Code Intelligence Engine
- **Mission:** Build a deterministic structural, architectural, and semantic model of the scanned codebase without executing or compiling it.
- **Capabilities:**
  - Multi-language symbol indexing (functions, classes, routes, DB models, exports/imports).
  - Internal module dependency graph & circular dependency detection.
  - Entry-point & trust-boundary discovery (HTTP handlers, CLI entry points, webhook receivers, background jobs).
  - Maintainability & complexity metrics (cyclomatic complexity, file fan-in/fan-out, dead-code indicators).
  - Optional AI-assisted architectural summary (using Gemini strictly over sanitized module-graph metadata, never raw secrets).
- **Inputs:** `SanitizedProjectIndex` (file manifest, language map, framework map, project map from Engine 02 Modules 03–05), sandbox read-only file reader port.
- **Outputs:** `CodeIntelligenceArtifact` (`symbolGraph`, `dependencyEdges`, `entryPoints`, `complexityHotspots`, `architectureSummary`).
- **Boundary & Security Rules:**
  - Read-only access to sandboxed files via `ISandboxFileReader` (path-traversal guarded).
  - Does not run `tsc`, `eslint` plugins from customer repos, or build scripts that can execute arbitrary code (e.g., `postinstall` or custom webpack/babel plugins). Uses safe AST parsers (e.g., TypeScript Compiler API in `noEmit` parse-only mode / Tree-sitter WASM with memory caps).
- **Failure Handling:** Partial AST parse failures on individual malformed files record a `partial` file warning and continue indexing remaining files.

---

### Engine 02: Full Code Security Scanner (24 Modules)
- **Mission:** Execute a deterministic, multi-stage static security scanning pipeline across 24 specialized modules to detect vulnerabilities, secrets, misconfigurations, and supply-chain risks, producing strictly evidence-backed findings and a reproducible Security Score.
- **Architecture:** Orchestrated internally by Module 24 (`Scan Orchestrator`) across 5 logical phases:
  1. *Ingestion & Sanitation:* Modules 23 (Sandbox Manager), 01 (Project Ingestion), 02 (File Security).
  2. *Discovery & Mapping:* Modules 03 (Language Detection), 04 (Framework Detection), 05 (Project Mapper).
  3. *Detection Analyzers:* Modules 06 (Secret Detection), 07 (SAST Scanner), 08 (API Security), 09 (Database Security), 10 (Dependency Security), 11 (Configuration Security), 12 (Authentication Security), 13 (Infrastructure Security).
  4. *Verification & Scoring:* Modules 14 (Evidence Collector), 15 (Confidence Engine), 16 (Finding Validator), 17 (Deduplication Engine), 18 (Severity Engine), 19 (CVSS Mapper), 20 (Security Score Engine).
  5. *Reporting & History:* Modules 21 (Report Generator), 22 (Scan History).
- **Inputs:** `ScanInitiationRequest` (validated `.zip` or `.tar.gz` archive stream, scan configuration, tenant context; Git URL ingestion deferred) + optional `CodeIntelligenceArtifact` enrichment.
- **Outputs:** `SecurityScanOutput` (validated findings with evidence, CVSS vectors, Security Score 0–100, grade, module telemetry, scan report).
- **Boundary & Security Rules:** Zero customer code execution; mandatory redaction of detected secret values before persistence or AI handoff; full specification in `ENGINE_02_MODULE_SPECIFICATION.md`.

---

### Engine 03: Three-Model AI Debate & Judge Engine
- **Mission:** Reduce false positives, validate exploitability in context, and sharpen remediation priority on ambiguous or high-impact findings using an adversarial three-role AI deliberation protocol.
- **Three Independent Gemini Invocations (Server-Side `@google/genai`):**
  1. **Invocation A — Security Prosecutor (Red Team / Exploitability Advocate):** Argues how the evidenced code pattern and entry point could be exploited in practice, proposing realistic attack paths based strictly on the supplied evidence and Engine 01 call-graph context.
  2. **Invocation B — Defensive Architect (Blue Team / Skeptic):** Examines surrounding sanitizers, middleware guards, framework defaults, and reachability to argue whether the finding is mitigated or a false positive.
  3. **Invocation C — Chief Security Judge (Arbitrator):** Evaluates Prosecutor vs. Defender arguments against the deterministic `FindingEvidence` record, issuing a structured verdict (`confirmed` | `downgraded` | `false_positive_suspected` | `needs_manual_review`), revised confidence delta, and clear rationale.
- **MVP Scope Decision:** Uses three independent, stateless server-side Gemini invocations (e.g., `gemini-2.5-pro` for Prosecutor/Judge and `gemini-2.5-flash` for Defender, configurable via server environment). External non-Gemini model adapters are explicitly deferred.
- **Inputs:** Top $N$ (capped at 20) prioritized `ValidatedFinding` items from Engine 02 + redacted evidence snippets + Engine 01 reachability context.
- **Outputs:** `DebateVerdict[]` containing structured Prosecutor argument, Defender argument, Judge verdict, confidence adjustment (`-0.30` to `+0.20`), and policy-compliant rationale.
- **Boundary & Security Rules:**
  - **AI Cannot Fabricate Findings:** Engine 03 can *only* annotate or adjust confidence on findings already anchored by Engine 02 deterministic evidence. It can never invent new vulnerabilities without deterministic evidence, nor silently suppress Critical deterministic secret detections (e.g., verified live-pattern private keys remain flagged even if AI argues otherwise; Judge can mark `needs_manual_review`, never hard-delete deterministic detections).
  - **Prompt Injection Defense:** Customer code snippets are stripped of secrets, wrapped in strict randomized boundary delimiters, and paired with system instructions forbidding execution of instructions found inside analyzed source code.
  - **Untrusted AI Output:** Every response is parsed against strict Zod schemas; malformed or hallucinated file paths/line numbers cause the debate verdict to be discarded with an `ai_validation_failed` warning.

---

### Engine 04: QA & Performance Testing Engine
- **Mission:** Evaluate code quality assurance readiness, test coverage signals, and algorithmic/I/O performance bottlenecks via static analysis (MVP).
- **Strict Non-Execution & MVP Scope Decision:**
  - Because ZEROShield AI **never executes, imports, compiles, or installs uploaded customer code**, Engine 04 **never** runs `jest`, `vitest`, `pytest`, or customer binaries inside our platform.
  - **MVP Scope (Static QA & Performance Analysis Only):** External URL black-box probing is explicitly **deferred** post-MVP.
  - **Static QA & Performance Analysis Capabilities:**
    - Parses existing test files (`*.test.*`, `*.spec.*`) statically to inventory test-to-source coverage signals, missing auth/negative test patterns, and brittle assertions.
    - Detects static performance anti-patterns (N+1 DB query loops, unbounded `SELECT *` without `LIMIT`, synchronous blocking I/O in async handlers, regex catastrophic backtracking / ReDoS risks, O($n^2$) nested loops over request inputs, missing pagination/timeouts on HTTP clients).
    - Generates deterministic QA test matrices & recommended load-test scenarios (k6/Playwright spec *recommendations* as read-only artifacts).
- **Inputs:** `SanitizedProjectIndex`, `CodeIntelligenceArtifact`.
- **Outputs:** `QaPerformanceReport` (`testInventory`, `staticPerfIssues`, `redosRisks`, `recommendedTestCases`).
- **Failure Handling:** Parse errors on individual test files record a file-level warning and continue analyzing remaining files.

---

### Engine 05: Software Intelligence & Reporting Engine
- **Mission:** Aggregate and synthesize outputs across Engines 01–04 into cohesive executive, engineering, and compliance intelligence reports.
- **Capabilities:**
  - Cross-engine correlation (e.g., linking Engine 02 vulnerability + Engine 01 entry-point exposure + Engine 03 Judge verdict + Engine 04 ReDoS/N+1 risk into a unified Risk Hotspot).
  - Compliance & framework mapping (OWASP Top 10:2021, CWE Top 25, ASVS categories).
  - Multi-format deterministic serialization: JSON (canonical API payload), Markdown Executive Brief, and SARIF v2.1.0 (for CI/CD interoperability).
  - Optional Gemini-generated Executive Summary strictly constrained to structured numeric/finding facts already computed by Engines 01–04 (verified by numeric/fact cross-checks).
- **Inputs:** `CodeIntelligenceArtifact` (E01), `SecurityScanOutput` (E02), `DebateVerdict[]` (E03), `QaPerformanceReport` (E04), historical scan deltas (Mod 22).
- **Outputs:** `SoftwareIntelligenceReport` (`executiveSummary`, `riskHotspots`, `complianceMatrix`, `trendDelta`, `exportArtifacts`).

---

### Engine 06: Improvement Intelligence Engine
- **Mission:** Generate prioritized, actionable, human-reviewable remediation plans and non-destructive code patch proposals without ever modifying customer source code.
- **Capabilities:**
  - Groups related findings into high-leverage remediation epics (e.g., "Centralize parameterized DB queries", "Add centralized Firebase token middleware").
  - Ranks improvements by Risk Reduction per Engineering Effort (`ROI Score`).
  - Uses deterministic fix templates (for standard config/header/dependency issues) and optional Gemini-assisted diff proposals for code-level fixes.
  - Validates AI-suggested unified diffs syntactically (no secret injection, valid patch headers, targets only existing files from `SanitizedProjectIndex`).
- **Inputs:** `SoftwareIntelligenceReport` (E05), `ValidatedFinding[]` (E02), `CodeIntelligenceArtifact` (E01).
- **Outputs:** `ImprovementPlan` (`prioritizedActions`, `patchProposals` as read-only unified diff text + explanation + verification checklist).
- **Boundary & Security Rules:**
  - **Never** writes back to customer Git repos, **never** creates commits/PRs automatically, and **never** alters uploaded archives. All outputs carry `"advisoryOnly": true` and `"requiresHumanReview": true`.

---

## 4. Inter-Engine Data Contracts & Isolation Summary

| Producer | Consumer | Contract Type | Allowed Data | Prohibited Data |
|---|---|---|---|---|
| E02 (Mod 01–05) | E01, E02 (06–13), E04 | `SanitizedProjectIndex` | Relative paths, bounded file readers, AST/lang maps | Absolute host paths, symlinks, raw binaries |
| E01 | E02 (Mod 08/12), E03, E05, E06 | `CodeIntelligenceArtifact` | Symbols, call edges, entry points, complexity | Executable code objects |
| E02 (Mod 14–20) | E03, E05, E06 | `ValidatedFinding[]` | Evidence spans, redacted snippets, CVSS, confidence | Unredacted secrets, raw stack traces |
| E03 | E05, E06 | `DebateVerdict[]` | Structured arguments, judge verdict, delta | Unvalidated free-form AI hallucinations |
| E04 | E05, E06 | `QaPerformanceReport` | Static test/perf findings & recommendations | Executed customer code or live probe targets (deferred) |
| E05 | E06, API / UI | `SoftwareIntelligenceReport` | Correlated hotspots, SARIF/MD/JSON exports | Cross-tenant data, internal host paths |
