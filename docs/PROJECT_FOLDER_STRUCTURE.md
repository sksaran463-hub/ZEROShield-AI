# ZEROShield AI — Target Project Folder Structure (`PROJECT_FOLDER_STRUCTURE.md`)

**Status:** Phase 00 — Approved Baseline (Finalized)

---

## 1. Repository Layout

```text
/
├── docs/                                   # Phase 00+ Architecture & Design Documentation
│   ├── SYSTEM_ARCHITECTURE.md
│   ├── ENGINE_ARCHITECTURE.md
│   ├── ENGINE_02_MODULE_SPECIFICATION.md
│   ├── DATABASE_SCHEMA.md
│   ├── API_CONTRACT.md
│   ├── SECURITY_THREAT_MODEL.md
│   ├── PROJECT_FOLDER_STRUCTURE.md
│   ├── DEVELOPMENT_ROADMAP.md
│   ├── TESTING_STRATEGY.md
│   └── ARCHITECTURE_DECISIONS.md
│
├── server.ts                               # Express entry point (mounts /api/v1 + Vite dev / dist static)
├── index.html
├── metadata.json
├── package.json
├── tsconfig.json
├── vite.config.ts
├── vitest.config.ts                        # Vitest unit & integration test configuration
├── .env.example
│
├── src/
│   ├── main.tsx                            # React entry point
│   ├── App.tsx                             # Root router & auth provider shell
│   ├── index.css                           # Tailwind CSS v4 global stylesheet
│   │
│   ├── shared/                             # Isomorphic Zod contracts & pure types (zero secrets/Node APIs)
│   │   └── contracts/
│   │       ├── common.ts                   # Pagination, ErrorEnvelope, EngineId, ModuleId
│   │       ├── auth.ts                     # TenantRole, WorkspaceSummary, UserProfile
│   │       ├── workspace.ts                # Workspace create, invitation, member role, audit log schemas
│   │       ├── project.ts                  # Project Zod schemas (probe targets deferred)
│   │       ├── scan.ts                     # ScanConfig, ScanStatus, ModuleRun, EngineRun
│   │       ├── finding.ts                  # ValidatedFinding, FindingEvidence, CVSS, TriagePatch
│   │       ├── intelligence.ts             # E01 & E05 contract schemas
│   │       ├── debate.ts                   # E03 DebateSession schemas
│   │       ├── qa.ts                       # E04 QaPerformanceReport schemas
│   │       └── improvement.ts              # E06 ImprovementPlan & PatchProposal schemas
│   │
│   ├── client/                             # React + TypeScript Frontend
│   │   ├── api/                            # Typed fetch wrapper + Zod response validation
│   │   ├── auth/                           # Firebase Web SDK auth context & token attachment
│   │   ├── components/                     # Reusable UI primitives & domain widgets
│   │   ├── hooks/                          # Data-fetching & polling hooks
│   │   └── pages/                          # Dashboard, Projects, ScanDetail, Findings, Debate, QA, Reports, Roadmap
│   │
│   └── server/                             # Node.js + TypeScript Backend
│       ├── app.ts                          # Express app factory (testable without listening)
│       ├── container.ts                    # Composition root / Dependency Injection container
│       ├── config/                         # Env validation (Zod), operational limits & timeouts
│       ├── middleware/                     # Correlation ID, security headers, rate limit, Firebase auth, TenantContext, Zod, error sanitizer
│       ├── routes/                         # Express /api/v1 routers (health, me, workspaces, invitations, projects, audit)
│       ├── services/                       # Application services (UserProvisioningService, WorkspaceService, InvitationService, ProjectService, AuditService)
│       ├── db/                             # PostgreSQL pool, Drizzle ORM, RLS transaction helper, migrations, repositories
│       │   ├── index.ts                    # pg.Pool (Object Method) + drizzle(pool, { schema })
│       │   ├── schema.ts                   # Drizzle pgTable schema definitions
│       │   ├── drizzle.config.ts           # Drizzle Kit config (SQL_ADMIN_USER)
│       │   ├── rls.ts                      # withTenantTransaction(tenantId, fn) using set_config(..., true)
│       │   ├── migrations/                 # Versioned SQL migrations + FORCE ROW LEVEL SECURITY policies
│       │   └── repositories/               # Tenant-scoped Drizzle repositories
│       ├── ai/                             # Server-side Gemini Gateway (@google/genai) + prompt-injection sanitizer
│       └── engines/
│           ├── contracts/                  # Internal engine I/O interfaces & IAnalysisEngine
│           ├── engine01-code-intelligence/ # Engine 01: AST symbol indexer, dep graph, hotspots
│           ├── engine02-security-scanner/  # Engine 02: 24 strictly separated modules
│           │   ├── contracts.ts
│           │   ├── m01-project-ingestion/
│           │   ├── m02-file-security/
│           │   ├── m03-language-detection/
│           │   ├── m04-framework-detection/
│           │   ├── m05-project-mapper/
│           │   ├── m06-secret-detection/
│           │   ├── m07-sast-scanner/
│           │   ├── m08-api-security/
│           │   ├── m09-database-security/
│           │   ├── m10-dependency-security/
│           │   ├── m11-configuration-security/
│           │   ├── m12-authentication-security/
│           │   ├── m13-infrastructure-security/
│           │   ├── m14-evidence-collector/
│           │   ├── m15-confidence-engine/
│           │   ├── m16-finding-validator/
│           │   ├── m17-deduplication-engine/
│           │   ├── m18-severity-engine/
│           │   ├── m19-cvss-mapper/
│           │   ├── m20-security-score-engine/
│           │   ├── m21-report-generator/
│           │   ├── m22-scan-history/
│           │   ├── m23-sandbox-manager/
│           │   └── m24-scan-orchestrator/
│           ├── engine03-ai-debate-judge/   # Engine 03: Prosecutor, Defender, Chief Judge
│           ├── engine04-qa-performance/    # Engine 04: Static QA/Perf + SSRF-safe Probe adapter
│           ├── engine05-reporting/         # Engine 05: Cross-engine synthesis & SARIF/MD/JSON
│           └── engine06-improvement/       # Engine 06: Prioritized remediation & read-only diffs
│
└── tests/
    ├── unit/                               # Fast, isolated Vitest suites mirroring src/server/engines/*
    ├── integration/                        # API + PostgreSQL RLS + 24-module pipeline tests
    └── fixtures/                           # Synthetic vulnerable & hardened codebases (never executed)
```

---

## 2. Boundary Enforcement Rules
- `src/shared/` MUST NEVER import from `src/server/` or `src/client/`.
- `src/client/` MUST NEVER import from `src/server/` or `@google/genai` or `firebase-admin`.
- Engine 02 modules (`m01`–`m24`) communicate exclusively via typed contracts in `engine02-security-scanner/contracts.ts` and `src/shared/contracts/`, never reaching across into another module's private files.
- Only `m23-sandbox-manager` may invoke Node `fs` on extracted scan workspaces.
