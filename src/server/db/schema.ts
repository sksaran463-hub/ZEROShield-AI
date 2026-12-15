import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  index,
  integer,
  jsonb,
  numeric,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

export const tenants = pgTable(
  'tenants',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    workspaceRef: text('workspace_ref').notNull().unique(),
    slug: text('slug').notNull().unique(),
    displayName: text('display_name').notNull(),
    isPersonal: boolean('is_personal').notNull().default(false),
    planTier: text('plan_tier').notNull().default('standard'),
    status: text('status').notNull().default('active'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    check('tenants_plan_tier_check', sql`${t.planTier} IN ('standard', 'pro', 'enterprise')`),
    check('tenants_status_check', sql`${t.status} IN ('active', 'suspended')`),
  ]
);

export const users = pgTable('users', {
  id: uuid('id').defaultRandom().primaryKey(),
  firebaseUid: text('firebase_uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name'),
  lastLoginAt: timestamp('last_login_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const tenantMemberships = pgTable(
  'tenant_memberships',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    memberRef: text('member_ref').notNull().unique(),
    role: text('role').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('idx_memberships_tenant_user').on(t.tenantId, t.userId),
    index('idx_memberships_user_id').on(t.userId),
    check('memberships_role_check', sql`${t.role} IN ('owner', 'admin', 'analyst', 'viewer')`),
  ]
);

export const workspaceInvitations = pgTable(
  'workspace_invitations',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    invitedEmail: text('invited_email').notNull(),
    role: text('role').notNull(),
    tokenHash: text('token_hash').notNull().unique(),
    invitedBy: uuid('invited_by')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    acceptedAt: timestamp('accepted_at', { withTimezone: true }),
    acceptedBy: uuid('accepted_by').references(() => users.id, { onDelete: 'set null' }),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('idx_invitations_tenant_status').on(t.tenantId, t.expiresAt),
    check('invitations_role_check', sql`${t.role} IN ('admin', 'analyst', 'viewer')`),
  ]
);

export const projects = pgTable(
  'projects',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    description: text('description'),
    repositoryUrl: text('repository_url'),
    defaultBranch: text('default_branch').notNull().default('main'),
    createdBy: uuid('created_by')
      .notNull()
      .references(() => users.id),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('idx_projects_tenant_name').on(t.tenantId, t.name),
    index('idx_projects_tenant').on(t.tenantId, t.createdAt),
  ]
);

export const projectSnapshots = pgTable(
  'project_snapshots',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    sourceType: text('source_type').notNull().default('archive_upload'),
    archiveFormat: text('archive_format').notNull(),
    archiveSha256: text('archive_sha256').notNull(),
    compressedBytes: bigint('compressed_bytes', { mode: 'number' }).notNull(),
    uncompressedBytes: bigint('uncompressed_bytes', { mode: 'number' }).notNull(),
    fileCount: integer('file_count').notNull(),
    excludedFileCount: integer('excluded_file_count').notNull().default(0),
    excludedReasons: jsonb('excluded_reasons').notNull().default({}),
    originalFilenameSafe: text('original_filename_safe'),
    storageObjectKey: text('storage_object_key'),
    ingestionStatus: text('ingestion_status').notNull().default('completed'),
    ingestionErrorCode: text('ingestion_error_code'),
    ingestionErrorMessageSafe: text('ingestion_error_message_safe'),
    languageSummary: jsonb('language_summary').notNull().default([]),
    frameworkSummary: jsonb('framework_summary').notNull().default([]),
    createdBy: uuid('created_by')
      .notNull()
      .references(() => users.id),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('idx_snapshots_tenant_project').on(t.tenantId, t.projectId, t.createdAt),
    check('snapshots_source_type_check', sql`${t.sourceType} IN ('archive_upload')`),
    check('snapshots_archive_format_check', sql`${t.archiveFormat} IN ('zip', 'tar.gz')`),
    check(
      'snapshots_ingestion_status_check',
      sql`${t.ingestionStatus} IN ('pending', 'completed', 'failed')`
    ),
  ]
);

export const scans = pgTable(
  'scans',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    snapshotId: uuid('snapshot_id').references(() => projectSnapshots.id, { onDelete: 'set null' }),
    triggeredBy: uuid('triggered_by')
      .notNull()
      .references(() => users.id),
    status: text('status').notNull(),
    scanConfig: jsonb('scan_config').notNull().default({}),
    securityScore: numeric('security_score', { precision: 5, scale: 2 }),
    securityGrade: text('security_grade'),
    scoreConfidence: text('score_confidence'),
    findingsSummary: jsonb('findings_summary').notNull().default({}),
    deltaSummary: jsonb('delta_summary'),
    errorCode: text('error_code'),
    errorMessageSafe: text('error_message_safe'),
    startedAt: timestamp('started_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('idx_scans_tenant_project').on(t.tenantId, t.projectId, t.createdAt),
    index('idx_scans_status').on(t.tenantId, t.status),
    check(
      'scans_status_check',
      sql`${t.status} IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')`
    ),
  ]
);

export const engineRuns = pgTable(
  'engine_runs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    scanId: uuid('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    engineId: text('engine_id').notNull(),
    status: text('status').notNull(),
    durationMs: integer('duration_ms'),
    warnings: jsonb('warnings').notNull().default([]),
    startedAt: timestamp('started_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
  },
  (t) => [
    uniqueIndex('idx_engine_runs_scan_engine').on(t.scanId, t.engineId),
    check('engine_runs_engine_id_check', sql`${t.engineId} IN ('E01', 'E02', 'E03', 'E04', 'E05', 'E06')`),
    check(
      'engine_runs_status_check',
      sql`${t.status} IN ('queued', 'running', 'completed', 'partial', 'failed', 'skipped')`
    ),
  ]
);

export const moduleRuns = pgTable(
  'module_runs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    scanId: uuid('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    moduleId: text('module_id').notNull(),
    moduleName: text('module_name').notNull(),
    phase: text('phase').notNull(),
    status: text('status').notNull(),
    durationMs: integer('duration_ms'),
    candidatesEmitted: integer('candidates_emitted').notNull().default(0),
    warnings: jsonb('warnings').notNull().default([]),
    startedAt: timestamp('started_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
  },
  (t) => [
    uniqueIndex('idx_module_runs_scan_module').on(t.scanId, t.moduleId),
    index('idx_module_runs_scan').on(t.tenantId, t.scanId),
    check('module_runs_module_id_check', sql`${t.moduleId} ~ '^M(0[1-9]|1[0-9]|2[0-4])$'`),
    check(
      'module_runs_phase_check',
      sql`${t.phase} IN ('A_INGEST', 'B_DISCOVER', 'C_ANALYZE', 'D_VERIFY', 'E_REPORT')`
    ),
    check(
      'module_runs_status_check',
      sql`${t.status} IN ('queued', 'running', 'completed', 'partial', 'failed', 'timed_out', 'skipped')`
    ),
  ]
);

export const findings = pgTable(
  'findings',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    scanId: uuid('scan_id')
      .notNull()
      .references(() => scans.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    fingerprintHash: text('fingerprint_hash').notNull(),
    sourceModuleId: text('source_module_id').notNull(),
    contributingModules: text('contributing_modules').array().notNull().default(sql`'{}'::text[]`),
    category: text('category').notNull(),
    ruleId: text('rule_id').notNull(),
    title: text('title').notNull(),
    description: text('description').notNull(),
    cweId: text('cwe_id'),
    owaspCategory: text('owasp_category'),
    severity: text('severity').notNull(),
    confidenceScore: numeric('confidence_score', { precision: 4, scale: 3 }).notNull(),
    confidenceTier: text('confidence_tier').notNull(),
    cvssVersion: text('cvss_version').notNull().default('3.1'),
    cvssVector: text('cvss_vector').notNull(),
    cvssBaseScore: numeric('cvss_base_score', { precision: 3, scale: 1 }).notNull(),
    relativeFilePath: text('relative_file_path').notNull(),
    startLine: integer('start_line').notNull(),
    endLine: integer('end_line').notNull(),
    triageStatus: text('triage_status').notNull().default('open'),
    historyStatus: text('history_status').notNull().default('new'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('idx_findings_scan_fp').on(t.scanId, t.fingerprintHash),
    index('idx_findings_scan_severity').on(t.tenantId, t.scanId, t.severity),
    index('idx_findings_project_fp').on(t.tenantId, t.projectId, t.fingerprintHash),
  ]
);

export const findingEvidence = pgTable(
  'finding_evidence',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    findingId: uuid('finding_id')
      .notNull()
      .references(() => findings.id, { onDelete: 'cascade' }),
    relativeFilePath: text('relative_file_path').notNull(),
    startLine: integer('start_line').notNull(),
    endLine: integer('end_line').notNull(),
    startCol: integer('start_col'),
    endCol: integer('end_col'),
    redactedSnippet: text('redacted_snippet').notNull(),
    snippetSha256: text('snippet_sha256').notNull(),
    secretFingerprintSha256: text('secret_fingerprint_sha256'),
    deterministicProof: jsonb('deterministic_proof').notNull().default({}),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('idx_evidence_finding').on(t.tenantId, t.findingId)]
);

export const codeIntelligenceRuns = pgTable(
  'code_intelligence_runs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    snapshotId: uuid('snapshot_id')
      .notNull()
      .references(() => projectSnapshots.id, { onDelete: 'cascade' }),
    triggeredBy: uuid('triggered_by')
      .notNull()
      .references(() => users.id),
    status: text('status').notNull(),
    durationMs: integer('duration_ms'),
    warnings: jsonb('warnings').notNull().default([]),
    errorCode: text('error_code'),
    errorMessageSafe: text('error_message_safe'),
    startedAt: timestamp('started_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index('idx_ci_runs_tenant_snapshot').on(t.tenantId, t.snapshotId, t.createdAt),
    check(
      'ci_runs_status_check',
      sql`${t.status} IN ('queued', 'running', 'completed', 'partial', 'failed')`
    ),
  ]
);

export const codeIntelligenceArtifacts = pgTable(
  'code_intelligence_artifacts',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    scanId: uuid('scan_id')
      .unique()
      .references(() => scans.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    snapshotId: uuid('snapshot_id')
      .notNull()
      .references(() => projectSnapshots.id, { onDelete: 'cascade' }),
    analysisRunId: uuid('analysis_run_id')
      .unique()
      .references(() => codeIntelligenceRuns.id, { onDelete: 'cascade' }),
    symbolCount: integer('symbol_count').notNull().default(0),
    entryPoints: jsonb('entry_points').notNull().default([]),
    dependencyGraph: jsonb('dependency_graph').notNull().default({}),
    complexityHotspots: jsonb('complexity_hotspots').notNull().default([]),
    architectureSummary: text('architecture_summary'),
    projectOverview: jsonb('project_overview').notNull().default({}),
    fileInventorySummary: jsonb('file_inventory_summary').notNull().default({}),
    languageDistribution: jsonb('language_distribution').notNull().default({}),
    frameworkDetections: jsonb('framework_detections').notNull().default({}),
    dependencyManifests: jsonb('dependency_manifests').notNull().default([]),
    directoryMap: jsonb('directory_map').notNull().default({}),
    architectureClassification: jsonb('architecture_classification').notNull().default({}),
    detectionConfidence: jsonb('detection_confidence').notNull().default({}),
    limitationsAndExclusions: jsonb('limitations_and_exclusions').notNull().default({}),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('idx_ci_artifacts_snapshot').on(t.tenantId, t.snapshotId, t.createdAt)]
);

export const debateSessions = pgTable('debate_sessions', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  scanId: uuid('scan_id')
    .notNull()
    .references(() => scans.id, { onDelete: 'cascade' }),
  findingId: uuid('finding_id')
    .notNull()
    .unique()
    .references(() => findings.id, { onDelete: 'cascade' }),
  prosecutorModel: text('prosecutor_model').notNull(),
  defenderModel: text('defender_model').notNull(),
  judgeModel: text('judge_model').notNull(),
  prosecutorArgument: jsonb('prosecutor_argument').notNull(),
  defenderArgument: jsonb('defender_argument').notNull(),
  judgeVerdict: text('judge_verdict').notNull(),
  judgeRationale: text('judge_rationale').notNull(),
  confidenceDelta: numeric('confidence_delta', { precision: 4, scale: 3 }).notNull(),
  tokenUsage: jsonb('token_usage').notNull().default({}),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const qaRuns = pgTable('qa_runs', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  scanId: uuid('scan_id')
    .notNull()
    .unique()
    .references(() => scans.id, { onDelete: 'cascade' }),
  testInventory: jsonb('test_inventory').notNull().default({}),
  staticPerfIssues: jsonb('static_perf_issues').notNull().default([]),
  redosRisks: jsonb('redos_risks').notNull().default([]),
  recommendedTestCases: jsonb('recommended_test_cases').notNull().default([]),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const intelligenceReports = pgTable('intelligence_reports', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  scanId: uuid('scan_id')
    .notNull()
    .unique()
    .references(() => scans.id, { onDelete: 'cascade' }),
  executiveSummary: text('executive_summary').notNull(),
  riskHotspots: jsonb('risk_hotspots').notNull().default([]),
  complianceMatrix: jsonb('compliance_matrix').notNull().default({}),
  sarifPayload: jsonb('sarif_payload').notNull(),
  markdownExport: text('markdown_export').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const improvementPlans = pgTable('improvement_plans', {
  id: uuid('id').defaultRandom().primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  scanId: uuid('scan_id')
    .notNull()
    .unique()
    .references(() => scans.id, { onDelete: 'cascade' }),
  advisoryOnly: boolean('advisory_only').notNull().default(true),
  prioritizedActions: jsonb('prioritized_actions').notNull().default([]),
  patchProposals: jsonb('patch_proposals').notNull().default([]),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    actorUserId: uuid('actor_user_id').references(() => users.id, { onDelete: 'set null' }),
    action: text('action').notNull(),
    resourceType: text('resource_type').notNull(),
    resourceId: uuid('resource_id'),
    metadataSafe: jsonb('metadata_safe').notNull().default({}),
    requestId: text('request_id').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index('idx_audit_tenant_time').on(t.tenantId, t.createdAt)]
);

export const tenantsRelations = relations(tenants, ({ many }) => ({
  memberships: many(tenantMemberships),
  invitations: many(workspaceInvitations),
  projects: many(projects),
  auditLogs: many(auditLogs),
}));

export const usersRelations = relations(users, ({ many }) => ({
  memberships: many(tenantMemberships),
}));

export const tenantMembershipsRelations = relations(tenantMemberships, ({ one }) => ({
  tenant: one(tenants, {
    fields: [tenantMemberships.tenantId],
    references: [tenants.id],
  }),
  user: one(users, {
    fields: [tenantMemberships.userId],
    references: [users.id],
  }),
}));
