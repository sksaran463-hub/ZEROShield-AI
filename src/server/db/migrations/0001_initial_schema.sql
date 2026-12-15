-- ZEROShield AI — Migration 0001: Core Schema
-- Matches DATABASE_SCHEMA.md and src/server/db/schema.ts

CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_ref TEXT NOT NULL UNIQUE,
  slug TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  is_personal BOOLEAN NOT NULL DEFAULT FALSE,
  plan_tier TEXT NOT NULL DEFAULT 'standard' CHECK (plan_tier IN ('standard', 'pro', 'enterprise')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  firebase_uid TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  display_name TEXT,
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_memberships (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  member_ref TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (tenant_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_memberships_user_id ON tenant_memberships(user_id);

CREATE TABLE IF NOT EXISTS workspace_invitations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  invited_email TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
  token_hash TEXT NOT NULL UNIQUE,
  invited_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  accepted_at TIMESTAMPTZ,
  accepted_by UUID REFERENCES users(id) ON DELETE SET NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_invitations_tenant_status ON workspace_invitations(tenant_id, expires_at DESC);

CREATE TABLE IF NOT EXISTS projects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT,
  repository_url TEXT,
  default_branch TEXT NOT NULL DEFAULT 'main',
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS idx_projects_tenant ON projects(tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS project_snapshots (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source_type TEXT NOT NULL DEFAULT 'archive_upload' CHECK (source_type IN ('archive_upload')),
  archive_format TEXT NOT NULL CHECK (archive_format IN ('zip', 'tar.gz')),
  archive_sha256 TEXT NOT NULL,
  compressed_bytes BIGINT NOT NULL CHECK (compressed_bytes >= 0),
  uncompressed_bytes BIGINT NOT NULL CHECK (uncompressed_bytes >= 0),
  file_count INTEGER NOT NULL CHECK (file_count >= 0),
  language_summary JSONB NOT NULL DEFAULT '[]'::jsonb,
  framework_summary JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_snapshots_tenant_project ON project_snapshots(tenant_id, project_id, created_at DESC);

CREATE TABLE IF NOT EXISTS scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  snapshot_id UUID REFERENCES project_snapshots(id) ON DELETE SET NULL,
  triggered_by UUID NOT NULL REFERENCES users(id),
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
  scan_config JSONB NOT NULL DEFAULT '{}'::jsonb,
  security_score NUMERIC(5, 2) CHECK (security_score >= 0 AND security_score <= 100),
  security_grade TEXT CHECK (security_grade IN ('A', 'B', 'C', 'D', 'F')),
  score_confidence TEXT CHECK (score_confidence IN ('high', 'degraded')),
  findings_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  delta_summary JSONB,
  error_code TEXT,
  error_message_safe TEXT,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scans_tenant_project ON scans(tenant_id, project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(tenant_id, status);

CREATE TABLE IF NOT EXISTS engine_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  engine_id TEXT NOT NULL CHECK (engine_id IN ('E01', 'E02', 'E03', 'E04', 'E05', 'E06')),
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'skipped')),
  duration_ms INTEGER CHECK (duration_ms >= 0),
  warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  UNIQUE (scan_id, engine_id)
);

CREATE TABLE IF NOT EXISTS module_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  module_id TEXT NOT NULL CHECK (module_id ~ '^M(0[1-9]|1[0-9]|2[0-4])$'),
  module_name TEXT NOT NULL,
  phase TEXT NOT NULL CHECK (phase IN ('A_INGEST', 'B_DISCOVER', 'C_ANALYZE', 'D_VERIFY', 'E_REPORT')),
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'timed_out', 'skipped')),
  duration_ms INTEGER CHECK (duration_ms >= 0),
  candidates_emitted INTEGER NOT NULL DEFAULT 0,
  warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  UNIQUE (scan_id, module_id)
);
CREATE INDEX IF NOT EXISTS idx_module_runs_scan ON module_runs(tenant_id, scan_id);

CREATE TABLE IF NOT EXISTS findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  fingerprint_hash TEXT NOT NULL,
  source_module_id TEXT NOT NULL,
  contributing_modules TEXT[] NOT NULL DEFAULT '{}',
  category TEXT NOT NULL CHECK (category IN (
    'secret', 'sast', 'api_security', 'database_security',
    'dependency_security', 'configuration_security',
    'authentication_security', 'infrastructure_security'
  )),
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  cwe_id TEXT,
  owasp_category TEXT,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  confidence_score NUMERIC(4, 3) NOT NULL CHECK (confidence_score >= 0 AND confidence_score <= 1),
  confidence_tier TEXT NOT NULL CHECK (confidence_tier IN ('high', 'medium', 'low')),
  cvss_version TEXT NOT NULL DEFAULT '3.1',
  cvss_vector TEXT NOT NULL,
  cvss_base_score NUMERIC(3, 1) NOT NULL CHECK (cvss_base_score >= 0 AND cvss_base_score <= 10),
  relative_file_path TEXT NOT NULL,
  start_line INTEGER NOT NULL CHECK (start_line >= 1),
  end_line INTEGER NOT NULL CHECK (end_line >= start_line),
  triage_status TEXT NOT NULL DEFAULT 'open' CHECK (triage_status IN ('open', 'acknowledged', 'false_positive', 'mitigated')),
  history_status TEXT NOT NULL DEFAULT 'new' CHECK (history_status IN ('new', 'persisting', 'resolved')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (scan_id, fingerprint_hash)
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_severity ON findings(tenant_id, scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_project_fp ON findings(tenant_id, project_id, fingerprint_hash);

CREATE TABLE IF NOT EXISTS finding_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  relative_file_path TEXT NOT NULL,
  start_line INTEGER NOT NULL CHECK (start_line >= 1),
  end_line INTEGER NOT NULL CHECK (end_line >= start_line),
  start_col INTEGER,
  end_col INTEGER,
  redacted_snippet TEXT NOT NULL,
  snippet_sha256 TEXT NOT NULL,
  secret_fingerprint_sha256 TEXT,
  deterministic_proof JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON finding_evidence(tenant_id, finding_id);

CREATE TABLE IF NOT EXISTS code_intelligence_artifacts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
  symbol_count INTEGER NOT NULL DEFAULT 0,
  entry_points JSONB NOT NULL DEFAULT '[]'::jsonb,
  dependency_graph JSONB NOT NULL DEFAULT '{}'::jsonb,
  complexity_hotspots JSONB NOT NULL DEFAULT '[]'::jsonb,
  architecture_summary TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS debate_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  finding_id UUID NOT NULL UNIQUE REFERENCES findings(id) ON DELETE CASCADE,
  prosecutor_model TEXT NOT NULL,
  defender_model TEXT NOT NULL,
  judge_model TEXT NOT NULL,
  prosecutor_argument JSONB NOT NULL,
  defender_argument JSONB NOT NULL,
  judge_verdict TEXT NOT NULL CHECK (judge_verdict IN ('confirmed', 'downgraded', 'false_positive_suspected', 'needs_manual_review')),
  judge_rationale TEXT NOT NULL,
  confidence_delta NUMERIC(4, 3) NOT NULL CHECK (confidence_delta >= -0.300 AND confidence_delta <= 0.200),
  token_usage JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS qa_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
  test_inventory JSONB NOT NULL DEFAULT '{}'::jsonb,
  static_perf_issues JSONB NOT NULL DEFAULT '[]'::jsonb,
  redos_risks JSONB NOT NULL DEFAULT '[]'::jsonb,
  recommended_test_cases JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS intelligence_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
  executive_summary TEXT NOT NULL,
  risk_hotspots JSONB NOT NULL DEFAULT '[]'::jsonb,
  compliance_matrix JSONB NOT NULL DEFAULT '{}'::jsonb,
  sarif_payload JSONB NOT NULL,
  markdown_export TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS improvement_plans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
  advisory_only BOOLEAN NOT NULL DEFAULT TRUE CHECK (advisory_only = TRUE),
  prioritized_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
  patch_proposals JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id UUID,
  metadata_safe JSONB NOT NULL DEFAULT '{}'::jsonb,
  request_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_time ON audit_logs(tenant_id, created_at DESC);
