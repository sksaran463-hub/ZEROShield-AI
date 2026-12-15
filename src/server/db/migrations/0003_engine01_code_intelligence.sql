-- ZEROShield AI — Migration 0003: Engine 01 Code Intelligence & Snapshot Ingestion
-- Additive migration preserving all Phase 01 tables and Engine 02–06 placeholders.

ALTER TABLE project_snapshots
  ADD COLUMN IF NOT EXISTS ingestion_status TEXT NOT NULL DEFAULT 'completed'
    CHECK (ingestion_status IN ('pending', 'completed', 'failed')),
  ADD COLUMN IF NOT EXISTS ingestion_error_code TEXT,
  ADD COLUMN IF NOT EXISTS ingestion_error_message_safe TEXT,
  ADD COLUMN IF NOT EXISTS storage_object_key TEXT,
  ADD COLUMN IF NOT EXISTS excluded_file_count INTEGER NOT NULL DEFAULT 0
    CHECK (excluded_file_count >= 0),
  ADD COLUMN IF NOT EXISTS excluded_reasons JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS original_filename_safe TEXT,
  ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS code_intelligence_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  snapshot_id UUID NOT NULL REFERENCES project_snapshots(id) ON DELETE CASCADE,
  triggered_by UUID NOT NULL REFERENCES users(id),
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
  duration_ms INTEGER CHECK (duration_ms >= 0),
  warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
  error_code TEXT,
  error_message_safe TEXT,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ci_runs_tenant_snapshot
  ON code_intelligence_runs(tenant_id, snapshot_id, created_at DESC);

ALTER TABLE code_intelligence_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE code_intelligence_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON code_intelligence_runs;
CREATE POLICY tenant_isolation ON code_intelligence_runs
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE code_intelligence_artifacts
  ALTER COLUMN scan_id DROP NOT NULL;

ALTER TABLE code_intelligence_artifacts
  ADD COLUMN IF NOT EXISTS project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS snapshot_id UUID NOT NULL REFERENCES project_snapshots(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS analysis_run_id UUID UNIQUE REFERENCES code_intelligence_runs(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS project_overview JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS file_inventory_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS language_distribution JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS framework_detections JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS dependency_manifests JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS directory_map JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS architecture_classification JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS detection_confidence JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS limitations_and_exclusions JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_ci_artifacts_snapshot
  ON code_intelligence_artifacts(tenant_id, snapshot_id, created_at DESC);
