-- ZEROShield AI — Migration 0002: Transaction-Scoped Row-Level Security (RLS)
-- Enforces tenant isolation on all tenant-owned tables.
-- Uses fail-closed NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
-- so queries executed outside withTenantTransaction() see 0 rows and cannot write.

DO $$
DECLARE
  tbl TEXT;
  tenant_tables TEXT[] := ARRAY[
    'workspace_invitations',
    'projects',
    'project_snapshots',
    'scans',
    'engine_runs',
    'module_runs',
    'findings',
    'finding_evidence',
    'code_intelligence_artifacts',
    'debate_sessions',
    'qa_runs',
    'intelligence_reports',
    'improvement_plans',
    'audit_logs'
  ];
BEGIN
  FOREACH tbl IN ARRAY tenant_tables LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I
       USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)
       WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)',
      tbl
    );
  END LOOP;
END $$;
