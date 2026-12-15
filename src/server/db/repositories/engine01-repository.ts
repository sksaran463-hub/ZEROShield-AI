import { and, desc, eq } from 'drizzle-orm';
import type {
  AnalysisRunStatus,
  AnalysisWarning,
  CodeIntelligenceArtifact,
  CodeIntelligenceRun,
} from '../../../shared/contracts/intelligence.ts';
import type { Engine01ArtifactsPayload } from '../../engines/engine01-code-intelligence/contracts.ts';
import { withTenantTransaction, type TransactionalDatabase } from '../rls.ts';
import {
  auditLogs,
  codeIntelligenceArtifacts,
  codeIntelligenceRuns,
  projectSnapshots,
} from '../schema.ts';
import { DomainConflictError, DomainNotFoundError } from './workspace-repository.ts';

function toRunDto(
  row: typeof codeIntelligenceRuns.$inferSelect,
  workspaceRef: string
): CodeIntelligenceRun {
  return {
    id: row.id,
    projectId: row.projectId,
    snapshotId: row.snapshotId,
    workspaceRef,
    status: row.status as AnalysisRunStatus,
    durationMs: row.durationMs,
    warnings: (row.warnings ?? []) as AnalysisWarning[],
    errorCode: row.errorCode,
    errorMessageSafe: row.errorMessageSafe,
    startedAt: row.startedAt ? row.startedAt.toISOString() : null,
    completedAt: row.completedAt ? row.completedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
  };
}

function toArtifactDto(
  row: typeof codeIntelligenceArtifacts.$inferSelect,
  workspaceRef: string
): CodeIntelligenceArtifact {
  return {
    id: row.id,
    projectId: row.projectId,
    snapshotId: row.snapshotId,
    analysisRunId: row.analysisRunId,
    workspaceRef,
    symbolCount: row.symbolCount,
    architectureSummary: row.architectureSummary,
    projectOverview: row.projectOverview as CodeIntelligenceArtifact['projectOverview'],
    fileInventorySummary: row.fileInventorySummary as CodeIntelligenceArtifact['fileInventorySummary'],
    languageDistribution: row.languageDistribution as CodeIntelligenceArtifact['languageDistribution'],
    frameworkDetections: row.frameworkDetections as CodeIntelligenceArtifact['frameworkDetections'],
    dependencyManifests: row.dependencyManifests as CodeIntelligenceArtifact['dependencyManifests'],
    entryPoints: row.entryPoints as CodeIntelligenceArtifact['entryPoints'],
    directoryMap: row.directoryMap as CodeIntelligenceArtifact['directoryMap'],
    dependencyGraph: row.dependencyGraph as CodeIntelligenceArtifact['dependencyGraph'],
    complexityHotspots: row.complexityHotspots as CodeIntelligenceArtifact['complexityHotspots'],
    architectureClassification:
      row.architectureClassification as CodeIntelligenceArtifact['architectureClassification'],
    detectionConfidence: row.detectionConfidence as CodeIntelligenceArtifact['detectionConfidence'],
    limitationsAndExclusions:
      row.limitationsAndExclusions as CodeIntelligenceArtifact['limitationsAndExclusions'],
    createdAt: row.createdAt.toISOString(),
  };
}

export class Engine01Repository {
  constructor(
    private readonly db: TransactionalDatabase,
    private readonly appRole?: string
  ) {}

  async createAnalysisRun(params: {
    internalTenantId: string;
    workspaceRef: string;
    projectId: string;
    snapshotId: string;
    actorUserId: string;
    requestId: string;
  }): Promise<CodeIntelligenceRun> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [snap] = await tx
          .select({
            id: projectSnapshots.id,
            ingestionStatus: projectSnapshots.ingestionStatus,
          })
          .from(projectSnapshots)
          .where(
            and(
              eq(projectSnapshots.tenantId, params.internalTenantId),
              eq(projectSnapshots.projectId, params.projectId),
              eq(projectSnapshots.id, params.snapshotId)
            )
          )
          .limit(1);

        if (!snap) {
          throw new DomainNotFoundError('SNAPSHOT_NOT_FOUND', 'Project snapshot not found.');
        }
        if (snap.ingestionStatus !== 'completed') {
          throw new DomainConflictError(
            'SNAPSHOT_NOT_READY',
            'Snapshot ingestion must be completed before running Engine 01 analysis.'
          );
        }

        const [created] = await tx
          .insert(codeIntelligenceRuns)
          .values({
            tenantId: params.internalTenantId,
            projectId: params.projectId,
            snapshotId: params.snapshotId,
            triggeredBy: params.actorUserId,
            status: 'queued',
          })
          .returning();

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'intelligence.analysis_queued',
          resourceType: 'code_intelligence_run',
          resourceId: created.id,
          metadataSafe: {
            projectId: params.projectId,
            snapshotId: params.snapshotId,
          },
          requestId: params.requestId,
        });

        return toRunDto(created, params.workspaceRef);
      },
      { appRole: this.appRole }
    );
  }

  async markRunRunning(internalTenantId: string, analysisRunId: string): Promise<void> {
    await withTenantTransaction(
      this.db,
      internalTenantId,
      async (tx) => {
        await tx
          .update(codeIntelligenceRuns)
          .set({ status: 'running', startedAt: new Date() })
          .where(
            and(
              eq(codeIntelligenceRuns.tenantId, internalTenantId),
              eq(codeIntelligenceRuns.id, analysisRunId)
            )
          );
      },
      { appRole: this.appRole }
    );
  }

  async completeRunAndPersistArtifact(params: {
    internalTenantId: string;
    projectId: string;
    snapshotId: string;
    analysisRunId: string;
    actorUserId: string;
    status: 'completed' | 'partial';
    durationMs: number;
    warnings: AnalysisWarning[];
    payload: Engine01ArtifactsPayload;
    requestId: string;
  }): Promise<void> {
    await withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const now = new Date();
        await tx
          .update(codeIntelligenceRuns)
          .set({
            status: params.status,
            durationMs: params.durationMs,
            warnings: params.warnings,
            completedAt: now,
          })
          .where(
            and(
              eq(codeIntelligenceRuns.tenantId, params.internalTenantId),
              eq(codeIntelligenceRuns.id, params.analysisRunId)
            )
          );

        await tx.insert(codeIntelligenceArtifacts).values({
          tenantId: params.internalTenantId,
          projectId: params.projectId,
          snapshotId: params.snapshotId,
          analysisRunId: params.analysisRunId,
          symbolCount: params.payload.symbolCount,
          entryPoints: params.payload.entryPoints,
          dependencyGraph: params.payload.dependencyGraph,
          complexityHotspots: params.payload.complexityHotspots,
          architectureSummary: params.payload.architectureSummary,
          projectOverview: params.payload.projectOverview,
          fileInventorySummary: params.payload.fileInventorySummary,
          languageDistribution: params.payload.languageDistribution,
          frameworkDetections: params.payload.frameworkDetections,
          dependencyManifests: params.payload.dependencyManifests,
          directoryMap: params.payload.directoryMap,
          architectureClassification: params.payload.architectureClassification,
          detectionConfidence: params.payload.detectionConfidence,
          limitationsAndExclusions: params.payload.limitationsAndExclusions,
        });

        // Update concise summaries on project_snapshots
        const langSummary = params.payload.languageDistribution.languages.map((l) => ({
          language: l.language,
          fileCount: l.fileCount,
          percentage: l.percentageOfAnalyzedSourceFiles,
        }));
        const fwSummary = params.payload.frameworkDetections.frameworks.map((f) => ({
          name: f.name,
          category: f.category,
          confidence: f.confidence,
        }));

        await tx
          .update(projectSnapshots)
          .set({
            languageSummary: langSummary,
            frameworkSummary: fwSummary,
          })
          .where(
            and(
              eq(projectSnapshots.tenantId, params.internalTenantId),
              eq(projectSnapshots.id, params.snapshotId)
            )
          );

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'intelligence.analysis_completed',
          resourceType: 'code_intelligence_run',
          resourceId: params.analysisRunId,
          metadataSafe: {
            projectId: params.projectId,
            snapshotId: params.snapshotId,
            status: params.status,
            durationMs: params.durationMs,
          },
          requestId: params.requestId,
        });
      },
      { appRole: this.appRole }
    );
  }

  async failRun(params: {
    internalTenantId: string;
    projectId: string;
    snapshotId: string;
    analysisRunId: string;
    actorUserId: string;
    durationMs: number;
    errorCode: string;
    errorMessageSafe: string;
    requestId: string;
  }): Promise<void> {
    await withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        await tx
          .update(codeIntelligenceRuns)
          .set({
            status: 'failed',
            durationMs: params.durationMs,
            errorCode: params.errorCode,
            errorMessageSafe: params.errorMessageSafe,
            completedAt: new Date(),
          })
          .where(
            and(
              eq(codeIntelligenceRuns.tenantId, params.internalTenantId),
              eq(codeIntelligenceRuns.id, params.analysisRunId)
            )
          );

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'intelligence.analysis_failed',
          resourceType: 'code_intelligence_run',
          resourceId: params.analysisRunId,
          metadataSafe: {
            projectId: params.projectId,
            snapshotId: params.snapshotId,
            errorCode: params.errorCode,
          },
          requestId: params.requestId,
        });
      },
      { appRole: this.appRole }
    );
  }

  async getLatestRun(params: {
    internalTenantId: string;
    workspaceRef: string;
    projectId: string;
    snapshotId: string;
  }): Promise<CodeIntelligenceRun | null> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [row] = await tx
          .select()
          .from(codeIntelligenceRuns)
          .where(
            and(
              eq(codeIntelligenceRuns.tenantId, params.internalTenantId),
              eq(codeIntelligenceRuns.projectId, params.projectId),
              eq(codeIntelligenceRuns.snapshotId, params.snapshotId)
            )
          )
          .orderBy(desc(codeIntelligenceRuns.createdAt))
          .limit(1);

        return row ? toRunDto(row, params.workspaceRef) : null;
      },
      { appRole: this.appRole }
    );
  }

  async getLatestArtifact(params: {
    internalTenantId: string;
    workspaceRef: string;
    projectId: string;
    snapshotId: string;
  }): Promise<CodeIntelligenceArtifact | null> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [row] = await tx
          .select()
          .from(codeIntelligenceArtifacts)
          .where(
            and(
              eq(codeIntelligenceArtifacts.tenantId, params.internalTenantId),
              eq(codeIntelligenceArtifacts.projectId, params.projectId),
              eq(codeIntelligenceArtifacts.snapshotId, params.snapshotId)
            )
          )
          .orderBy(desc(codeIntelligenceArtifacts.createdAt))
          .limit(1);

        return row ? toArtifactDto(row, params.workspaceRef) : null;
      },
      { appRole: this.appRole }
    );
  }
}
