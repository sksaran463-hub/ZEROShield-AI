import type {
  CodeIntelligenceArtifact,
  CodeIntelligenceRun,
} from '../../shared/contracts/intelligence.ts';
import type { Engine01Repository } from '../db/repositories/engine01-repository.ts';
import type { SnapshotRepository } from '../db/repositories/snapshot-repository.ts';
import {
  DomainConflictError,
  DomainNotFoundError,
} from '../db/repositories/workspace-repository.ts';
import type { Engine01CodeIntelligence } from '../engines/engine01-code-intelligence/engine.ts';
import {
  ArchiveSecurityError,
  Engine01TimeoutError,
} from '../engines/engine01-code-intelligence/errors.ts';
import { sanitizePublicMessage } from '../middleware/error-handler.ts';
import type { TenantContext } from '../middleware/tenant-context.ts';

export class Engine01Service {
  private readonly activeRuns = new Map<string, Promise<void>>();

  constructor(
    private readonly snapshotRepo: SnapshotRepository,
    private readonly engine01Repo: Engine01Repository,
    private readonly engine01: Engine01CodeIntelligence
  ) {}

  async startAnalysis(params: {
    ctx: TenantContext;
    projectId: string;
    snapshotId: string;
    requestId: string;
  }): Promise<CodeIntelligenceRun> {
    const run = await this.engine01Repo.createAnalysisRun({
      internalTenantId: params.ctx.internalTenantId,
      workspaceRef: params.ctx.workspaceRef,
      projectId: params.projectId,
      snapshotId: params.snapshotId,
      actorUserId: params.ctx.userId,
      requestId: params.requestId,
    });

    const snapshotInternal = await this.snapshotRepo.getSnapshotInternalForAnalysis({
      internalTenantId: params.ctx.internalTenantId,
      projectId: params.projectId,
      snapshotId: params.snapshotId,
    });

    if (!snapshotInternal) {
      throw new DomainNotFoundError('SNAPSHOT_NOT_FOUND', 'Project snapshot payload not found.');
    }

    const jobPromise = this.executeAnalysisJob({
      internalTenantId: params.ctx.internalTenantId,
      actorUserId: params.ctx.userId,
      projectId: params.projectId,
      snapshotId: params.snapshotId,
      analysisRunId: run.id,
      projectName: snapshotInternal.projectName,
      archiveFormat: snapshotInternal.archiveFormat,
      archiveSha256: snapshotInternal.archiveSha256,
      storageObjectKey: snapshotInternal.storageObjectKey,
      requestId: params.requestId,
    }).finally(() => {
      this.activeRuns.delete(run.id);
    });

    this.activeRuns.set(run.id, jobPromise);
    return run;
  }

  async waitForRun(analysisRunId: string): Promise<void> {
    const pending = this.activeRuns.get(analysisRunId);
    if (pending) {
      await pending;
    }
  }

  async drainActiveRuns(): Promise<void> {
    await Promise.allSettled(Array.from(this.activeRuns.values()));
  }

  private async executeAnalysisJob(params: {
    internalTenantId: string;
    actorUserId: string;
    projectId: string;
    snapshotId: string;
    analysisRunId: string;
    projectName: string;
    archiveFormat: 'zip' | 'tar.gz';
    archiveSha256: string;
    storageObjectKey: string;
    requestId: string;
  }): Promise<void> {
    const startedAtMs = Date.now();
    const controller = new AbortController();

    try {
      await this.engine01Repo.markRunRunning(params.internalTenantId, params.analysisRunId);

      const result = await this.engine01.execute(
        {
          tenantId: params.internalTenantId,
          projectId: params.projectId,
          snapshotId: params.snapshotId,
          analysisRunId: params.analysisRunId,
          correlationId: params.requestId,
          signal: controller.signal,
          budgetRemainingMs: 45_000,
        },
        {
          projectName: params.projectName,
          archiveFormat: params.archiveFormat,
          archiveSha256: params.archiveSha256,
          storageObjectKey: params.storageObjectKey,
        }
      );

      await this.engine01Repo.completeRunAndPersistArtifact({
        internalTenantId: params.internalTenantId,
        projectId: params.projectId,
        snapshotId: params.snapshotId,
        analysisRunId: params.analysisRunId,
        actorUserId: params.actorUserId,
        status: result.status === 'partial' ? 'partial' : 'completed',
        durationMs: result.durationMs,
        warnings: result.warnings,
        payload: result.data,
        requestId: params.requestId,
      });
    } catch (err) {
      const durationMs = Date.now() - startedAtMs;
      let errorCode = 'INTELLIGENCE_ANALYSIS_FAILED';
      let errorMessageSafe = 'Engine 01 analysis failed due to an internal error.';

      if (err instanceof ArchiveSecurityError) {
        errorCode = err.code;
        errorMessageSafe = sanitizePublicMessage(err.message);
      } else if (err instanceof Engine01TimeoutError) {
        errorCode = 'ANALYSIS_TIMEOUT';
        errorMessageSafe = 'Engine 01 analysis exceeded its execution time budget.';
      }

      await this.engine01Repo
        .failRun({
          internalTenantId: params.internalTenantId,
          projectId: params.projectId,
          snapshotId: params.snapshotId,
          analysisRunId: params.analysisRunId,
          actorUserId: params.actorUserId,
          durationMs,
          errorCode,
          errorMessageSafe,
          requestId: params.requestId,
        })
        .catch(() => undefined);
    }
  }

  async getAnalysisStatus(
    ctx: TenantContext,
    projectId: string,
    snapshotId: string
  ): Promise<CodeIntelligenceRun> {
    await this.snapshotRepo.assertProjectExists(ctx.internalTenantId, projectId);
    const run = await this.engine01Repo.getLatestRun({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      projectId,
      snapshotId,
    });
    if (!run) {
      throw new DomainNotFoundError(
        'INTELLIGENCE_RUN_NOT_FOUND',
        'No Engine 01 analysis run found for this snapshot.'
      );
    }
    return run;
  }

  async getIntelligenceArtifact(
    ctx: TenantContext,
    projectId: string,
    snapshotId: string
  ): Promise<CodeIntelligenceArtifact> {
    await this.snapshotRepo.assertProjectExists(ctx.internalTenantId, projectId);
    const artifact = await this.engine01Repo.getLatestArtifact({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      projectId,
      snapshotId,
    });

    if (artifact) {
      return artifact;
    }

    const latestRun = await this.engine01Repo.getLatestRun({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      projectId,
      snapshotId,
    });
    if (latestRun && (latestRun.status === 'queued' || latestRun.status === 'running')) {
      throw new DomainConflictError(
        'INTELLIGENCE_ANALYSIS_IN_PROGRESS',
        'Engine 01 analysis is currently in progress for this snapshot.'
      );
    }
    if (latestRun && latestRun.status === 'failed') {
      throw new DomainConflictError(
        latestRun.errorCode ?? 'INTELLIGENCE_ANALYSIS_FAILED',
        latestRun.errorMessageSafe ?? 'Engine 01 analysis failed for this snapshot.'
      );
    }

    throw new DomainNotFoundError(
      'INTELLIGENCE_ARTIFACT_NOT_FOUND',
      'No Engine 01 intelligence artifacts found for this snapshot.'
    );
  }
}
