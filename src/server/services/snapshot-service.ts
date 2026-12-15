import crypto from 'crypto';
import type { ProjectSnapshot } from '../../shared/contracts/intelligence.ts';
import type { SnapshotRepository } from '../db/repositories/snapshot-repository.ts';
import { DomainNotFoundError } from '../db/repositories/workspace-repository.ts';
import type { ProjectIngestionService } from '../engines/engine01-code-intelligence/c01-project-ingestion/project-ingestion-service.ts';
import type { TenantContext } from '../middleware/tenant-context.ts';

export class SnapshotService {
  constructor(
    private readonly snapshotRepo: SnapshotRepository,
    private readonly ingestionService: ProjectIngestionService
  ) {}

  async uploadProjectArchive(params: {
    ctx: TenantContext;
    projectId: string;
    archiveBuffer: Buffer;
    originalFilename?: string;
    requestId: string;
  }): Promise<ProjectSnapshot> {
    await this.snapshotRepo.assertProjectExists(params.ctx.internalTenantId, params.projectId);

    const snapshotId = crypto.randomUUID();
    const ingested = await this.ingestionService.ingestArchive({
      internalTenantId: params.ctx.internalTenantId,
      snapshotId,
      archiveBuffer: params.archiveBuffer,
      originalFilename: params.originalFilename,
    });

    try {
      return await this.snapshotRepo.createCompletedSnapshot({
        snapshotId,
        internalTenantId: params.ctx.internalTenantId,
        workspaceRef: params.ctx.workspaceRef,
        projectId: params.projectId,
        actorUserId: params.ctx.userId,
        archiveFormat: ingested.archiveFormat,
        archiveSha256: ingested.archiveSha256,
        compressedBytes: ingested.compressedBytes,
        uncompressedBytes: ingested.uncompressedBytes,
        fileCount: ingested.fileCount,
        excludedFileCount: ingested.excludedFileCount,
        excludedReasons: ingested.excludedReasons,
        originalFilenameSafe: ingested.originalFilenameSafe,
        storageObjectKey: ingested.storageObjectKey,
        requestId: params.requestId,
      });
    } catch (err) {
      await this.ingestionService
        .purgeSnapshotArchive(ingested.storageObjectKey)
        .catch(() => undefined);
      throw err;
    }
  }

  async listProjectSnapshots(
    ctx: TenantContext,
    projectId: string,
    limit: number,
    cursor?: string
  ): Promise<{ items: ProjectSnapshot[]; nextCursor: string | null }> {
    return this.snapshotRepo.listSnapshots({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      projectId,
      limit,
      cursor,
    });
  }

  async getProjectSnapshot(
    ctx: TenantContext,
    projectId: string,
    snapshotId: string
  ): Promise<ProjectSnapshot> {
    const snapshot = await this.snapshotRepo.getSnapshotById({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      projectId,
      snapshotId,
    });
    if (!snapshot) {
      throw new DomainNotFoundError('SNAPSHOT_NOT_FOUND', 'Project snapshot not found.');
    }
    return snapshot;
  }
}
