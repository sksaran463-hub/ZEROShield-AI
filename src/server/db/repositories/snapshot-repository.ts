import { and, desc, eq, lt } from 'drizzle-orm';
import type {
  ArchiveFormat,
  ProjectSnapshot,
  SnapshotIngestionStatus,
} from '../../../shared/contracts/intelligence.ts';
import { withTenantTransaction, type TransactionalDatabase } from '../rls.ts';
import { auditLogs, projectSnapshots, projects } from '../schema.ts';
import { DomainNotFoundError } from './workspace-repository.ts';

function toSnapshotDto(
  row: typeof projectSnapshots.$inferSelect,
  workspaceRef: string
): ProjectSnapshot {
  return {
    id: row.id,
    projectId: row.projectId,
    workspaceRef,
    sourceType: 'archive_upload',
    archiveFormat: row.archiveFormat as ArchiveFormat,
    archiveSha256: row.archiveSha256,
    compressedBytes: row.compressedBytes,
    uncompressedBytes: row.uncompressedBytes,
    fileCount: row.fileCount,
    excludedFileCount: row.excludedFileCount,
    excludedReasons: (row.excludedReasons ?? {}) as Record<string, number>,
    originalFilenameSafe: row.originalFilenameSafe,
    ingestionStatus: row.ingestionStatus as SnapshotIngestionStatus,
    ingestionErrorCode: row.ingestionErrorCode,
    ingestionErrorMessageSafe: row.ingestionErrorMessageSafe,
    languageSummary: (row.languageSummary ?? []) as ProjectSnapshot['languageSummary'],
    frameworkSummary: (row.frameworkSummary ?? []) as ProjectSnapshot['frameworkSummary'],
    completedAt: row.completedAt ? row.completedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
  };
}

export class SnapshotRepository {
  constructor(
    private readonly db: TransactionalDatabase,
    private readonly appRole?: string
  ) {}

  async assertProjectExists(internalTenantId: string, projectId: string): Promise<string> {
    return withTenantTransaction(
      this.db,
      internalTenantId,
      async (tx) => {
        const [proj] = await tx
          .select({ name: projects.name })
          .from(projects)
          .where(and(eq(projects.tenantId, internalTenantId), eq(projects.id, projectId)))
          .limit(1);

        if (!proj) {
          throw new DomainNotFoundError('PROJECT_NOT_FOUND', 'Project not found.');
        }
        return proj.name;
      },
      { appRole: this.appRole }
    );
  }

  async createCompletedSnapshot(params: {
    snapshotId: string;
    internalTenantId: string;
    workspaceRef: string;
    projectId: string;
    actorUserId: string;
    archiveFormat: ArchiveFormat;
    archiveSha256: string;
    compressedBytes: number;
    uncompressedBytes: number;
    fileCount: number;
    excludedFileCount: number;
    excludedReasons: Record<string, number>;
    originalFilenameSafe: string | null;
    storageObjectKey: string;
    requestId: string;
  }): Promise<ProjectSnapshot> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [proj] = await tx
          .select({ id: projects.id })
          .from(projects)
          .where(
            and(
              eq(projects.tenantId, params.internalTenantId),
              eq(projects.id, params.projectId)
            )
          )
          .limit(1);

        if (!proj) {
          throw new DomainNotFoundError('PROJECT_NOT_FOUND', 'Project not found.');
        }

        const now = new Date();
        const [created] = await tx
          .insert(projectSnapshots)
          .values({
            id: params.snapshotId,
            tenantId: params.internalTenantId,
            projectId: params.projectId,
            sourceType: 'archive_upload',
            archiveFormat: params.archiveFormat,
            archiveSha256: params.archiveSha256,
            compressedBytes: params.compressedBytes,
            uncompressedBytes: params.uncompressedBytes,
            fileCount: params.fileCount,
            excludedFileCount: params.excludedFileCount,
            excludedReasons: params.excludedReasons,
            originalFilenameSafe: params.originalFilenameSafe,
            storageObjectKey: params.storageObjectKey,
            ingestionStatus: 'completed',
            completedAt: now,
            createdBy: params.actorUserId,
          })
          .returning();

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'snapshot.created',
          resourceType: 'snapshot',
          resourceId: created.id,
          metadataSafe: {
            projectId: params.projectId,
            archiveFormat: created.archiveFormat,
            archiveSha256: created.archiveSha256,
            fileCount: created.fileCount,
          },
          requestId: params.requestId,
        });

        return toSnapshotDto(created, params.workspaceRef);
      },
      { appRole: this.appRole }
    );
  }

  async listSnapshots(params: {
    internalTenantId: string;
    workspaceRef: string;
    projectId: string;
    limit: number;
    cursor?: string;
  }): Promise<{ items: ProjectSnapshot[]; nextCursor: string | null }> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [proj] = await tx
          .select({ id: projects.id })
          .from(projects)
          .where(
            and(
              eq(projects.tenantId, params.internalTenantId),
              eq(projects.id, params.projectId)
            )
          )
          .limit(1);

        if (!proj) {
          throw new DomainNotFoundError('PROJECT_NOT_FOUND', 'Project not found.');
        }

        let cursorDate: Date | null = null;
        if (params.cursor) {
          const [cursorRow] = await tx
            .select({ createdAt: projectSnapshots.createdAt })
            .from(projectSnapshots)
            .where(
              and(
                eq(projectSnapshots.tenantId, params.internalTenantId),
                eq(projectSnapshots.projectId, params.projectId),
                eq(projectSnapshots.id, params.cursor)
              )
            )
            .limit(1);
          cursorDate = cursorRow?.createdAt ?? null;
        }

        const rows = await tx
          .select()
          .from(projectSnapshots)
          .where(
            cursorDate
              ? and(
                  eq(projectSnapshots.tenantId, params.internalTenantId),
                  eq(projectSnapshots.projectId, params.projectId),
                  lt(projectSnapshots.createdAt, cursorDate)
                )
              : and(
                  eq(projectSnapshots.tenantId, params.internalTenantId),
                  eq(projectSnapshots.projectId, params.projectId)
                )
          )
          .orderBy(desc(projectSnapshots.createdAt))
          .limit(params.limit + 1);

        const hasMore = rows.length > params.limit;
        const page = hasMore ? rows.slice(0, params.limit) : rows;
        return {
          items: page.map((r) => toSnapshotDto(r, params.workspaceRef)),
          nextCursor: hasMore ? page[page.length - 1].id : null,
        };
      },
      { appRole: this.appRole }
    );
  }

  async getSnapshotById(params: {
    internalTenantId: string;
    workspaceRef: string;
    projectId: string;
    snapshotId: string;
  }): Promise<ProjectSnapshot | null> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [row] = await tx
          .select()
          .from(projectSnapshots)
          .where(
            and(
              eq(projectSnapshots.tenantId, params.internalTenantId),
              eq(projectSnapshots.projectId, params.projectId),
              eq(projectSnapshots.id, params.snapshotId)
            )
          )
          .limit(1);

        return row ? toSnapshotDto(row, params.workspaceRef) : null;
      },
      { appRole: this.appRole }
    );
  }

  async getSnapshotInternalForAnalysis(params: {
    internalTenantId: string;
    projectId: string;
    snapshotId: string;
  }): Promise<{
    snapshotId: string;
    projectId: string;
    projectName: string;
    archiveFormat: ArchiveFormat;
    archiveSha256: string;
    storageObjectKey: string;
    ingestionStatus: SnapshotIngestionStatus;
  } | null> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [row] = await tx
          .select({
            snapshotId: projectSnapshots.id,
            projectId: projectSnapshots.projectId,
            projectName: projects.name,
            archiveFormat: projectSnapshots.archiveFormat,
            archiveSha256: projectSnapshots.archiveSha256,
            storageObjectKey: projectSnapshots.storageObjectKey,
            ingestionStatus: projectSnapshots.ingestionStatus,
          })
          .from(projectSnapshots)
          .innerJoin(projects, eq(projectSnapshots.projectId, projects.id))
          .where(
            and(
              eq(projectSnapshots.tenantId, params.internalTenantId),
              eq(projectSnapshots.projectId, params.projectId),
              eq(projectSnapshots.id, params.snapshotId)
            )
          )
          .limit(1);

        if (!row || !row.storageObjectKey) return null;
        return {
          snapshotId: row.snapshotId,
          projectId: row.projectId,
          projectName: row.projectName,
          archiveFormat: row.archiveFormat as ArchiveFormat,
          archiveSha256: row.archiveSha256,
          storageObjectKey: row.storageObjectKey,
          ingestionStatus: row.ingestionStatus as SnapshotIngestionStatus,
        };
      },
      { appRole: this.appRole }
    );
  }
}
