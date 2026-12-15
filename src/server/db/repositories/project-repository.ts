import { and, desc, eq, lt } from 'drizzle-orm';
import type { CreateProjectInput, Project } from '../../../shared/contracts/project.ts';
import { withTenantTransaction, type TransactionalDatabase } from '../rls.ts';
import { auditLogs, projectSnapshots, projects } from '../schema.ts';
import { DomainConflictError, DomainNotFoundError } from './workspace-repository.ts';

function toProjectDto(
  row: typeof projects.$inferSelect,
  workspaceRef: string
): Project {
  return {
    id: row.id,
    workspaceRef,
    name: row.name,
    description: row.description,
    repositoryUrl: row.repositoryUrl,
    defaultBranch: row.defaultBranch,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export class ProjectRepository {
  constructor(
    private readonly db: TransactionalDatabase,
    private readonly appRole?: string
  ) {}

  async createProject(params: {
    internalTenantId: string;
    workspaceRef: string;
    actorUserId: string;
    input: CreateProjectInput;
    requestId: string;
  }): Promise<Project> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const duplicate = await tx
          .select({ id: projects.id })
          .from(projects)
          .where(
            and(
              eq(projects.tenantId, params.internalTenantId),
              eq(projects.name, params.input.name)
            )
          )
          .limit(1);

        if (duplicate.length > 0) {
          throw new DomainConflictError(
            'PROJECT_NAME_EXISTS',
            'A project with this name already exists in the workspace.'
          );
        }

        const [created] = await tx
          .insert(projects)
          .values({
            tenantId: params.internalTenantId,
            name: params.input.name,
            description: params.input.description ?? null,
            repositoryUrl: params.input.repositoryUrl ?? null,
            defaultBranch: params.input.defaultBranch,
            createdBy: params.actorUserId,
          })
          .returning();

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'project.created',
          resourceType: 'project',
          resourceId: created.id,
          metadataSafe: { name: created.name },
          requestId: params.requestId,
        });

        return toProjectDto(created, params.workspaceRef);
      },
      { appRole: this.appRole }
    );
  }

  async listProjects(params: {
    internalTenantId: string;
    workspaceRef: string;
    limit: number;
    cursor?: string;
  }): Promise<{ items: Project[]; nextCursor: string | null }> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        let cursorDate: Date | null = null;
        if (params.cursor) {
          const [cursorRow] = await tx
            .select({ createdAt: projects.createdAt })
            .from(projects)
            .where(
              and(
                eq(projects.tenantId, params.internalTenantId),
                eq(projects.id, params.cursor)
              )
            )
            .limit(1);
          cursorDate = cursorRow?.createdAt ?? null;
        }

        const rows = await tx
          .select()
          .from(projects)
          .where(
            cursorDate
              ? and(
                  eq(projects.tenantId, params.internalTenantId),
                  lt(projects.createdAt, cursorDate)
                )
              : eq(projects.tenantId, params.internalTenantId)
          )
          .orderBy(desc(projects.createdAt))
          .limit(params.limit + 1);

        const hasMore = rows.length > params.limit;
        const page = hasMore ? rows.slice(0, params.limit) : rows;
        return {
          items: page.map((r) => toProjectDto(r, params.workspaceRef)),
          nextCursor: hasMore ? page[page.length - 1].id : null,
        };
      },
      { appRole: this.appRole }
    );
  }

  async getProjectById(params: {
    internalTenantId: string;
    workspaceRef: string;
    projectId: string;
  }): Promise<Project | null> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [row] = await tx
          .select()
          .from(projects)
          .where(
            and(
              eq(projects.tenantId, params.internalTenantId),
              eq(projects.id, params.projectId)
            )
          )
          .limit(1);

        return row ? toProjectDto(row, params.workspaceRef) : null;
      },
      { appRole: this.appRole }
    );
  }

  async deleteProjectById(params: {
    internalTenantId: string;
    actorUserId: string;
    projectId: string;
    requestId: string;
  }): Promise<{ deletedStorageKeys: string[] }> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const snapshots = await tx
          .select({ storageObjectKey: projectSnapshots.storageObjectKey })
          .from(projectSnapshots)
          .where(
            and(
              eq(projectSnapshots.tenantId, params.internalTenantId),
              eq(projectSnapshots.projectId, params.projectId)
            )
          );

        const [deleted] = await tx
          .delete(projects)
          .where(
            and(
              eq(projects.tenantId, params.internalTenantId),
              eq(projects.id, params.projectId)
            )
          )
          .returning();

        if (!deleted) {
          throw new DomainNotFoundError('PROJECT_NOT_FOUND', 'Project not found.');
        }

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'project.deleted',
          resourceType: 'project',
          resourceId: deleted.id,
          metadataSafe: { name: deleted.name },
          requestId: params.requestId,
        });

        return {
          deletedStorageKeys: snapshots
            .map((s) => s.storageObjectKey)
            .filter((k): k is string => typeof k === 'string' && k.length > 0),
        };
      },
      { appRole: this.appRole }
    );
  }
}
