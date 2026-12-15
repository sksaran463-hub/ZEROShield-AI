import type { CreateProjectInput, Project } from '../../shared/contracts/project.ts';
import type { ProjectRepository } from '../db/repositories/project-repository.ts';
import { DomainNotFoundError } from '../db/repositories/workspace-repository.ts';
import type { ISnapshotStorage } from '../engines/engine01-code-intelligence/contracts.ts';
import type { TenantContext } from '../middleware/tenant-context.ts';

export class ProjectService {
  constructor(
    private readonly projectRepo: ProjectRepository,
    private readonly snapshotStorage?: ISnapshotStorage
  ) {}

  async createProject(
    ctx: TenantContext,
    input: CreateProjectInput,
    requestId: string
  ): Promise<Project> {
    return this.projectRepo.createProject({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      actorUserId: ctx.userId,
      input,
      requestId,
    });
  }

  async listProjects(
    ctx: TenantContext,
    limit: number,
    cursor?: string
  ): Promise<{ items: Project[]; nextCursor: string | null }> {
    return this.projectRepo.listProjects({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      limit,
      cursor,
    });
  }

  async getProject(ctx: TenantContext, projectId: string): Promise<Project> {
    const project = await this.projectRepo.getProjectById({
      internalTenantId: ctx.internalTenantId,
      workspaceRef: ctx.workspaceRef,
      projectId,
    });
    if (!project) {
      throw new DomainNotFoundError('PROJECT_NOT_FOUND', 'Project not found.');
    }
    return project;
  }

  async deleteProject(
    ctx: TenantContext,
    projectId: string,
    requestId: string
  ): Promise<void> {
    const { deletedStorageKeys } = await this.projectRepo.deleteProjectById({
      internalTenantId: ctx.internalTenantId,
      actorUserId: ctx.userId,
      projectId,
      requestId,
    });
    if (this.snapshotStorage && deletedStorageKeys.length > 0) {
      await Promise.allSettled(
        deletedStorageKeys.map((key) => this.snapshotStorage!.deleteArchive(key))
      );
    }
  }
}
