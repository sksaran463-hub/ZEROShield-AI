import type { WorkspaceSummary } from '../../shared/contracts/auth.ts';
import type {
  AcceptInvitationInput,
  AuditLogEntry,
  CreateInvitationInput,
  CreateWorkspaceInput,
  InvitationSummary,
  UpdateMemberRoleInput,
  WorkspaceMember,
} from '../../shared/contracts/workspace.ts';
import type {
  ResolvedWorkspaceMembership,
  WorkspaceRepository,
} from '../db/repositories/workspace-repository.ts';
import type { TenantContext } from '../middleware/tenant-context.ts';

export function toPublicWorkspaceSummary(w: ResolvedWorkspaceMembership): WorkspaceSummary {
  return {
    workspaceRef: w.workspaceRef,
    slug: w.slug,
    displayName: w.displayName,
    isPersonal: w.isPersonal,
    planTier: w.planTier,
    role: w.role,
    createdAt: w.createdAt,
  };
}

export class WorkspaceService {
  constructor(private readonly workspaceRepo: WorkspaceRepository) {}

  async listUserWorkspaces(userId: string): Promise<WorkspaceSummary[]> {
    const rows = await this.workspaceRepo.listWorkspacesForUser(userId);
    return rows.map(toPublicWorkspaceSummary);
  }

  async createWorkspace(
    userId: string,
    input: CreateWorkspaceInput,
    requestId: string
  ): Promise<WorkspaceSummary> {
    return this.workspaceRepo.createWorkspace({
      userId,
      displayName: input.displayName,
      slug: input.slug,
      requestId,
    });
  }

  async listMembers(ctx: TenantContext): Promise<WorkspaceMember[]> {
    return this.workspaceRepo.listMembers(ctx.internalTenantId);
  }

  async updateMemberRole(
    ctx: TenantContext,
    memberRef: string,
    input: UpdateMemberRoleInput,
    requestId: string
  ): Promise<WorkspaceMember> {
    return this.workspaceRepo.updateMemberRole({
      internalTenantId: ctx.internalTenantId,
      actorUserId: ctx.userId,
      actorRole: ctx.role,
      memberRef,
      newRole: input.role,
      requestId,
    });
  }

  async removeMember(
    ctx: TenantContext,
    memberRef: string,
    requestId: string
  ): Promise<void> {
    return this.workspaceRepo.removeMember({
      internalTenantId: ctx.internalTenantId,
      actorUserId: ctx.userId,
      actorRole: ctx.role,
      memberRef,
      requestId,
    });
  }

  async createInvitation(
    ctx: TenantContext,
    input: CreateInvitationInput,
    requestId: string
  ): Promise<{ invitation: InvitationSummary; inviteToken: string }> {
    return this.workspaceRepo.createInvitation({
      internalTenantId: ctx.internalTenantId,
      actorUserId: ctx.userId,
      invitedEmail: input.email,
      role: input.role,
      expiresInHours: input.expiresInHours,
      requestId,
    });
  }

  async listInvitations(ctx: TenantContext): Promise<InvitationSummary[]> {
    return this.workspaceRepo.listInvitations(ctx.internalTenantId);
  }

  async revokeInvitation(
    ctx: TenantContext,
    invitationId: string,
    requestId: string
  ): Promise<void> {
    return this.workspaceRepo.revokeInvitation({
      internalTenantId: ctx.internalTenantId,
      actorUserId: ctx.userId,
      invitationId,
      requestId,
    });
  }

  async acceptInvitation(params: {
    input: AcceptInvitationInput;
    userId: string;
    email: string;
    emailVerified: boolean;
    requestId: string;
  }): Promise<WorkspaceSummary> {
    return this.workspaceRepo.acceptInvitation({
      token: params.input.token,
      acceptingUserId: params.userId,
      acceptingUserEmail: params.email,
      emailVerified: params.emailVerified,
      requestId: params.requestId,
    });
  }

  async listAuditLogs(
    ctx: TenantContext,
    limit: number,
    cursor?: string
  ): Promise<{ items: AuditLogEntry[]; nextCursor: string | null }> {
    return this.workspaceRepo.listAuditLogs({
      internalTenantId: ctx.internalTenantId,
      limit,
      cursor,
    });
  }
}
