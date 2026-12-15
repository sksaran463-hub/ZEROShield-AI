import crypto from 'crypto';
import { and, desc, eq, isNull, lt, or, sql } from 'drizzle-orm';
import type { PlanTier, TenantRole, WorkspaceSummary } from '../../../shared/contracts/auth.ts';
import type {
  AuditLogEntry,
  InvitationStatus,
  InvitationSummary,
  InvitableRole,
  WorkspaceMember,
} from '../../../shared/contracts/workspace.ts';
import {
  withSystemTransaction,
  withTenantTransaction,
  type TransactionalDatabase,
} from '../rls.ts';
import { auditLogs, tenantMemberships, tenants, users, workspaceInvitations } from '../schema.ts';

export interface ResolvedWorkspaceMembership extends WorkspaceSummary {
  internalTenantId: string;
}

export interface CreateWorkspaceParams {
  userId: string;
  displayName: string;
  slug?: string;
  requestId: string;
}

export interface CreateInvitationParams {
  internalTenantId: string;
  actorUserId: string;
  invitedEmail: string;
  role: InvitableRole;
  expiresInHours: number;
  requestId: string;
}

export interface AcceptInvitationParams {
  token: string;
  acceptingUserId: string;
  acceptingUserEmail: string;
  emailVerified: boolean;
  requestId: string;
}

export class DomainConflictError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
  }
}

export class DomainForbiddenError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
  }
}

export class DomainNotFoundError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
  }
}

function generateOpaqueRef(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(12).toString('hex')}`;
}

function slugifyDisplayName(displayName: string): string {
  const base = displayName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 36);
  const suffix = crypto.randomBytes(3).toString('hex');
  return `${base.length >= 2 ? base : 'workspace'}-${suffix}`;
}

export function hashInvitationToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function deriveInvitationStatus(row: {
  acceptedAt: Date | null;
  revokedAt: Date | null;
  expiresAt: Date;
}): InvitationStatus {
  if (row.acceptedAt) return 'accepted';
  if (row.revokedAt) return 'revoked';
  if (row.expiresAt.getTime() <= Date.now()) return 'expired';
  return 'pending';
}

export class WorkspaceRepository {
  constructor(
    private readonly db: TransactionalDatabase,
    private readonly appRole?: string
  ) {}

  async listWorkspacesForUser(userId: string): Promise<ResolvedWorkspaceMembership[]> {
    return withSystemTransaction(this.db, async (tx) => {
      const rows = await tx
        .select({
          internalTenantId: tenants.id,
          workspaceRef: tenants.workspaceRef,
          slug: tenants.slug,
          displayName: tenants.displayName,
          isPersonal: tenants.isPersonal,
          planTier: tenants.planTier,
          role: tenantMemberships.role,
          createdAt: tenants.createdAt,
        })
        .from(tenantMemberships)
        .innerJoin(tenants, eq(tenantMemberships.tenantId, tenants.id))
        .where(and(eq(tenantMemberships.userId, userId), eq(tenants.status, 'active')))
        .orderBy(desc(tenants.isPersonal), tenants.createdAt);

      return rows.map((r) => ({
        internalTenantId: r.internalTenantId,
        workspaceRef: r.workspaceRef,
        slug: r.slug,
        displayName: r.displayName,
        isPersonal: r.isPersonal,
        planTier: r.planTier as PlanTier,
        role: r.role as TenantRole,
        createdAt: r.createdAt.toISOString(),
      }));
    });
  }

  async resolveMembershipByRef(
    userId: string,
    workspaceRefOrSlug: string
  ): Promise<ResolvedWorkspaceMembership | null> {
    return withSystemTransaction(this.db, async (tx) => {
      const rows = await tx
        .select({
          internalTenantId: tenants.id,
          workspaceRef: tenants.workspaceRef,
          slug: tenants.slug,
          displayName: tenants.displayName,
          isPersonal: tenants.isPersonal,
          planTier: tenants.planTier,
          role: tenantMemberships.role,
          createdAt: tenants.createdAt,
        })
        .from(tenantMemberships)
        .innerJoin(tenants, eq(tenantMemberships.tenantId, tenants.id))
        .where(
          and(
            eq(tenantMemberships.userId, userId),
            eq(tenants.status, 'active'),
            or(
              eq(tenants.workspaceRef, workspaceRefOrSlug),
              eq(tenants.slug, workspaceRefOrSlug)
            )
          )
        )
        .limit(1);

      if (rows.length === 0) return null;
      const r = rows[0];
      return {
        internalTenantId: r.internalTenantId,
        workspaceRef: r.workspaceRef,
        slug: r.slug,
        displayName: r.displayName,
        isPersonal: r.isPersonal,
        planTier: r.planTier as PlanTier,
        role: r.role as TenantRole,
        createdAt: r.createdAt.toISOString(),
      };
    });
  }

  async createWorkspace(params: CreateWorkspaceParams): Promise<WorkspaceSummary> {
    const slug = params.slug ?? slugifyDisplayName(params.displayName);

    return withSystemTransaction(this.db, async (tx) => {
      const existing = await tx
        .select({ id: tenants.id })
        .from(tenants)
        .where(eq(tenants.slug, slug))
        .limit(1);

      if (existing.length > 0) {
        throw new DomainConflictError('WORKSPACE_SLUG_TAKEN', 'Workspace slug is already in use.');
      }

      const [tenant] = await tx
        .insert(tenants)
        .values({
          workspaceRef: generateOpaqueRef('ws'),
          slug,
          displayName: params.displayName,
          isPersonal: false,
          planTier: 'standard',
          status: 'active',
        })
        .returning();

      await tx.insert(tenantMemberships).values({
        tenantId: tenant.id,
        userId: params.userId,
        memberRef: generateOpaqueRef('mem'),
        role: 'owner',
      });

      await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${tenant.id}, true)`);
      await tx.insert(auditLogs).values({
        tenantId: tenant.id,
        actorUserId: params.userId,
        action: 'workspace.created',
        resourceType: 'workspace',
        resourceId: tenant.id,
        metadataSafe: { slug: tenant.slug, isPersonal: false },
        requestId: params.requestId,
      });

      return {
        workspaceRef: tenant.workspaceRef,
        slug: tenant.slug,
        displayName: tenant.displayName,
        isPersonal: tenant.isPersonal,
        planTier: tenant.planTier as PlanTier,
        role: 'owner',
        createdAt: tenant.createdAt.toISOString(),
      };
    });
  }

  async listMembers(internalTenantId: string): Promise<WorkspaceMember[]> {
    return withTenantTransaction(
      this.db,
      internalTenantId,
      async (tx) => {
        const rows = await tx
          .select({
            memberRef: tenantMemberships.memberRef,
            email: users.email,
            displayName: users.displayName,
            role: tenantMemberships.role,
            joinedAt: tenantMemberships.createdAt,
          })
          .from(tenantMemberships)
          .innerJoin(users, eq(tenantMemberships.userId, users.id))
          .where(eq(tenantMemberships.tenantId, internalTenantId))
          .orderBy(tenantMemberships.createdAt);

        return rows.map((r) => ({
          memberRef: r.memberRef,
          email: r.email,
          displayName: r.displayName,
          role: r.role as TenantRole,
          joinedAt: r.joinedAt.toISOString(),
        }));
      },
      { appRole: this.appRole }
    );
  }

  async updateMemberRole(params: {
    internalTenantId: string;
    actorUserId: string;
    actorRole: TenantRole;
    memberRef: string;
    newRole: TenantRole;
    requestId: string;
  }): Promise<WorkspaceMember> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [target] = await tx
          .select({
            id: tenantMemberships.id,
            userId: tenantMemberships.userId,
            memberRef: tenantMemberships.memberRef,
            role: tenantMemberships.role,
            joinedAt: tenantMemberships.createdAt,
            email: users.email,
            displayName: users.displayName,
          })
          .from(tenantMemberships)
          .innerJoin(users, eq(tenantMemberships.userId, users.id))
          .where(
            and(
              eq(tenantMemberships.tenantId, params.internalTenantId),
              eq(tenantMemberships.memberRef, params.memberRef)
            )
          )
          .limit(1);

        if (!target) {
          throw new DomainNotFoundError('MEMBER_NOT_FOUND', 'Workspace member not found.');
        }

        const currentRole = target.role as TenantRole;
        if (
          (currentRole === 'owner' || params.newRole === 'owner') &&
          params.actorRole !== 'owner'
        ) {
          throw new DomainForbiddenError(
            'OWNER_PRIVILEGE_REQUIRED',
            'Only a workspace owner can assign or modify the owner role.'
          );
        }

        if (currentRole === 'owner' && params.newRole !== 'owner') {
          const owners = await tx
            .select({ id: tenantMemberships.id })
            .from(tenantMemberships)
            .where(
              and(
                eq(tenantMemberships.tenantId, params.internalTenantId),
                eq(tenantMemberships.role, 'owner')
              )
            );
          if (owners.length <= 1) {
            throw new DomainConflictError(
              'LAST_OWNER_PROTECTED',
              'Cannot demote the last remaining workspace owner.'
            );
          }
        }

        await tx
          .update(tenantMemberships)
          .set({ role: params.newRole, updatedAt: new Date() })
          .where(eq(tenantMemberships.id, target.id));

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'member.role_updated',
          resourceType: 'membership',
          resourceId: target.id,
          metadataSafe: {
            memberRef: target.memberRef,
            previousRole: currentRole,
            newRole: params.newRole,
          },
          requestId: params.requestId,
        });

        return {
          memberRef: target.memberRef,
          email: target.email,
          displayName: target.displayName,
          role: params.newRole,
          joinedAt: target.joinedAt.toISOString(),
        };
      },
      { appRole: this.appRole }
    );
  }

  async removeMember(params: {
    internalTenantId: string;
    actorUserId: string;
    actorRole: TenantRole;
    memberRef: string;
    requestId: string;
  }): Promise<void> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const [target] = await tx
          .select()
          .from(tenantMemberships)
          .where(
            and(
              eq(tenantMemberships.tenantId, params.internalTenantId),
              eq(tenantMemberships.memberRef, params.memberRef)
            )
          )
          .limit(1);

        if (!target) {
          throw new DomainNotFoundError('MEMBER_NOT_FOUND', 'Workspace member not found.');
        }

        if (target.role === 'owner' && params.actorRole !== 'owner') {
          throw new DomainForbiddenError(
            'OWNER_PRIVILEGE_REQUIRED',
            'Only a workspace owner can remove another owner.'
          );
        }

        if (target.role === 'owner') {
          const owners = await tx
            .select({ id: tenantMemberships.id })
            .from(tenantMemberships)
            .where(
              and(
                eq(tenantMemberships.tenantId, params.internalTenantId),
                eq(tenantMemberships.role, 'owner')
              )
            );
          if (owners.length <= 1) {
            throw new DomainConflictError(
              'LAST_OWNER_PROTECTED',
              'Cannot remove the last remaining workspace owner.'
            );
          }
        }

        await tx.delete(tenantMemberships).where(eq(tenantMemberships.id, target.id));

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'member.removed',
          resourceType: 'membership',
          resourceId: target.id,
          metadataSafe: {
            memberRef: target.memberRef,
            removedRole: target.role,
          },
          requestId: params.requestId,
        });
      },
      { appRole: this.appRole }
    );
  }

  async createInvitation(
    params: CreateInvitationParams
  ): Promise<{ invitation: InvitationSummary; inviteToken: string }> {
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = hashInvitationToken(rawToken);
    const normalizedEmail = params.invitedEmail.trim().toLowerCase();
    const expiresAt = new Date(Date.now() + params.expiresInHours * 3600 * 1000);

    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const existingMember = await tx
          .select({ id: tenantMemberships.id })
          .from(tenantMemberships)
          .innerJoin(users, eq(tenantMemberships.userId, users.id))
          .where(
            and(
              eq(tenantMemberships.tenantId, params.internalTenantId),
              eq(users.email, normalizedEmail)
            )
          )
          .limit(1);

        if (existingMember.length > 0) {
          throw new DomainConflictError(
            'ALREADY_WORKSPACE_MEMBER',
            'User is already a member of this workspace.'
          );
        }

        const [created] = await tx
          .insert(workspaceInvitations)
          .values({
            tenantId: params.internalTenantId,
            invitedEmail: normalizedEmail,
            role: params.role,
            tokenHash,
            invitedBy: params.actorUserId,
            expiresAt,
          })
          .returning();

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'invitation.created',
          resourceType: 'invitation',
          resourceId: created.id,
          metadataSafe: {
            role: params.role,
            expiresAt: created.expiresAt.toISOString(),
          },
          requestId: params.requestId,
        });

        return {
          invitation: {
            id: created.id,
            invitedEmail: created.invitedEmail,
            role: created.role as InvitableRole,
            status: deriveInvitationStatus(created),
            expiresAt: created.expiresAt.toISOString(),
            createdAt: created.createdAt.toISOString(),
            acceptedAt: null,
            revokedAt: null,
          },
          inviteToken: rawToken,
        };
      },
      { appRole: this.appRole }
    );
  }

  async listInvitations(internalTenantId: string): Promise<InvitationSummary[]> {
    return withTenantTransaction(
      this.db,
      internalTenantId,
      async (tx) => {
        const rows = await tx
          .select({
            id: workspaceInvitations.id,
            invitedEmail: workspaceInvitations.invitedEmail,
            role: workspaceInvitations.role,
            expiresAt: workspaceInvitations.expiresAt,
            createdAt: workspaceInvitations.createdAt,
            acceptedAt: workspaceInvitations.acceptedAt,
            revokedAt: workspaceInvitations.revokedAt,
          })
          .from(workspaceInvitations)
          .where(eq(workspaceInvitations.tenantId, internalTenantId))
          .orderBy(desc(workspaceInvitations.createdAt));

        return rows.map((r) => ({
          id: r.id,
          invitedEmail: r.invitedEmail,
          role: r.role as InvitableRole,
          status: deriveInvitationStatus(r),
          expiresAt: r.expiresAt.toISOString(),
          createdAt: r.createdAt.toISOString(),
          acceptedAt: r.acceptedAt ? r.acceptedAt.toISOString() : null,
          revokedAt: r.revokedAt ? r.revokedAt.toISOString() : null,
        }));
      },
      { appRole: this.appRole }
    );
  }

  async revokeInvitation(params: {
    internalTenantId: string;
    actorUserId: string;
    invitationId: string;
    requestId: string;
  }): Promise<void> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        const updated = await tx
          .update(workspaceInvitations)
          .set({ revokedAt: new Date() })
          .where(
            and(
              eq(workspaceInvitations.tenantId, params.internalTenantId),
              eq(workspaceInvitations.id, params.invitationId),
              isNull(workspaceInvitations.acceptedAt),
              isNull(workspaceInvitations.revokedAt)
            )
          )
          .returning({ id: workspaceInvitations.id });

        if (updated.length === 0) {
          throw new DomainNotFoundError(
            'INVITATION_NOT_REVOCABLE',
            'Pending invitation not found or already finalized.'
          );
        }

        await tx.insert(auditLogs).values({
          tenantId: params.internalTenantId,
          actorUserId: params.actorUserId,
          action: 'invitation.revoked',
          resourceType: 'invitation',
          resourceId: params.invitationId,
          metadataSafe: {},
          requestId: params.requestId,
        });
      },
      { appRole: this.appRole }
    );
  }

  async acceptInvitation(params: AcceptInvitationParams): Promise<WorkspaceSummary> {
    if (!params.emailVerified) {
      throw new DomainForbiddenError(
        'EMAIL_VERIFICATION_REQUIRED',
        'Verified email is required to accept a workspace invitation.'
      );
    }

    const tokenHash = hashInvitationToken(params.token);
    const normalizedEmail = params.acceptingUserEmail.trim().toLowerCase();

    return withSystemTransaction(this.db, async (tx) => {
      // Look up invitation by tokenHash first so we can bind transaction-local tenant context
      const [invite] = await tx
        .select()
        .from(workspaceInvitations)
        .where(eq(workspaceInvitations.tokenHash, tokenHash))
        .limit(1);

      if (!invite) {
        throw new DomainNotFoundError('INVITATION_INVALID', 'Invitation token is invalid.');
      }

      if (invite.revokedAt) {
        throw new DomainConflictError('INVITATION_REVOKED', 'Invitation has been revoked.');
      }
      if (invite.acceptedAt) {
        throw new DomainConflictError('INVITATION_ALREADY_USED', 'Invitation has already been accepted.');
      }
      if (invite.expiresAt.getTime() <= Date.now()) {
        throw new DomainConflictError('INVITATION_EXPIRED', 'Invitation has expired.');
      }
      if (invite.invitedEmail.toLowerCase() !== normalizedEmail) {
        throw new DomainForbiddenError(
          'INVITATION_EMAIL_MISMATCH',
          'Invitation was issued to a different email address.'
        );
      }

      // Bind tenant context inside this transaction before touching RLS-protected tables
      await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${invite.tenantId}, true)`);

      const consumed = await tx
        .update(workspaceInvitations)
        .set({
          acceptedAt: new Date(),
          acceptedBy: params.acceptingUserId,
        })
        .where(
          and(
            eq(workspaceInvitations.id, invite.id),
            eq(workspaceInvitations.tenantId, invite.tenantId),
            isNull(workspaceInvitations.acceptedAt),
            isNull(workspaceInvitations.revokedAt)
          )
        )
        .returning();

      if (consumed.length === 0) {
        throw new DomainConflictError('INVITATION_ALREADY_USED', 'Invitation has already been accepted.');
      }

      const [tenant] = await tx
        .select()
        .from(tenants)
        .where(and(eq(tenants.id, invite.tenantId), eq(tenants.status, 'active')))
        .limit(1);

      if (!tenant) {
        throw new DomainNotFoundError('WORKSPACE_UNAVAILABLE', 'Target workspace is not active.');
      }

      await tx
        .insert(tenantMemberships)
        .values({
          tenantId: invite.tenantId,
          userId: params.acceptingUserId,
          memberRef: generateOpaqueRef('mem'),
          role: invite.role,
        })
        .onConflictDoNothing();

      await tx.insert(auditLogs).values({
        tenantId: invite.tenantId,
        actorUserId: params.acceptingUserId,
        action: 'invitation.accepted',
        resourceType: 'invitation',
        resourceId: invite.id,
        metadataSafe: { role: invite.role },
        requestId: params.requestId,
      });

      return {
        workspaceRef: tenant.workspaceRef,
        slug: tenant.slug,
        displayName: tenant.displayName,
        isPersonal: tenant.isPersonal,
        planTier: tenant.planTier as PlanTier,
        role: invite.role as TenantRole,
        createdAt: tenant.createdAt.toISOString(),
      };
    });
  }

  async listAuditLogs(params: {
    internalTenantId: string;
    limit: number;
    cursor?: string;
  }): Promise<{ items: AuditLogEntry[]; nextCursor: string | null }> {
    return withTenantTransaction(
      this.db,
      params.internalTenantId,
      async (tx) => {
        let cursorDate: Date | null = null;
        if (params.cursor) {
          const [cursorRow] = await tx
            .select({ createdAt: auditLogs.createdAt })
            .from(auditLogs)
            .where(
              and(
                eq(auditLogs.tenantId, params.internalTenantId),
                eq(auditLogs.id, params.cursor)
              )
            )
            .limit(1);
          cursorDate = cursorRow?.createdAt ?? null;
        }

        const rows = await tx
          .select({
            id: auditLogs.id,
            action: auditLogs.action,
            resourceType: auditLogs.resourceType,
            resourceId: auditLogs.resourceId,
            actorEmail: users.email,
            metadataSafe: auditLogs.metadataSafe,
            requestId: auditLogs.requestId,
            createdAt: auditLogs.createdAt,
          })
          .from(auditLogs)
          .leftJoin(users, eq(auditLogs.actorUserId, users.id))
          .where(
            cursorDate
              ? and(
                  eq(auditLogs.tenantId, params.internalTenantId),
                  lt(auditLogs.createdAt, cursorDate)
                )
              : eq(auditLogs.tenantId, params.internalTenantId)
          )
          .orderBy(desc(auditLogs.createdAt))
          .limit(params.limit + 1);

        const hasMore = rows.length > params.limit;
        const page = hasMore ? rows.slice(0, params.limit) : rows;
        return {
          items: page.map((r) => ({
            id: r.id,
            action: r.action,
            resourceType: r.resourceType,
            resourceId: r.resourceId,
            actorEmail: r.actorEmail,
            metadataSafe: (r.metadataSafe ?? {}) as Record<string, unknown>,
            requestId: r.requestId,
            createdAt: r.createdAt.toISOString(),
          })),
          nextCursor: hasMore ? page[page.length - 1].id : null,
        };
      },
      { appRole: this.appRole }
    );
  }
}
