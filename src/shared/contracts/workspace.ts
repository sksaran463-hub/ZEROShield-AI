import { z } from 'zod';
import { TenantRoleSchema, WorkspaceSummarySchema } from './auth.ts';
import { MemberRefSchema, UuidSchema, WorkspaceRefSchema, WorkspaceSlugSchema } from './common.ts';

export const WorkspaceParamsSchema = z
  .object({
    workspaceRef: WorkspaceRefSchema,
  })
  .strict();

export const MemberParamsSchema = z
  .object({
    workspaceRef: WorkspaceRefSchema,
    memberRef: MemberRefSchema,
  })
  .strict();

export const InvitationParamsSchema = z
  .object({
    workspaceRef: WorkspaceRefSchema,
    invitationId: UuidSchema,
  })
  .strict();

export const CreateWorkspaceSchema = z
  .object({
    displayName: z.string().trim().min(2).max(80),
    slug: WorkspaceSlugSchema.optional(),
  })
  .strict();
export type CreateWorkspaceInput = z.infer<typeof CreateWorkspaceSchema>;

export const WorkspaceListResponseSchema = z.object({
  items: z.array(WorkspaceSummarySchema),
});

export const WorkspaceMemberSchema = z.object({
  memberRef: MemberRefSchema,
  email: z.string().email(),
  displayName: z.string().nullable(),
  role: TenantRoleSchema,
  joinedAt: z.string().datetime(),
});
export type WorkspaceMember = z.infer<typeof WorkspaceMemberSchema>;

export const UpdateMemberRoleSchema = z
  .object({
    role: TenantRoleSchema,
  })
  .strict();
export type UpdateMemberRoleInput = z.infer<typeof UpdateMemberRoleSchema>;

export const InvitableRoleSchema = z.enum(['admin', 'analyst', 'viewer']);
export type InvitableRole = z.infer<typeof InvitableRoleSchema>;

export const CreateInvitationSchema = z
  .object({
    email: z.string().trim().email().max(254),
    role: InvitableRoleSchema,
    expiresInHours: z.number().int().min(1).max(168).default(72),
  })
  .strict();
export type CreateInvitationInput = z.infer<typeof CreateInvitationSchema>;

export const InvitationStatusSchema = z.enum(['pending', 'accepted', 'revoked', 'expired']);
export type InvitationStatus = z.infer<typeof InvitationStatusSchema>;

export const InvitationSummarySchema = z.object({
  id: UuidSchema,
  invitedEmail: z.string().email(),
  role: InvitableRoleSchema,
  status: InvitationStatusSchema,
  expiresAt: z.string().datetime(),
  createdAt: z.string().datetime(),
  acceptedAt: z.string().datetime().nullable(),
  revokedAt: z.string().datetime().nullable(),
});
export type InvitationSummary = z.infer<typeof InvitationSummarySchema>;

export const CreateInvitationResponseSchema = z.object({
  invitation: InvitationSummarySchema,
  inviteToken: z.string().min(32),
});
export type CreateInvitationResponse = z.infer<typeof CreateInvitationResponseSchema>;

export const AcceptInvitationSchema = z
  .object({
    token: z.string().trim().min(32).max(256),
  })
  .strict();
export type AcceptInvitationInput = z.infer<typeof AcceptInvitationSchema>;

export const AcceptInvitationResponseSchema = z.object({
  workspace: WorkspaceSummarySchema,
});

export const AuditLogEntrySchema = z.object({
  id: UuidSchema,
  action: z.string(),
  resourceType: z.string(),
  resourceId: UuidSchema.nullable(),
  actorEmail: z.string().email().nullable(),
  metadataSafe: z.record(z.string(), z.unknown()),
  requestId: z.string(),
  createdAt: z.string().datetime(),
});
export type AuditLogEntry = z.infer<typeof AuditLogEntrySchema>;

export const AuditLogListResponseSchema = z.object({
  items: z.array(AuditLogEntrySchema),
  nextCursor: UuidSchema.nullable(),
});
