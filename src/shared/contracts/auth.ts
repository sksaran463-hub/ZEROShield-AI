import { z } from 'zod';
import { WorkspaceRefSchema, WorkspaceSlugSchema } from './common.ts';

export const TenantRoleSchema = z.enum(['owner', 'admin', 'analyst', 'viewer']);
export type TenantRole = z.infer<typeof TenantRoleSchema>;

export const PlanTierSchema = z.enum(['standard', 'pro', 'enterprise']);
export type PlanTier = z.infer<typeof PlanTierSchema>;

export const WorkspaceSummarySchema = z.object({
  workspaceRef: WorkspaceRefSchema,
  slug: WorkspaceSlugSchema,
  displayName: z.string().min(1).max(100),
  isPersonal: z.boolean(),
  planTier: PlanTierSchema,
  role: TenantRoleSchema,
  createdAt: z.string().datetime(),
});
export type WorkspaceSummary = z.infer<typeof WorkspaceSummarySchema>;

export const UserProfileSchema = z.object({
  email: z.string().email(),
  displayName: z.string().nullable(),
});
export type UserProfile = z.infer<typeof UserProfileSchema>;

export const MeResponseSchema = z.object({
  user: UserProfileSchema,
  activeWorkspace: WorkspaceSummarySchema,
  workspaces: z.array(WorkspaceSummarySchema),
});
export type MeResponse = z.infer<typeof MeResponseSchema>;
