import { describe, expect, it } from 'vitest';
import { WorkspaceRefSchema } from '../../src/shared/contracts/common.ts';
import { CreateProjectSchema } from '../../src/shared/contracts/project.ts';
import {
  CreateInvitationSchema,
  CreateWorkspaceSchema,
  UpdateMemberRoleSchema,
} from '../../src/shared/contracts/workspace.ts';

describe('Shared Zod Contracts', () => {
  it('accepts valid workspace refs and slugs while rejecting malformed ones', () => {
    expect(WorkspaceRefSchema.safeParse('ws_0123456789abcdef01234567').success).toBe(true);
    expect(WorkspaceRefSchema.safeParse('acme-security-team').success).toBe(true);
    expect(WorkspaceRefSchema.safeParse('../etc/passwd').success).toBe(false);
    expect(WorkspaceRefSchema.safeParse('A').success).toBe(false);
  });

  it('rejects unknown fields via strict schemas (prevents tenantId injection)', () => {
    const res = CreateProjectSchema.safeParse({
      name: 'my-app',
      tenantId: '00000000-0000-0000-0000-000000000001',
    });
    expect(res.success).toBe(false);
  });

  it('rejects non-https repository URLs in CreateProjectSchema', () => {
    const res = CreateProjectSchema.safeParse({
      name: 'my-app',
      repositoryUrl: 'http://insecure.example.com/repo.git',
    });
    expect(res.success).toBe(false);
  });

  it('disallows inviting owner role directly', () => {
    const res = CreateInvitationSchema.safeParse({
      email: 'alice@example.com',
      role: 'owner',
    });
    expect(res.success).toBe(false);
  });

  it('validates workspace creation and member role updates', () => {
    expect(
      CreateWorkspaceSchema.safeParse({ displayName: 'Acme Security', slug: 'acme-sec' }).success
    ).toBe(true);
    expect(UpdateMemberRoleSchema.safeParse({ role: 'admin' }).success).toBe(true);
    expect(UpdateMemberRoleSchema.safeParse({ role: 'superadmin' }).success).toBe(false);
  });
});
