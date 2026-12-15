import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApiApp } from '../../src/server/app.ts';
import { createAppContainer } from '../../src/server/container.ts';
import type { AuthenticatedFirebaseIdentity } from '../../src/server/db/repositories/user-repository.ts';
import type { ITokenVerifier } from '../../src/server/middleware/auth.ts';
import { createPgTestContext, type PgTestContext } from '../helpers/pg-test-harness.ts';

class StubTokenVerifier implements ITokenVerifier {
  private readonly tokens = new Map<string, AuthenticatedFirebaseIdentity>([
    [
      'token-alice',
      {
        firebaseUid: 'fb-alice',
        email: 'alice@example.com',
        emailVerified: true,
        displayName: 'Alice Owner',
      },
    ],
    [
      'token-bob-verified',
      {
        firebaseUid: 'fb-bob',
        email: 'bob@example.com',
        emailVerified: true,
        displayName: 'Bob Analyst',
      },
    ],
    [
      'token-bob-unverified',
      {
        firebaseUid: 'fb-bob',
        email: 'bob@example.com',
        emailVerified: false,
        displayName: 'Bob Unverified',
      },
    ],
    [
      'token-carol',
      {
        firebaseUid: 'fb-carol',
        email: 'carol@example.com',
        emailVerified: true,
        displayName: 'Carol Outsider',
      },
    ],
  ]);

  async verifyIdToken(token: string): Promise<AuthenticatedFirebaseIdentity> {
    const found = this.tokens.get(token);
    if (!found) {
      throw new Error('Invalid token');
    }
    return found;
  }
}

describe('Phase 01 API Integration (Auth, Workspaces, Invitations, Roles, Projects, Audit)', () => {
  let pgCtx: PgTestContext;
  let app: ReturnType<typeof createApiApp>;

  beforeAll(async () => {
    pgCtx = await createPgTestContext();
    const container = createAppContainer({
      db: pgCtx.db,
      tokenVerifier: new StubTokenVerifier(),
      appRole: pgCtx.appRole,
      isProduction: false,
    });
    app = createApiApp(container);
  });

  afterAll(async () => {
    await pgCtx.close();
  });

  it('exposes sanitized /api/v1/health with security headers', async () => {
    const res = await request(app).get('/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok', version: '1.0.0' });
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['x-request-id']).toBeTruthy();
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  it('rejects unauthenticated or invalid-token requests with 401', async () => {
    const missing = await request(app).get('/api/v1/me');
    expect(missing.status).toBe(401);

    const invalid = await request(app)
      .get('/api/v1/me')
      .set('Authorization', 'Bearer bad-token');
    expect(invalid.status).toBe(401);
  });

  it('auto-provisions personal workspace on first Firebase sign-in without exposing internal tenant UUIDs', async () => {
    const [r1, r2] = await Promise.all([
      request(app).get('/api/v1/me').set('Authorization', 'Bearer token-alice'),
      request(app).get('/api/v1/me').set('Authorization', 'Bearer token-alice'),
    ]);

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r1.body.user.email).toBe('alice@example.com');
    expect(r1.body.activeWorkspace.isPersonal).toBe(true);
    expect(r1.body.activeWorkspace.role).toBe('owner');
    expect(r1.body.activeWorkspace.workspaceRef).toMatch(/^ws_[a-f0-9]+$/);
    expect(r1.body.workspaces).toHaveLength(1);
    expect(JSON.stringify(r1.body)).not.toContain('internalTenantId');
    expect(JSON.stringify(r1.body)).not.toContain('tenantId');
  });

  it('enforces full workspace creation, invitation security, role governance, project isolation, and audit logging', async () => {
    // 1. Alice creates an organization workspace
    const wsRes = await request(app)
      .post('/api/v1/workspaces')
      .set('Authorization', 'Bearer token-alice')
      .send({ displayName: 'Acme Security Team', slug: 'acme-sec' });
    expect(wsRes.status).toBe(201);
    const orgRef = wsRes.body.workspace.workspaceRef as string;
    expect(wsRes.body.workspace.slug).toBe('acme-sec');

    // 2. Alice invites Bob as analyst
    const inviteRes = await request(app)
      .post(`/api/v1/workspaces/${orgRef}/invitations`)
      .set('Authorization', 'Bearer token-alice')
      .send({ email: 'bob@example.com', role: 'analyst', expiresInHours: 24 });
    expect(inviteRes.status).toBe(201);
    const inviteToken = inviteRes.body.inviteToken as string;
    expect(inviteToken.length).toBeGreaterThanOrEqual(32);

    // Listing invitations must NOT return token or tokenHash
    const listInvRes = await request(app)
      .get(`/api/v1/workspaces/${orgRef}/invitations`)
      .set('Authorization', 'Bearer token-alice');
    expect(listInvRes.status).toBe(200);
    expect(JSON.stringify(listInvRes.body)).not.toContain(inviteToken);
    expect(JSON.stringify(listInvRes.body)).not.toContain('tokenHash');

    // 3. Carol (wrong email) cannot accept Bob's invitation
    const wrongEmailRes = await request(app)
      .post('/api/v1/invitations/accept')
      .set('Authorization', 'Bearer token-carol')
      .send({ token: inviteToken });
    expect(wrongEmailRes.status).toBe(403);

    // 4. Bob with unverified email cannot accept
    const unverifiedRes = await request(app)
      .post('/api/v1/invitations/accept')
      .set('Authorization', 'Bearer token-bob-unverified')
      .send({ token: inviteToken });
    expect(unverifiedRes.status).toBe(403);

    // 5. Bob with verified email accepts successfully
    const acceptRes = await request(app)
      .post('/api/v1/invitations/accept')
      .set('Authorization', 'Bearer token-bob-verified')
      .send({ token: inviteToken });
    expect(acceptRes.status).toBe(200);
    expect(acceptRes.body.workspace.slug).toBe('acme-sec');
    expect(acceptRes.body.workspace.role).toBe('analyst');

    // 6. Replay of same invite token is rejected
    const replayRes = await request(app)
      .post('/api/v1/invitations/accept')
      .set('Authorization', 'Bearer token-bob-verified')
      .send({ token: inviteToken });
    expect(replayRes.status).toBe(409);

    // 7. Bob (analyst) can create a project in acme-sec via X-Workspace-Ref
    const projRes = await request(app)
      .post('/api/v1/projects')
      .set('Authorization', 'Bearer token-bob-verified')
      .set('X-Workspace-Ref', 'acme-sec')
      .send({ name: 'payments-core', description: 'Core payment API' });
    expect(projRes.status).toBe(201);
    const projectId = projRes.body.project.id as string;
    expect(projRes.body.project.workspaceRef).toBe(orgRef);

    // 8. Bob (analyst) cannot read audit logs or delete project
    const bobAuditRes = await request(app)
      .get(`/api/v1/workspaces/${orgRef}/audit-logs`)
      .set('Authorization', 'Bearer token-bob-verified');
    expect(bobAuditRes.status).toBe(403);

    const bobDeleteRes = await request(app)
      .delete(`/api/v1/projects/${projectId}`)
      .set('Authorization', 'Bearer token-bob-verified')
      .set('X-Workspace-Ref', orgRef);
    expect(bobDeleteRes.status).toBe(403);

    // 9. Carol (outsider) gets 403 when targeting acme-sec and 404 when querying projectId in her own workspace
    const carolWorkspaceAttempt = await request(app)
      .get('/api/v1/projects')
      .set('Authorization', 'Bearer token-carol')
      .set('X-Workspace-Ref', 'acme-sec');
    expect(carolWorkspaceAttempt.status).toBe(403);

    const carolIdorAttempt = await request(app)
      .get(`/api/v1/projects/${projectId}`)
      .set('Authorization', 'Bearer token-carol');
    expect(carolIdorAttempt.status).toBe(404);

    // 10. Role governance: Alice promotes Bob to admin; Bob still cannot demote Alice (owner)
    const membersRes = await request(app)
      .get(`/api/v1/workspaces/${orgRef}/members`)
      .set('Authorization', 'Bearer token-alice');
    expect(membersRes.status).toBe(200);
    const aliceMember = membersRes.body.items.find((m: { email: string }) => m.email === 'alice@example.com');
    const bobMember = membersRes.body.items.find((m: { email: string }) => m.email === 'bob@example.com');

    const promoteBobRes = await request(app)
      .patch(`/api/v1/workspaces/${orgRef}/members/${bobMember.memberRef}`)
      .set('Authorization', 'Bearer token-alice')
      .send({ role: 'admin' });
    expect(promoteBobRes.status).toBe(200);
    expect(promoteBobRes.body.member.role).toBe('admin');

    const bobDemoteAliceRes = await request(app)
      .patch(`/api/v1/workspaces/${orgRef}/members/${aliceMember.memberRef}`)
      .set('Authorization', 'Bearer token-bob-verified')
      .send({ role: 'viewer' });
    expect(bobDemoteAliceRes.status).toBe(403);

    // Alice cannot demote herself as the last remaining owner
    const aliceSelfDemote = await request(app)
      .patch(`/api/v1/workspaces/${orgRef}/members/${aliceMember.memberRef}`)
      .set('Authorization', 'Bearer token-alice')
      .send({ role: 'admin' });
    expect(aliceSelfDemote.status).toBe(409);

    // 11. Audit logs contain immutable security trail without leaking invite token
    const auditRes = await request(app)
      .get(`/api/v1/workspaces/${orgRef}/audit-logs`)
      .set('Authorization', 'Bearer token-alice');
    expect(auditRes.status).toBe(200);
    const actions = auditRes.body.items.map((a: { action: string }) => a.action);
    expect(actions).toContain('workspace.created');
    expect(actions).toContain('invitation.created');
    expect(actions).toContain('invitation.accepted');
    expect(actions).toContain('project.created');
    expect(actions).toContain('member.role_updated');
    expect(JSON.stringify(auditRes.body)).not.toContain(inviteToken);
  });
});
