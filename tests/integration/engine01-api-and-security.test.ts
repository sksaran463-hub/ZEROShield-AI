import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApiApp } from '../../src/server/app.ts';
import { createAppContainer } from '../../src/server/container.ts';
import type { AuthenticatedFirebaseIdentity } from '../../src/server/db/repositories/user-repository.ts';
import { withTenantTransaction } from '../../src/server/db/rls.ts';
import { codeIntelligenceArtifacts, codeIntelligenceRuns } from '../../src/server/db/schema.ts';
import { InMemorySnapshotStorage } from '../../src/server/engines/engine01-code-intelligence/snapshot-storage.ts';
import type { ITokenVerifier } from '../../src/server/middleware/auth.ts';
import {
  CodeIntelligenceArtifactSchema,
  CodeIntelligenceRunSchema,
  ProjectSnapshotSchema,
} from '../../src/shared/contracts/intelligence.ts';
import { buildTarGzBuffer, buildZipBuffer } from '../helpers/archive-fixtures.ts';
import { createPgTestContext, type PgTestContext } from '../helpers/pg-test-harness.ts';

class StubTokenVerifier implements ITokenVerifier {
  private readonly tokens = new Map<string, AuthenticatedFirebaseIdentity>([
    [
      'token-alice',
      {
        firebaseUid: 'fb-e01-alice',
        email: 'alice.e01@example.com',
        emailVerified: true,
        displayName: 'Alice Owner',
      },
    ],
    [
      'token-bob',
      {
        firebaseUid: 'fb-e01-bob',
        email: 'bob.e01@example.com',
        emailVerified: true,
        displayName: 'Bob Viewer',
      },
    ],
    [
      'token-carol',
      {
        firebaseUid: 'fb-e01-carol',
        email: 'carol.e01@example.com',
        emailVerified: true,
        displayName: 'Carol Outsider',
      },
    ],
  ]);

  async verifyIdToken(token: string): Promise<AuthenticatedFirebaseIdentity> {
    const found = this.tokens.get(token);
    if (!found) throw new Error('Invalid token');
    return found;
  }
}

describe('Engine 01 Integration & Security Suite (API, RLS, RBAC, Adversarial Archives)', () => {
  let pgCtx: PgTestContext;
  let container: ReturnType<typeof createAppContainer>;
  let app: ReturnType<typeof createApiApp>;
  let workspaceTempRoot: string;

  beforeAll(async () => {
    pgCtx = await createPgTestContext();
    workspaceTempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'zs-e01-int-'));
    container = createAppContainer({
      db: pgCtx.db,
      tokenVerifier: new StubTokenVerifier(),
      appRole: pgCtx.appRole,
      snapshotStorage: new InMemorySnapshotStorage(),
      workspaceBaseTempRoot: workspaceTempRoot,
      isProduction: false,
    });
    app = createApiApp(container);
  });

  afterAll(async () => {
    await container.engine01Service.drainActiveRuns();
    fs.rmSync(workspaceTempRoot, { recursive: true, force: true });
    await pgCtx.close();
  });

  it('runs end-to-end archive upload, Engine 01 analysis, artifact endpoints, RBAC, tenant isolation, and secret non-leakage', async () => {
    const secretCanary = 'sk_live_canary_99887766554433221100';

    // 1. Alice creates workspace + project and invites Bob as viewer
    const wsRes = await request(app)
      .post('/api/v1/workspaces')
      .set('Authorization', 'Bearer token-alice')
      .send({ displayName: 'Engine 01 Lab', slug: 'e01-lab' });
    expect(wsRes.status).toBe(201);
    const wsRef = wsRes.body.workspace.workspaceRef as string;

    const invRes = await request(app)
      .post(`/api/v1/workspaces/${wsRef}/invitations`)
      .set('Authorization', 'Bearer token-alice')
      .send({ email: 'bob.e01@example.com', role: 'viewer' });
    expect(invRes.status).toBe(201);

    const acceptRes = await request(app)
      .post('/api/v1/invitations/accept')
      .set('Authorization', 'Bearer token-bob')
      .send({ token: invRes.body.inviteToken });
    expect(acceptRes.status).toBe(200);

    const projRes = await request(app)
      .post('/api/v1/projects')
      .set('Authorization', 'Bearer token-alice')
      .set('X-Workspace-Ref', wsRef)
      .send({ name: 'checkout-service', description: 'API service' });
    expect(projRes.status).toBe(201);
    const projectId = projRes.body.project.id as string;

    // 2. Build realistic project ZIP containing synthetic secret canary (must never leak!)
    const repoZip = await buildZipBuffer([
      {
        name: 'package.json',
        content: JSON.stringify({
          name: 'checkout-service',
          main: 'src/server.ts',
          dependencies: { express: '^4.21.0', 'drizzle-orm': '^0.45.0' },
          devDependencies: { typescript: '^5.8.0' },
        }),
      },
      { name: 'tsconfig.json', content: '{"compilerOptions":{"strict":true}}' },
      { name: '.env', content: `STRIPE_SECRET_KEY=${secretCanary}\nPORT=3000\n` },
      {
        name: 'src/server.ts',
        content: `
          import express from 'express';
          import { checkoutRouter } from './routes/checkout';
          const app = express();
          app.use('/api', checkoutRouter);
          app.listen(3000);
        `,
      },
      {
        name: 'src/routes/checkout.ts',
        content: `
          import express from 'express';
          export const checkoutRouter = express.Router();
          checkoutRouter.post('/pay', (req, res) => {
            const key = "${secretCanary}";
            if (req.body && key) { res.json({ ok: true }); }
          });
        `,
      },
      { name: 'src/db/orders.ts', content: 'export function findOrder(id: string) { return id; }\n' },
      { name: 'node_modules/express/index.js', content: 'module.exports = {};' },
    ]);

    // 3. Viewer (Bob) CANNOT upload an archive
    const bobUpload = await request(app)
      .post(`/api/v1/projects/${projectId}/snapshots`)
      .set('Authorization', 'Bearer token-bob')
      .set('X-Workspace-Ref', wsRef)
      .attach('archive', repoZip, 'checkout.zip');
    expect(bobUpload.status).toBe(403);

    // 4. Owner (Alice) uploads ZIP archive
    const uploadRes = await request(app)
      .post(`/api/v1/projects/${projectId}/snapshots`)
      .set('Authorization', 'Bearer token-alice')
      .set('X-Workspace-Ref', wsRef)
      .attach('archive', repoZip, 'checkout.zip');
    expect(uploadRes.status).toBe(201);
    const snapshot = ProjectSnapshotSchema.parse(uploadRes.body.snapshot);
    expect(snapshot.archiveFormat).toBe('zip');
    expect(snapshot.fileCount).toBe(7);
    expect(snapshot.ingestionStatus).toBe('completed');
    expect(JSON.stringify(uploadRes.body)).not.toContain('storageObjectKey');
    expect(JSON.stringify(uploadRes.body)).not.toContain('tenantId');

    // 5. Viewer (Bob) can check ingestion status & snapshot list, CANNOT start Engine 01 analysis
    const bobSnapGet = await request(app)
      .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}`)
      .set('Authorization', 'Bearer token-bob')
      .set('X-Workspace-Ref', wsRef);
    expect(bobSnapGet.status).toBe(200);

    const bobAnalyze = await request(app)
      .post(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence`)
      .set('Authorization', 'Bearer token-bob')
      .set('X-Workspace-Ref', wsRef)
      .send({});
    expect(bobAnalyze.status).toBe(403);

    // 6. Alice triggers Engine 01 analysis
    const startRes = await request(app)
      .post(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence`)
      .set('Authorization', 'Bearer token-alice')
      .set('X-Workspace-Ref', wsRef)
      .send({});
    expect(startRes.status).toBe(202);
    const run = CodeIntelligenceRunSchema.parse(startRes.body.analysis);

    await container.engine01Service.waitForRun(run.id);

    // Ephemeral workspace must be purged after run
    expect(fs.readdirSync(workspaceTempRoot)).toHaveLength(0);

    // 7. Retrieve analysis status and all intelligence artifact endpoints (as Viewer Bob)
    const statusRes = await request(app)
      .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence/status`)
      .set('Authorization', 'Bearer token-bob')
      .set('X-Workspace-Ref', wsRef);
    expect(statusRes.status).toBe(200);
    expect(statusRes.body.analysis.status).toBe('completed');

    const fullRes = await request(app)
      .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence`)
      .set('Authorization', 'Bearer token-bob')
      .set('X-Workspace-Ref', wsRef);
    expect(fullRes.status).toBe(200);
    const artifact = CodeIntelligenceArtifactSchema.parse(fullRes.body.intelligence);
    expect(artifact.projectOverview.primaryLanguage).toBe('TypeScript');
    expect(artifact.projectOverview.detectedFrameworks).toContain('Express');
    expect(artifact.projectOverview.detectedFrameworks).toContain('Drizzle ORM');
    expect(artifact.fileInventorySummary.exclusionCountsByDirectory.node_modules).toBe(1);
    expect(artifact.entryPoints.some((e) => e.relativePath === 'src/server.ts')).toBe(true);
    expect(artifact.architectureClassification.primaryStyle).toBe('backend_api');

    const [overviewRes, langRes, fwRes, invRes2, mapRes] = await Promise.all([
      request(app)
        .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence/overview`)
        .set('Authorization', 'Bearer token-bob')
        .set('X-Workspace-Ref', wsRef),
      request(app)
        .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence/languages`)
        .set('Authorization', 'Bearer token-bob')
        .set('X-Workspace-Ref', wsRef),
      request(app)
        .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence/frameworks`)
        .set('Authorization', 'Bearer token-bob')
        .set('X-Workspace-Ref', wsRef),
      request(app)
        .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence/inventory`)
        .set('Authorization', 'Bearer token-bob')
        .set('X-Workspace-Ref', wsRef),
      request(app)
        .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence/mapping`)
        .set('Authorization', 'Bearer token-bob')
        .set('X-Workspace-Ref', wsRef),
    ]);

    expect(overviewRes.status).toBe(200);
    expect(langRes.status).toBe(200);
    expect(fwRes.status).toBe(200);
    expect(invRes2.status).toBe(200);
    expect(mapRes.status).toBe(200);

    // 8. Secret canary & internal OS path non-leakage check across all responses & audit logs
    const serializedAll = JSON.stringify([
      uploadRes.body,
      statusRes.body,
      fullRes.body,
      overviewRes.body,
      langRes.body,
      fwRes.body,
      invRes2.body,
      mapRes.body,
    ]);
    expect(serializedAll).not.toContain(secretCanary);
    expect(serializedAll).not.toContain(workspaceTempRoot);
    expect(serializedAll).not.toContain('tenantId');

    // 9. Cross-tenant isolation (Carol cannot read Alice's snapshot or intelligence, nor via RLS)
    const carolWsAttempt = await request(app)
      .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence`)
      .set('Authorization', 'Bearer token-carol')
      .set('X-Workspace-Ref', wsRef);
    expect(carolWsAttempt.status).toBe(403);

    const carolIdorAttempt = await request(app)
      .get(`/api/v1/projects/${projectId}/snapshots/${snapshot.id}/intelligence`)
      .set('Authorization', 'Bearer token-carol');
    expect(carolIdorAttempt.status).toBe(404);

    // Direct PostgreSQL RLS check on code_intelligence_runs & code_intelligence_artifacts
    const carolMe = await request(app)
      .get('/api/v1/me')
      .set('Authorization', 'Bearer token-carol');
    const carolWsRef = carolMe.body.activeWorkspace.workspaceRef as string;
    const carolUserRow = (
      await pgCtx.client.query<{ id: string }>(
        `SELECT id FROM users WHERE firebase_uid = 'fb-e01-carol'`
      )
    ).rows[0];
    const carolMembership = await container.workspaceRepository.resolveMembershipByRef(
      carolUserRow.id,
      carolWsRef
    );

    const rlsRunsSeen = await withTenantTransaction(
      pgCtx.db,
      carolMembership!.internalTenantId,
      async (tx) => tx.select().from(codeIntelligenceRuns),
      { appRole: pgCtx.appRole }
    );
    const rlsArtifactsSeen = await withTenantTransaction(
      pgCtx.db,
      carolMembership!.internalTenantId,
      async (tx) => tx.select().from(codeIntelligenceArtifacts),
      { appRole: pgCtx.appRole }
    );
    expect(rlsRunsSeen).toHaveLength(0);
    expect(rlsArtifactsSeen).toHaveLength(0);
  });

  it('rejects malicious ZIP/TAR uploads cleanly at HTTP boundary without creating snapshots or temp leaks', async () => {
    const projRes = await request(app)
      .post('/api/v1/projects')
      .set('Authorization', 'Bearer token-alice')
      .send({ name: 'adversarial-target' });
    expect(projRes.status).toBe(201);
    const projectId = projRes.body.project.id as string;

    const traversalZip = await buildZipBuffer([
      { name: '../../../etc/passwd', content: 'root:x:0:0' },
    ]);
    const traversalRes = await request(app)
      .post(`/api/v1/projects/${projectId}/snapshots`)
      .set('Authorization', 'Bearer token-alice')
      .attach('archive', traversalZip, 'evil.zip');
    expect(traversalRes.status).toBe(400);
    expect(traversalRes.body.error.code).toBe('ARCHIVE_PATH_TRAVERSAL');
    expect(JSON.stringify(traversalRes.body)).not.toContain(workspaceTempRoot);

    const symlinkTar = await buildTarGzBuffer([
      { name: 'src/app.ts', content: 'export const x = 1;' },
      { name: 'src/sym', type: 'symlink', linkname: '/etc/shadow' },
    ]);
    const symlinkRes = await request(app)
      .post(`/api/v1/projects/${projectId}/snapshots`)
      .set('Authorization', 'Bearer token-alice')
      .attach('archive', symlinkTar, 'evil.tar.gz');
    expect(symlinkRes.status).toBe(400);
    expect(symlinkRes.body.error.code).toBe('ARCHIVE_UNSAFE_ENTRY');

    // Verify no snapshot rows were created for rejected uploads
    const listRes = await request(app)
      .get(`/api/v1/projects/${projectId}/snapshots`)
      .set('Authorization', 'Bearer token-alice');
    expect(listRes.status).toBe(200);
    expect(listRes.body.items).toHaveLength(0);
    expect(fs.readdirSync(workspaceTempRoot)).toHaveLength(0);
  });
});
