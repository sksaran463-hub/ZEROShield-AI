import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { withTenantTransaction } from '../../src/server/db/rls.ts';
import { projects, tenants, users } from '../../src/server/db/schema.ts';
import { createPgTestContext, type PgTestContext } from '../helpers/pg-test-harness.ts';

describe('PostgreSQL Row-Level Security (RLS) Tenant Isolation', () => {
  let ctx: PgTestContext;
  let tenantAId: string;
  let tenantBId: string;
  let userAId: string;
  let userBId: string;
  let projectAId: string;
  let projectBId: string;

  beforeAll(async () => {
    ctx = await createPgTestContext();

    const [tA] = await ctx.db
      .insert(tenants)
      .values({
        workspaceRef: 'ws_aaaaaaaaaaaaaaaaaaaaaaaa',
        slug: 'tenant-alpha',
        displayName: 'Alpha Org',
      })
      .returning();
    const [tB] = await ctx.db
      .insert(tenants)
      .values({
        workspaceRef: 'ws_bbbbbbbbbbbbbbbbbbbbbbbb',
        slug: 'tenant-beta',
        displayName: 'Beta Org',
      })
      .returning();
    tenantAId = tA.id;
    tenantBId = tB.id;

    const [uA] = await ctx.db
      .insert(users)
      .values({ firebaseUid: 'uid-alpha', email: 'alpha@example.com' })
      .returning();
    const [uB] = await ctx.db
      .insert(users)
      .values({ firebaseUid: 'uid-beta', email: 'beta@example.com' })
      .returning();
    userAId = uA.id;
    userBId = uB.id;

    const [pA] = await withTenantTransaction(
      ctx.db,
      tenantAId,
      async (tx) =>
        tx
          .insert(projects)
          .values({ tenantId: tenantAId, name: 'Alpha API', createdBy: userAId })
          .returning(),
      { appRole: ctx.appRole }
    );
    const [pB] = await withTenantTransaction(
      ctx.db,
      tenantBId,
      async (tx) =>
        tx
          .insert(projects)
          .values({ tenantId: tenantBId, name: 'Beta Vault', createdBy: userBId })
          .returning(),
      { appRole: ctx.appRole }
    );
    projectAId = pA.id;
    projectBId = pB.id;
  });

  afterAll(async () => {
    await ctx.close();
  });

  it('prevents Tenant A from selecting Tenant B projects even by exact UUID without WHERE clause', async () => {
    const visibleToA = await withTenantTransaction(
      ctx.db,
      tenantAId,
      async (tx) => tx.select().from(projects),
      { appRole: ctx.appRole }
    );
    expect(visibleToA).toHaveLength(1);
    expect(visibleToA[0].id).toBe(projectAId);

    const crossLookup = await withTenantTransaction(
      ctx.db,
      tenantAId,
      async (tx) => tx.select().from(projects).where(eq(projects.id, projectBId)),
      { appRole: ctx.appRole }
    );
    expect(crossLookup).toHaveLength(0);
  });

  it('blocks cross-tenant INSERT, UPDATE, and DELETE via PostgreSQL RLS', async () => {
    await expect(
      withTenantTransaction(
        ctx.db,
        tenantAId,
        async (tx) =>
          tx.insert(projects).values({
            tenantId: tenantBId,
            name: 'Spoofed Project',
            createdBy: userAId,
          }),
        { appRole: ctx.appRole }
      )
    ).rejects.toThrow();

    const updated = await withTenantTransaction(
      ctx.db,
      tenantAId,
      async (tx) =>
        tx
          .update(projects)
          .set({ name: 'Hijacked' })
          .where(eq(projects.id, projectBId))
          .returning(),
      { appRole: ctx.appRole }
    );
    expect(updated).toHaveLength(0);

    const deleted = await withTenantTransaction(
      ctx.db,
      tenantAId,
      async (tx) => tx.delete(projects).where(eq(projects.id, projectBId)).returning(),
      { appRole: ctx.appRole }
    );
    expect(deleted).toHaveLength(0);
  });

  it('fails closed outside withTenantTransaction and leaves zero residual tenant state on pooled connections', async () => {
    // Run Tenant A transaction first
    await withTenantTransaction(
      ctx.db,
      tenantAId,
      async (tx) => tx.select().from(projects),
      { appRole: ctx.appRole }
    );

    // Subsequent transaction on the same connection without set_config must see 0 rows and fail INSERT
    const bareSelect = await ctx.db.transaction(async (tx) => {
      await tx.execute(sql.raw(`SET LOCAL ROLE ${ctx.appRole}`));
      return tx.select().from(projects);
    });
    expect(bareSelect).toHaveLength(0);

    await expect(
      ctx.db.transaction(async (tx) => {
        await tx.execute(sql.raw(`SET LOCAL ROLE ${ctx.appRole}`));
        return tx.insert(projects).values({
          tenantId: tenantAId,
          name: 'Unscoped Insert',
          createdBy: userAId,
        });
      })
    ).rejects.toThrow();
  });
});
