import crypto from 'crypto';
import { and, eq, sql } from 'drizzle-orm';
import { withSystemTransaction, type TransactionalDatabase } from '../rls.ts';
import { auditLogs, tenantMemberships, tenants, users } from '../schema.ts';

export interface AuthenticatedFirebaseIdentity {
  firebaseUid: string;
  email: string;
  emailVerified: boolean;
  displayName: string | null;
}

export interface ProvisionedUserSession {
  internalUserId: string;
  email: string;
  displayName: string | null;
  primaryTenantId: string;
}

function generateOpaqueRef(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(12).toString('hex')}`;
}

function generatePersonalSlug(firebaseUid: string): string {
  const hash = crypto.createHash('sha256').update(firebaseUid).digest('hex').slice(0, 10);
  return `personal-${hash}`;
}

export class UserRepository {
  constructor(private readonly db: TransactionalDatabase) {}

  async syncUserAndEnsurePersonalWorkspace(
    identity: AuthenticatedFirebaseIdentity,
    requestId: string
  ): Promise<ProvisionedUserSession> {
    return withSystemTransaction(this.db, async (tx) => {
      const normalizedEmail = identity.email.trim().toLowerCase();

      const [user] = await tx
        .insert(users)
        .values({
          firebaseUid: identity.firebaseUid,
          email: normalizedEmail,
          displayName: identity.displayName,
          lastLoginAt: new Date(),
        })
        .onConflictDoUpdate({
          target: users.firebaseUid,
          set: {
            email: normalizedEmail,
            displayName: identity.displayName,
            lastLoginAt: new Date(),
            updatedAt: new Date(),
          },
        })
        .returning();

      const existingMemberships = await tx
        .select({
          tenantId: tenantMemberships.tenantId,
          isPersonal: tenants.isPersonal,
        })
        .from(tenantMemberships)
        .innerJoin(tenants, eq(tenantMemberships.tenantId, tenants.id))
        .where(and(eq(tenantMemberships.userId, user.id), eq(tenants.status, 'active')));

      if (existingMemberships.length > 0) {
        const personal = existingMemberships.find((m) => m.isPersonal) ?? existingMemberships[0];
        return {
          internalUserId: user.id,
          email: user.email,
          displayName: user.displayName,
          primaryTenantId: personal.tenantId,
        };
      }

      // Atomic personal workspace creation guarded by unique personal slug
      const personalSlug = generatePersonalSlug(identity.firebaseUid);
      let [personalTenant] = await tx
        .select()
        .from(tenants)
        .where(eq(tenants.slug, personalSlug));

      if (!personalTenant) {
        const inserted = await tx
          .insert(tenants)
          .values({
            workspaceRef: generateOpaqueRef('ws'),
            slug: personalSlug,
            displayName: 'Personal Workspace',
            isPersonal: true,
            planTier: 'standard',
            status: 'active',
          })
          .onConflictDoNothing({ target: tenants.slug })
          .returning();

        if (inserted.length > 0) {
          personalTenant = inserted[0];
        } else {
          const [refetched] = await tx
            .select()
            .from(tenants)
            .where(eq(tenants.slug, personalSlug));
          personalTenant = refetched;
        }
      }

      await tx
        .insert(tenantMemberships)
        .values({
          tenantId: personalTenant.id,
          userId: user.id,
          memberRef: generateOpaqueRef('mem'),
          role: 'owner',
        })
        .onConflictDoNothing();

      await tx.execute(
        sql`SELECT set_config('app.current_tenant_id', ${personalTenant.id}, true)`
      );

      await tx.insert(auditLogs).values({
        tenantId: personalTenant.id,
        actorUserId: user.id,
        action: 'workspace.personal_provisioned',
        resourceType: 'workspace',
        resourceId: personalTenant.id,
        metadataSafe: { isPersonal: true },
        requestId,
      });

      return {
        internalUserId: user.id,
        email: user.email,
        displayName: user.displayName,
        primaryTenantId: personalTenant.id,
      };
    });
  }
}
