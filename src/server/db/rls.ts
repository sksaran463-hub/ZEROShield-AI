import { sql, type ExtractTablesWithRelations } from 'drizzle-orm';
import type { PgDatabase, PgQueryResultHKT, PgTransaction } from 'drizzle-orm/pg-core';
import { UuidSchema } from '../../shared/contracts/common.ts';
import type * as schema from './schema.ts';

export type SchemaTables = typeof schema;
export type SchemaRelations = ExtractTablesWithRelations<SchemaTables>;

export type DrizzleExecutor = Pick<
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  PgDatabase<any, SchemaTables, SchemaRelations>,
  'select' | 'insert' | 'update' | 'delete' | 'execute'
>;

export interface TransactionalDatabase {
  transaction<T>(
    fn: (
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      tx: PgTransaction<any, SchemaTables, SchemaRelations>
    ) => Promise<T>
  ): Promise<T>;
}

/**
 * Runs a callback inside an explicit PostgreSQL transaction and binds
 * `app.current_tenant_id` strictly to the current transaction (`is_local = true`).
 * Never uses session-level `SET` so pooled connections cannot leak tenant state.
 */
export async function withTenantTransaction<T>(
  db: TransactionalDatabase,
  internalTenantId: string,
  fn: (tx: DrizzleExecutor) => Promise<T>,
  options?: { appRole?: string }
): Promise<T> {
  const validTenantId = UuidSchema.parse(internalTenantId);

  return db.transaction(async (tx) => {
    if (options?.appRole) {
      if (!/^[a-z_][a-z0-9_]*$/.test(options.appRole)) {
        throw new Error('Invalid PostgreSQL role identifier.');
      }
      await tx.execute(sql.raw(`SET LOCAL ROLE ${options.appRole}`));
    }
    await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${validTenantId}, true)`);
    return fn(tx);
  });
}

/**
 * Runs a system-level transaction (e.g., user provisioning or invitation token lookup
 * prior to tenant context resolution). Clears `app.current_tenant_id` explicitly.
 */
export async function withSystemTransaction<T>(
  db: TransactionalDatabase,
  fn: (tx: DrizzleExecutor) => Promise<T>
): Promise<T> {
  return db.transaction(async (tx) => {
    await tx.execute(sql`SELECT set_config('app.current_tenant_id', '', true)`);
    return fn(tx);
  });
}

export type AnyPgDrizzleDb = PgDatabase<PgQueryResultHKT, SchemaTables, SchemaRelations>;
