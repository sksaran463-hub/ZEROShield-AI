import { PGlite } from '@electric-sql/pglite';
import { drizzle } from 'drizzle-orm/pglite';
import { runSqlMigrations } from '../../src/server/db/migrate.ts';
import type { TransactionalDatabase } from '../../src/server/db/rls.ts';
import * as schema from '../../src/server/db/schema.ts';

export interface PgTestContext {
  client: PGlite;
  db: ReturnType<typeof drizzle<typeof schema>> & TransactionalDatabase;
  appRole: string;
  close: () => Promise<void>;
}

export async function createPgTestContext(): Promise<PgTestContext> {
  const client = new PGlite();
  const db = drizzle(client, { schema });

  await runSqlMigrations({
    queryRows: async (sqlText, params) => {
      const res = await client.query(sqlText, params);
      return res.rows;
    },
    execScript: async (sqlText) => {
      await client.exec(sqlText);
    },
  });

  const appRole = 'zeroshield_app';
  await client.exec(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${appRole}') THEN
        CREATE ROLE ${appRole} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
      END IF;
    END $$;
    GRANT USAGE ON SCHEMA public TO ${appRole};
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${appRole};
  `);

  return {
    client,
    db,
    appRole,
    close: async () => {
      await client.close();
    },
  };
}
