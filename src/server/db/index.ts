import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _zeroshieldPgPool: Pool | undefined;
}

export type AppDatabase = NodePgDatabase<typeof schema>;

export interface PgPoolConfigInput {
  host?: string;
  port?: number;
  user?: string;
  password?: string;
  database?: string;
  max?: number;
}

export function createPool(config?: PgPoolConfigInput): Pool {
  if (!global._zeroshieldPgPool) {
    global._zeroshieldPgPool = new Pool({
      host: config?.host ?? process.env.SQL_HOST,
      port: config?.port ?? (process.env.SQL_PORT ? Number(process.env.SQL_PORT) : 5432),
      user: config?.user ?? process.env.SQL_USER,
      password: config?.password ?? process.env.SQL_PASSWORD,
      database: config?.database ?? process.env.SQL_DB_NAME,
      max: config?.max ?? 10,
      connectionTimeoutMillis: 15000,
    });

    global._zeroshieldPgPool.on('error', (err) => {
      console.error('Unexpected idle PostgreSQL pool error:', err.message);
    });
  }
  return global._zeroshieldPgPool;
}

export function createDrizzleDb(config?: PgPoolConfigInput): AppDatabase {
  const pool = createPool(config);
  return drizzle(pool, { schema });
}
