import fs from 'fs';
import path from 'path';

export interface MigrationSqlRunner {
  queryRows(sqlText: string, params?: unknown[]): Promise<unknown[]>;
  execScript(sqlText: string): Promise<void>;
}

export async function runSqlMigrations(
  runner: MigrationSqlRunner,
  migrationsDir = path.resolve(process.cwd(), 'src/server/db/migrations')
): Promise<string[]> {
  await runner.execScript(`
    CREATE TABLE IF NOT EXISTS _zeroshield_migrations (
      filename TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const applied: string[] = [];
  for (const filename of files) {
    const existing = await runner.queryRows(
      'SELECT filename FROM _zeroshield_migrations WHERE filename = $1',
      [filename]
    );

    if (existing.length > 0) {
      continue;
    }

    const fullPath = path.join(migrationsDir, filename);
    const content = fs.readFileSync(fullPath, 'utf8');
    await runner.execScript(content);
    await runner.queryRows(
      'INSERT INTO _zeroshield_migrations (filename) VALUES ($1)',
      [filename]
    );
    applied.push(filename);
  }

  return applied;
}
