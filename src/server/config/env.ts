import { z } from 'zod';

const ServerEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  APP_URL: z.string().optional(),
  FIREBASE_PROJECT_ID: z.string().trim().optional(),
  SQL_HOST: z.string().trim().optional(),
  SQL_PORT: z.coerce.number().int().min(1).max(65535).default(5432),
  SQL_DB_NAME: z.string().trim().optional(),
  SQL_USER: z.string().trim().optional(),
  SQL_PASSWORD: z.string().optional(),
});

export type ServerEnv = z.infer<typeof ServerEnvSchema>;

export function loadServerEnv(source: Record<string, string | undefined> = process.env): ServerEnv {
  return ServerEnvSchema.parse(source);
}
