import { z } from 'zod';

export const UuidSchema = z.string().uuid();

export const WorkspaceRefSchema = z
  .string()
  .trim()
  .min(3)
  .max(64)
  .regex(/^(ws_[a-f0-9]{16,32}|[a-z0-9][a-z0-9-]{1,48}[a-z0-9])$/, {
    message: 'Invalid workspace reference or slug format.',
  });

export const WorkspaceSlugSchema = z
  .string()
  .trim()
  .min(3)
  .max(50)
  .regex(/^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/, {
    message: 'Workspace slug must be lowercase alphanumeric with hyphens (3-50 chars).',
  });

export const MemberRefSchema = z
  .string()
  .trim()
  .regex(/^mem_[a-f0-9]{16,32}$/, {
    message: 'Invalid member reference format.',
  });

export const EngineIdSchema = z.enum(['E01', 'E02', 'E03', 'E04', 'E05', 'E06']);
export type EngineId = z.infer<typeof EngineIdSchema>;

export const ModuleIdSchema = z.enum([
  'M01', 'M02', 'M03', 'M04', 'M05', 'M06', 'M07', 'M08',
  'M09', 'M10', 'M11', 'M12', 'M13', 'M14', 'M15', 'M16',
  'M17', 'M18', 'M19', 'M20', 'M21', 'M22', 'M23', 'M24',
]);
export type ModuleId = z.infer<typeof ModuleIdSchema>;

export const PaginationQuerySchema = z
  .object({
    limit: z.coerce.number().int().min(1).max(100).default(20),
    cursor: UuidSchema.optional(),
  })
  .strict();

export type PaginationQuery = z.infer<typeof PaginationQuerySchema>;

export const ErrorDetailSchema = z.object({
  path: z.string(),
  message: z.string(),
});

export const ErrorEnvelopeSchema = z.object({
  error: z.object({
    code: z.string(),
    message: z.string(),
    requestId: z.string(),
    details: z.array(ErrorDetailSchema).optional(),
  }),
});
export type ErrorEnvelope = z.infer<typeof ErrorEnvelopeSchema>;

export const HealthResponseSchema = z.object({
  status: z.literal('ok'),
  version: z.string(),
});
export type HealthResponse = z.infer<typeof HealthResponseSchema>;
