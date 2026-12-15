import { z } from 'zod';
import { UuidSchema, WorkspaceRefSchema } from './common.ts';

export const ProjectParamsSchema = z
  .object({
    projectId: UuidSchema,
  })
  .strict();

export const CreateProjectSchema = z
  .object({
    name: z
      .string()
      .trim()
      .min(2)
      .max(100)
      .regex(/^[a-zA-Z0-9._ -]+$/, {
        message: 'Project name contains unsupported characters.',
      }),
    description: z.string().trim().max(500).optional(),
    repositoryUrl: z
      .string()
      .trim()
      .url()
      .refine((url) => url.startsWith('https://'), {
        message: 'Repository URL must use https://.',
      })
      .optional(),
    defaultBranch: z.string().trim().min(1).max(100).default('main'),
  })
  .strict();
export type CreateProjectInput = z.infer<typeof CreateProjectSchema>;

export const ProjectSchema = z.object({
  id: UuidSchema,
  workspaceRef: WorkspaceRefSchema,
  name: z.string(),
  description: z.string().nullable(),
  repositoryUrl: z.string().nullable(),
  defaultBranch: z.string(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type Project = z.infer<typeof ProjectSchema>;

export const ProjectListResponseSchema = z.object({
  items: z.array(ProjectSchema),
  nextCursor: UuidSchema.nullable(),
});
export type ProjectListResponse = z.infer<typeof ProjectListResponseSchema>;
