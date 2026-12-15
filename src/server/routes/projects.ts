import { Router, type Request, type RequestHandler } from 'express';
import { PaginationQuerySchema, type PaginationQuery } from '../../shared/contracts/common.ts';
import { CreateProjectSchema, ProjectParamsSchema } from '../../shared/contracts/project.ts';
import { requireRole } from '../middleware/rbac.ts';
import { validateRequest } from '../middleware/validate.ts';
import type { ProjectService } from '../services/project-service.ts';

export function createProjectsRouter(
  requireAuth: RequestHandler,
  resolveTenant: RequestHandler,
  projectService: ProjectService
): Router {
  const router = Router();

  router.post(
    '/projects',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst'),
    validateRequest({ body: CreateProjectSchema }),
    async (req, res, next) => {
      try {
        const project = await projectService.createProject(
          req.tenantContext!,
          req.body,
          req.requestId
        );
        res.status(201).json({ project });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/projects',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ query: PaginationQuerySchema }),
    async (req, res, next) => {
      try {
        const query = (req as Request & { validatedQuery?: PaginationQuery }).validatedQuery!;
        const result = await projectService.listProjects(
          req.tenantContext!,
          query.limit,
          query.cursor
        );
        res.status(200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/projects/:projectId',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: ProjectParamsSchema }),
    async (req, res, next) => {
      try {
        const project = await projectService.getProject(
          req.tenantContext!,
          req.params.projectId
        );
        res.status(200).json({ project });
      } catch (err) {
        next(err);
      }
    }
  );

  router.delete(
    '/projects/:projectId',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin'),
    validateRequest({ params: ProjectParamsSchema }),
    async (req, res, next) => {
      try {
        await projectService.deleteProject(
          req.tenantContext!,
          req.params.projectId,
          req.requestId
        );
        res.status(204).send();
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
