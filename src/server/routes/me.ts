import { Router, type RequestHandler } from 'express';
import { HttpError } from '../middleware/error-handler.ts';
import type { WorkspaceService } from '../services/workspace-service.ts';

export function createMeRouter(
  requireAuth: RequestHandler,
  resolveTenant: RequestHandler,
  workspaceService: WorkspaceService
): Router {
  const router = Router();

  router.get('/me', requireAuth, resolveTenant, async (req, res, next) => {
    try {
      const auth = req.authSession;
      const ctx = req.tenantContext;
      if (!auth || !ctx) {
        throw new HttpError(401, 'UNAUTHORIZED', 'Authentication is required.');
      }

      const workspaces = await workspaceService.listUserWorkspaces(auth.internalUserId);
      const activeWorkspace =
        workspaces.find((w) => w.workspaceRef === ctx.workspaceRef) ?? workspaces[0];

      res.status(200).json({
        user: {
          email: auth.email,
          displayName: auth.displayName,
        },
        activeWorkspace,
        workspaces,
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
