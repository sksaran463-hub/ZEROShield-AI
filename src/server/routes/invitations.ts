import { Router, type RequestHandler } from 'express';
import { AcceptInvitationSchema } from '../../shared/contracts/workspace.ts';
import { validateRequest } from '../middleware/validate.ts';
import type { WorkspaceService } from '../services/workspace-service.ts';

export function createInvitationsRouter(
  requireAuth: RequestHandler,
  inviteAcceptLimiter: RequestHandler,
  workspaceService: WorkspaceService
): Router {
  const router = Router();

  router.post(
    '/invitations/accept',
    requireAuth,
    inviteAcceptLimiter,
    validateRequest({ body: AcceptInvitationSchema }),
    async (req, res, next) => {
      try {
        const auth = req.authSession!;
        const workspace = await workspaceService.acceptInvitation({
          input: req.body,
          userId: auth.internalUserId,
          email: auth.email,
          emailVerified: auth.emailVerified,
          requestId: req.requestId,
        });
        res.status(200).json({ workspace });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
