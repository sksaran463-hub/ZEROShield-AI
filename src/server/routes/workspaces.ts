import { Router, type Request, type RequestHandler } from 'express';
import { PaginationQuerySchema, type PaginationQuery } from '../../shared/contracts/common.ts';
import {
  CreateInvitationSchema,
  CreateWorkspaceSchema,
  InvitationParamsSchema,
  MemberParamsSchema,
  UpdateMemberRoleSchema,
  WorkspaceParamsSchema,
} from '../../shared/contracts/workspace.ts';
import { requireRole } from '../middleware/rbac.ts';
import { validateRequest } from '../middleware/validate.ts';
import type { WorkspaceService } from '../services/workspace-service.ts';

export function createWorkspacesRouter(
  requireAuth: RequestHandler,
  resolveTenant: RequestHandler,
  inviteLimiter: RequestHandler,
  workspaceService: WorkspaceService
): Router {
  const router = Router();

  router.get('/workspaces', requireAuth, async (req, res, next) => {
    try {
      const items = await workspaceService.listUserWorkspaces(req.authSession!.internalUserId);
      res.status(200).json({ items });
    } catch (err) {
      next(err);
    }
  });

  router.post(
    '/workspaces',
    requireAuth,
    validateRequest({ body: CreateWorkspaceSchema }),
    async (req, res, next) => {
      try {
        const workspace = await workspaceService.createWorkspace(
          req.authSession!.internalUserId,
          req.body,
          req.requestId
        );
        res.status(201).json({ workspace });
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/workspaces/:workspaceRef/members',
    requireAuth,
    validateRequest({ params: WorkspaceParamsSchema }),
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    async (req, res, next) => {
      try {
        const items = await workspaceService.listMembers(req.tenantContext!);
        res.status(200).json({ items });
      } catch (err) {
        next(err);
      }
    }
  );

  router.patch(
    '/workspaces/:workspaceRef/members/:memberRef',
    requireAuth,
    validateRequest({ params: MemberParamsSchema, body: UpdateMemberRoleSchema }),
    resolveTenant,
    requireRole('owner', 'admin'),
    async (req, res, next) => {
      try {
        const member = await workspaceService.updateMemberRole(
          req.tenantContext!,
          req.params.memberRef,
          req.body,
          req.requestId
        );
        res.status(200).json({ member });
      } catch (err) {
        next(err);
      }
    }
  );

  router.delete(
    '/workspaces/:workspaceRef/members/:memberRef',
    requireAuth,
    validateRequest({ params: MemberParamsSchema }),
    resolveTenant,
    requireRole('owner', 'admin'),
    async (req, res, next) => {
      try {
        await workspaceService.removeMember(
          req.tenantContext!,
          req.params.memberRef,
          req.requestId
        );
        res.status(204).send();
      } catch (err) {
        next(err);
      }
    }
  );

  router.post(
    '/workspaces/:workspaceRef/invitations',
    requireAuth,
    inviteLimiter,
    validateRequest({ params: WorkspaceParamsSchema, body: CreateInvitationSchema }),
    resolveTenant,
    requireRole('owner', 'admin'),
    async (req, res, next) => {
      try {
        const result = await workspaceService.createInvitation(
          req.tenantContext!,
          req.body,
          req.requestId
        );
        res.status(201).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/workspaces/:workspaceRef/invitations',
    requireAuth,
    validateRequest({ params: WorkspaceParamsSchema }),
    resolveTenant,
    requireRole('owner', 'admin'),
    async (req, res, next) => {
      try {
        const items = await workspaceService.listInvitations(req.tenantContext!);
        res.status(200).json({ items });
      } catch (err) {
        next(err);
      }
    }
  );

  router.delete(
    '/workspaces/:workspaceRef/invitations/:invitationId',
    requireAuth,
    validateRequest({ params: InvitationParamsSchema }),
    resolveTenant,
    requireRole('owner', 'admin'),
    async (req, res, next) => {
      try {
        await workspaceService.revokeInvitation(
          req.tenantContext!,
          req.params.invitationId,
          req.requestId
        );
        res.status(204).send();
      } catch (err) {
        next(err);
      }
    }
  );

  router.get(
    '/workspaces/:workspaceRef/audit-logs',
    requireAuth,
    validateRequest({ params: WorkspaceParamsSchema, query: PaginationQuerySchema }),
    resolveTenant,
    requireRole('owner', 'admin'),
    async (req, res, next) => {
      try {
        const query = (req as Request & { validatedQuery?: PaginationQuery }).validatedQuery!;
        const result = await workspaceService.listAuditLogs(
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

  return router;
}
