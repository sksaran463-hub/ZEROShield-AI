import type { NextFunction, Request, Response } from 'express';
import type { TenantRole } from '../../shared/contracts/auth.ts';
import { WorkspaceRefSchema } from '../../shared/contracts/common.ts';
import type { WorkspaceRepository } from '../db/repositories/workspace-repository.ts';
import { HttpError } from './error-handler.ts';

export interface TenantContext {
  internalTenantId: string;
  workspaceRef: string;
  workspaceSlug: string;
  role: TenantRole;
  userId: string;
}

declare global {
  namespace Express {
    interface Request {
      tenantContext?: TenantContext;
    }
  }
}

export function createTenantContextMiddleware(workspaceRepository: WorkspaceRepository) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const authSession = req.authSession;
      if (!authSession) {
        throw new HttpError(401, 'UNAUTHORIZED', 'Authentication is required.');
      }

      const paramRef =
        typeof req.params.workspaceRef === 'string' ? req.params.workspaceRef : undefined;
      const headerRef = req.header('x-workspace-ref')?.trim();
      const requestedRef = paramRef ?? (headerRef && headerRef.length > 0 ? headerRef : undefined);

      if (requestedRef) {
        const parsed = WorkspaceRefSchema.safeParse(requestedRef);
        if (!parsed.success) {
          throw new HttpError(403, 'WORKSPACE_ACCESS_DENIED', 'Access to requested workspace denied.');
        }

        const membership = await workspaceRepository.resolveMembershipByRef(
          authSession.internalUserId,
          parsed.data
        );
        if (!membership) {
          throw new HttpError(403, 'WORKSPACE_ACCESS_DENIED', 'Access to requested workspace denied.');
        }

        req.tenantContext = {
          internalTenantId: membership.internalTenantId,
          workspaceRef: membership.workspaceRef,
          workspaceSlug: membership.slug,
          role: membership.role,
          userId: authSession.internalUserId,
        };
        next();
        return;
      }

      const workspaces = await workspaceRepository.listWorkspacesForUser(
        authSession.internalUserId
      );
      const primary =
        workspaces.find((w) => w.internalTenantId === authSession.primaryTenantId) ??
        workspaces[0];

      if (!primary) {
        throw new HttpError(403, 'WORKSPACE_ACCESS_DENIED', 'No active workspace membership found.');
      }

      req.tenantContext = {
        internalTenantId: primary.internalTenantId,
        workspaceRef: primary.workspaceRef,
        workspaceSlug: primary.slug,
        role: primary.role,
        userId: authSession.internalUserId,
      };
      next();
    } catch (err) {
      next(err);
    }
  };
}
