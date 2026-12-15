import type { NextFunction, Request, Response } from 'express';
import type { TenantRole } from '../../shared/contracts/auth.ts';
import { HttpError } from './error-handler.ts';

export function requireRole(...allowedRoles: TenantRole[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    const ctx = req.tenantContext;
    if (!ctx) {
      next(new HttpError(403, 'WORKSPACE_ACCESS_DENIED', 'Workspace context is required.'));
      return;
    }

    if (!allowedRoles.includes(ctx.role)) {
      next(
        new HttpError(
          403,
          'INSUFFICIENT_ROLE',
          'You do not have permission to perform this action in this workspace.'
        )
      );
      return;
    }

    next();
  };
}
