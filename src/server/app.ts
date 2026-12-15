import express, { Router, type Express } from 'express';
import type { AppContainer } from './container.ts';
import { createFirebaseAuthMiddleware } from './middleware/auth.ts';
import { correlationIdMiddleware } from './middleware/correlation-id.ts';
import { errorSanitizerMiddleware, HttpError } from './middleware/error-handler.ts';
import { createRateLimiter } from './middleware/rate-limit.ts';
import { securityHeadersMiddleware } from './middleware/security-headers.ts';
import { createTenantContextMiddleware } from './middleware/tenant-context.ts';
import { createHealthRouter } from './routes/health.ts';
import { createIntelligenceRouter } from './routes/intelligence.ts';
import { createInvitationsRouter } from './routes/invitations.ts';
import { createMeRouter } from './routes/me.ts';
import { createProjectsRouter } from './routes/projects.ts';
import { createWorkspacesRouter } from './routes/workspaces.ts';

export function createApiApp(container: AppContainer): Express {
  const app = express();
  app.disable('x-powered-by');

  app.use(correlationIdMiddleware);
  app.use(securityHeadersMiddleware(container.isProduction));
  app.use(express.json({ limit: '256kb' }));

  const standardLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 120,
    keyPrefix: 'api_std',
  });
  const inviteCreateLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 20,
    keyPrefix: 'api_invite_create',
  });
  const inviteAcceptLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 10,
    keyPrefix: 'api_invite_accept',
  });
  const uploadLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 10,
    keyPrefix: 'api_snapshot_upload',
  });
  const analysisLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 20,
    keyPrefix: 'api_e01_analysis',
  });

  const requireAuth = createFirebaseAuthMiddleware(
    container.tokenVerifier,
    container.userRepository
  );
  const resolveTenant = createTenantContextMiddleware(container.workspaceRepository);

  const v1 = Router();
  v1.use(createHealthRouter());
  v1.use(standardLimiter);
  v1.use(createMeRouter(requireAuth, resolveTenant, container.workspaceService));
  v1.use(
    createWorkspacesRouter(
      requireAuth,
      resolveTenant,
      inviteCreateLimiter,
      container.workspaceService
    )
  );
  v1.use(
    createInvitationsRouter(requireAuth, inviteAcceptLimiter, container.workspaceService)
  );
  v1.use(createProjectsRouter(requireAuth, resolveTenant, container.projectService));
  v1.use(
    createIntelligenceRouter(
      requireAuth,
      resolveTenant,
      uploadLimiter,
      analysisLimiter,
      container.snapshotService,
      container.engine01Service,
      container.engine01Limits.maxCompressedBytes
    )
  );

  v1.use((_req, _res, next) => {
    next(new HttpError(404, 'ENDPOINT_NOT_FOUND', 'API endpoint not found.'));
  });

  app.use('/api/v1', v1);
  app.use(errorSanitizerMiddleware);

  return app;
}
