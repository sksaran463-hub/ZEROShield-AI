import type { NextFunction, Request, Response } from 'express';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import type {
  AuthenticatedFirebaseIdentity,
  ProvisionedUserSession,
  UserRepository,
} from '../db/repositories/user-repository.ts';
import { HttpError } from './error-handler.ts';

declare global {
  namespace Express {
    interface Request {
      authSession?: ProvisionedUserSession & { emailVerified: boolean };
    }
  }
}

export interface ITokenVerifier {
  verifyIdToken(token: string): Promise<AuthenticatedFirebaseIdentity>;
}

export class FirebaseAdminTokenVerifier implements ITokenVerifier {
  private readonly projectId: string | undefined;

  constructor(projectId?: string) {
    this.projectId = projectId?.trim() || undefined;
  }

  async verifyIdToken(token: string): Promise<AuthenticatedFirebaseIdentity> {
    if (!this.projectId) {
      throw new HttpError(
        503,
        'AUTH_NOT_CONFIGURED',
        'Authentication provider is not configured.'
      );
    }

    const app = getApps().length
      ? getApp()
      : initializeApp({ projectId: this.projectId });

    const decoded = await getAuth(app).verifyIdToken(token);
    if (!decoded.uid || !decoded.email) {
      throw new HttpError(
        401,
        'INVALID_TOKEN_CLAIMS',
        'Authentication token is missing required identity claims.'
      );
    }

    return {
      firebaseUid: decoded.uid,
      email: decoded.email,
      emailVerified: Boolean(decoded.email_verified),
      displayName: typeof decoded.name === 'string' ? decoded.name : null,
    };
  }
}

export function createFirebaseAuthMiddleware(
  tokenVerifier: ITokenVerifier,
  userRepository: UserRepository
) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const authHeader = req.headers.authorization;
      if (!authHeader || !authHeader.startsWith('Bearer ')) {
        throw new HttpError(401, 'UNAUTHORIZED', 'Missing Bearer authentication token.');
      }

      const token = authHeader.slice('Bearer '.length).trim();
      if (!token) {
        throw new HttpError(401, 'UNAUTHORIZED', 'Empty Bearer authentication token.');
      }

      let identity: AuthenticatedFirebaseIdentity;
      try {
        identity = await tokenVerifier.verifyIdToken(token);
      } catch (err) {
        if (err instanceof HttpError) throw err;
        throw new HttpError(401, 'INVALID_TOKEN', 'Authentication token is invalid or expired.');
      }

      const session = await userRepository.syncUserAndEnsurePersonalWorkspace(
        identity,
        req.requestId
      );

      req.authSession = {
        ...session,
        emailVerified: identity.emailVerified,
      };
      next();
    } catch (err) {
      next(err);
    }
  };
}
