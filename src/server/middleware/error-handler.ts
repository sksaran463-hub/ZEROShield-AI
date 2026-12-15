import type { NextFunction, Request, Response } from 'express';
import { ZodError } from 'zod';
import {
  DomainConflictError,
  DomainForbiddenError,
  DomainNotFoundError,
} from '../db/repositories/workspace-repository.ts';
import {
  ArchiveSecurityError,
  Engine01TimeoutError,
} from '../engines/engine01-code-intelligence/errors.ts';

export class HttpError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
    public readonly details?: Array<{ path: string; message: string }>
  ) {
    super(message);
  }
}

export function sanitizePublicMessage(message: string): string {
  // Strip filesystem paths or stack-like fragments if accidentally passed
  return message
    .replace(/\/(?:tmp|app|var|etc|Users|home)\/[^\s'"]+/gi, '[REDACTED_PATH]')
    .replace(/[A-Za-z]:\\[^\s'"]+/g, '[REDACTED_PATH]');
}

export function errorSanitizerMiddleware(
  err: unknown,
  req: Request,
  res: Response,
  _next: NextFunction
): void {
  const requestId = req.requestId ?? 'unknown';

  if (err instanceof HttpError) {
    res.status(err.statusCode).json({
      error: {
        code: err.code,
        message: sanitizePublicMessage(err.message),
        requestId,
        ...(err.details ? { details: err.details } : {}),
      },
    });
    return;
  }

  if (err instanceof ArchiveSecurityError) {
    res.status(err.statusCode).json({
      error: {
        code: err.code,
        message: sanitizePublicMessage(err.message),
        requestId,
      },
    });
    return;
  }

  if (err instanceof Engine01TimeoutError) {
    res.status(504).json({
      error: {
        code: 'ANALYSIS_TIMEOUT',
        message: 'Code intelligence analysis exceeded its execution time budget.',
        requestId,
      },
    });
    return;
  }

  if (
    err instanceof SyntaxError &&
    'status' in err &&
    (err as { status?: number }).status === 400
  ) {
    res.status(400).json({
      error: {
        code: 'INVALID_JSON',
        message: 'Malformed JSON request body.',
        requestId,
      },
    });
    return;
  }

  if (err instanceof ZodError) {
    res.status(400).json({
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Request validation failed.',
        requestId,
        details: err.issues.map((issue) => ({
          path: issue.path.join('.') || 'body',
          message: issue.message,
        })),
      },
    });
    return;
  }

  if (err instanceof DomainConflictError) {
    res.status(409).json({
      error: {
        code: err.code,
        message: sanitizePublicMessage(err.message),
        requestId,
      },
    });
    return;
  }

  if (err instanceof DomainForbiddenError) {
    res.status(403).json({
      error: {
        code: err.code,
        message: sanitizePublicMessage(err.message),
        requestId,
      },
    });
    return;
  }

  if (err instanceof DomainNotFoundError) {
    res.status(404).json({
      error: {
        code: err.code,
        message: sanitizePublicMessage(err.message),
        requestId,
      },
    });
    return;
  }

  // Log full error internally only; return sanitized generic response externally
  console.error(`[${requestId}] Unhandled server error:`, err instanceof Error ? err.message : 'Unknown');
  res.status(500).json({
    error: {
      code: 'INTERNAL_SERVER_ERROR',
      message: 'An unexpected internal error occurred.',
      requestId,
    },
  });
}
