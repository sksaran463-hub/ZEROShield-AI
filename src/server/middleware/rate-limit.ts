import type { NextFunction, Request, Response } from 'express';
import { HttpError } from './error-handler.ts';

interface RateLimitBucket {
  count: number;
  resetAtMs: number;
}

export interface RateLimitOptions {
  windowMs: number;
  maxRequests: number;
  keyPrefix: string;
}

export function createRateLimiter(options: RateLimitOptions) {
  const buckets = new Map<string, RateLimitBucket>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    // Periodically bound memory usage
    if (buckets.size > 10000) {
      for (const [k, v] of buckets.entries()) {
        if (v.resetAtMs <= now) {
          buckets.delete(k);
        }
      }
      if (buckets.size > 10000) {
        buckets.clear();
      }
    }

    const identityKey = req.authSession?.internalUserId ?? req.ip ?? 'unknown';
    const key = `${options.keyPrefix}:${identityKey}`;
    const existing = buckets.get(key);

    if (!existing || existing.resetAtMs <= now) {
      buckets.set(key, { count: 1, resetAtMs: now + options.windowMs });
      res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
      res.setHeader('X-RateLimit-Remaining', String(options.maxRequests - 1));
      next();
      return;
    }

    if (existing.count >= options.maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((existing.resetAtMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      next(new HttpError(429, 'RATE_LIMIT_EXCEEDED', 'Too many requests. Please retry later.'));
      return;
    }

    existing.count += 1;
    res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, options.maxRequests - existing.count)));
    next();
  };
}
