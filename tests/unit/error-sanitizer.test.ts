import type { Request, Response } from 'express';
import { describe, expect, it, vi } from 'vitest';
import {
  errorSanitizerMiddleware,
  HttpError,
  sanitizePublicMessage,
} from '../../src/server/middleware/error-handler.ts';

function createMockRes() {
  const res = {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(payload: unknown) {
      this.body = payload;
      return this;
    },
  };
  return res as unknown as Response & { statusCode: number; body: unknown };
}

describe('Error Sanitizer Middleware', () => {
  it('redacts host OS paths from sanitized messages', () => {
    const sanitized = sanitizePublicMessage(
      'Failed reading /tmp/zeroshield-sandboxes/abc/file.ts and C:\\Users\\admin\\secret'
    );
    expect(sanitized).not.toContain('/tmp/zeroshield-sandboxes');
    expect(sanitized).not.toContain('C:\\Users');
    expect(sanitized).toContain('[REDACTED_PATH]');
  });

  it('strips stack traces and DB internals on unhandled 500 errors', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const req = { requestId: 'req-123' } as Request;
    const res = createMockRes();

    errorSanitizerMiddleware(
      new Error('SELECT * FROM tenants WHERE password = secret at /app/src/server/db/index.ts:42'),
      req,
      res,
      vi.fn()
    );

    expect(res.statusCode).toBe(500);
    expect(res.body).toEqual({
      error: {
        code: 'INTERNAL_SERVER_ERROR',
        message: 'An unexpected internal error occurred.',
        requestId: 'req-123',
      },
    });
    spy.mockRestore();
  });

  it('preserves safe HttpError code and requestId', () => {
    const req = { requestId: 'req-456' } as Request;
    const res = createMockRes();
    errorSanitizerMiddleware(
      new HttpError(403, 'INSUFFICIENT_ROLE', 'Access denied for /var/secret/path'),
      req,
      res,
      vi.fn()
    );
    expect(res.statusCode).toBe(403);
    expect(JSON.stringify(res.body)).not.toContain('/var/secret/path');
  });

  it('maps malformed JSON body SyntaxError to 400 INVALID_JSON', () => {
    const req = { requestId: 'req-789' } as Request;
    const res = createMockRes();
    const jsonErr = Object.assign(new SyntaxError('Unexpected token'), { status: 400 });
    errorSanitizerMiddleware(jsonErr, req, res, vi.fn());
    expect(res.statusCode).toBe(400);
    expect(res.body).toEqual({
      error: {
        code: 'INVALID_JSON',
        message: 'Malformed JSON request body.',
        requestId: 'req-789',
      },
    });
  });
});
