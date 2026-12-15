import Busboy from 'busboy';
import type { NextFunction, Request, Response } from 'express';
import { DEFAULT_ENGINE01_LIMITS } from '../engines/engine01-code-intelligence/contracts.ts';
import { HttpError } from './error-handler.ts';

export interface UploadedArchivePayload {
  buffer: Buffer;
  originalFilename?: string;
  mimeType: string;
}

declare global {
  namespace Express {
    interface Request {
      uploadedArchive?: UploadedArchivePayload;
    }
  }
}

export function createArchiveUploadMiddleware(
  maxCompressedBytes = DEFAULT_ENGINE01_LIMITS.maxCompressedBytes
) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    const contentType = req.headers['content-type'] ?? '';
    if (!contentType.toLowerCase().includes('multipart/form-data')) {
      next(
        new HttpError(
          415,
          'UNSUPPORTED_MEDIA_TYPE',
          'Archive upload requires multipart/form-data with an "archive" file field.'
        )
      );
      return;
    }

    let settled = false;
    const finishError = (err: HttpError) => {
      if (!settled) {
        settled = true;
        req.unpipe(busboy);
        next(err);
      }
    };

    let busboy: ReturnType<typeof Busboy>;
    try {
      busboy = Busboy({
        headers: req.headers,
        limits: {
          fileSize: maxCompressedBytes,
          files: 1,
          fields: 5,
          fieldSize: 4096,
        },
      });
    } catch {
      next(new HttpError(400, 'INVALID_MULTIPART_HEADER', 'Malformed multipart upload headers.'));
      return;
    }

    let archiveFound = false;
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let originalFilename: string | undefined;
    let mimeType = 'application/octet-stream';

    busboy.on('file', (fieldname, fileStream, info) => {
      if (fieldname !== 'archive') {
        fileStream.resume();
        finishError(
          new HttpError(
            400,
            'INVALID_UPLOAD_FIELD',
            'Only the "archive" file field is accepted.'
          )
        );
        return;
      }

      archiveFound = true;
      originalFilename = info.filename;
      mimeType = info.mimeType || 'application/octet-stream';

      fileStream.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length;
        if (totalBytes > maxCompressedBytes) {
          fileStream.resume();
          finishError(
            new HttpError(
              413,
              'ARCHIVE_TOO_LARGE',
              'Uploaded archive exceeds maximum compressed size limit.'
            )
          );
          return;
        }
        chunks.push(chunk);
      });

      fileStream.on('limit', () => {
        fileStream.resume();
        finishError(
          new HttpError(
            413,
            'ARCHIVE_TOO_LARGE',
            'Uploaded archive exceeds maximum compressed size limit.'
          )
        );
      });

      fileStream.on('error', () => {
        finishError(new HttpError(400, 'UPLOAD_STREAM_ERROR', 'Failed to read uploaded archive.'));
      });
    });

    busboy.on('filesLimit', () => {
      finishError(
        new HttpError(400, 'TOO_MANY_FILES', 'Only one archive file may be uploaded per request.')
      );
    });

    busboy.on('error', () => {
      finishError(new HttpError(400, 'INVALID_MULTIPART_BODY', 'Malformed multipart upload payload.'));
    });

    busboy.on('finish', () => {
      if (settled) return;
      if (!archiveFound) {
        finishError(
          new HttpError(400, 'ARCHIVE_REQUIRED', 'Multipart file field "archive" is required.')
        );
        return;
      }
      settled = true;
      req.uploadedArchive = {
        buffer: Buffer.concat(chunks),
        originalFilename,
        mimeType,
      };
      next();
    });

    req.pipe(busboy);
  };
}
