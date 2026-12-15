import crypto from 'crypto';
import { Readable, Transform } from 'stream';
import tarStream from 'tar-stream';
import yauzl from 'yauzl';
import zlib from 'zlib';
import type { ArchiveFormat } from '../../../../shared/contracts/intelligence.ts';
import {
  DEFAULT_ENGINE01_LIMITS,
  type ArchiveValidationResult,
  type Engine01Limits,
  type ValidatedArchiveEntry,
} from '../contracts.ts';
import { ArchiveSecurityError } from '../errors.ts';

const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;
const S_IFIFO = 0o010000;
const S_IFCHR = 0o020000;
const S_IFBLK = 0o060000;
const S_IFSOCK = 0o140000;

export function detectArchiveFormatByMagicBytes(buffer: Buffer): ArchiveFormat | null {
  if (buffer.length < 4) {
    return null;
  }
  // ZIP signatures: PK\x03\x04, PK\x05\x06 (empty zip), PK\x07\x08
  if (
    buffer[0] === 0x50 &&
    buffer[1] === 0x4b &&
    ((buffer[2] === 0x03 && buffer[3] === 0x04) ||
      (buffer[2] === 0x05 && buffer[3] === 0x06) ||
      (buffer[2] === 0x07 && buffer[3] === 0x08))
  ) {
    return 'zip';
  }
  // GZIP signature: 1F 8B 08
  if (buffer[0] === 0x1f && buffer[1] === 0x8b && buffer[2] === 0x08) {
    return 'tar.gz';
  }
  return null;
}

export function sanitizeOriginalFilename(filename?: string): string | null {
  if (!filename) return null;
  const base = filename.split(/[/\\]/).pop() ?? '';
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
  return cleaned.length > 0 ? cleaned : null;
}

export function normalizeAndValidateArchivePath(
  rawName: string,
  isDirectory: boolean,
  maxDepth: number
): string | null {
  if (typeof rawName !== 'string' || rawName.length === 0) {
    throw new ArchiveSecurityError('INVALID_ARCHIVE_ENTRY', 'Archive contains an empty entry path.');
  }
  if (rawName.includes('\0') || /[\x00-\x1f\x7f]/.test(rawName)) {
    throw new ArchiveSecurityError(
      'ARCHIVE_PATH_TRAVERSAL',
      'Archive entry path contains disallowed control or null characters.'
    );
  }
  if (/^[a-zA-Z]:/.test(rawName) || rawName.startsWith('/') || rawName.startsWith('\\')) {
    throw new ArchiveSecurityError(
      'ARCHIVE_PATH_TRAVERSAL',
      'Archive entry path must be relative and cannot start at filesystem root.'
    );
  }

  let normalized = rawName.replace(/\\/g, '/');
  while (normalized.startsWith('./')) {
    normalized = normalized.slice(2);
  }
  if (isDirectory) {
    normalized = normalized.replace(/\/+$/, '');
  }
  if (normalized === '' || normalized === '.') {
    if (isDirectory) return null;
    throw new ArchiveSecurityError('INVALID_ARCHIVE_ENTRY', 'Archive contains an invalid file path.');
  }
  if (normalized.length > 512) {
    throw new ArchiveSecurityError(
      'ARCHIVE_LIMIT_EXCEEDED',
      'Archive entry path exceeds maximum length of 512 characters.'
    );
  }

  const segments = normalized.split('/');
  if (segments.length > maxDepth) {
    throw new ArchiveSecurityError(
      'ARCHIVE_LIMIT_EXCEEDED',
      `Archive directory depth exceeds maximum allowed depth (${maxDepth}).`
    );
  }

  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..') {
      throw new ArchiveSecurityError(
        'ARCHIVE_PATH_TRAVERSAL',
        'Archive entry path contains disallowed traversal or empty segments.'
      );
    }
  }

  return segments.join('/');
}

function checkBombLimits(params: {
  compressedBytes: number;
  uncompressedBytes: number;
  limits: Engine01Limits;
}): void {
  if (params.uncompressedBytes > params.limits.maxUncompressedBytes) {
    throw new ArchiveSecurityError(
      'ARCHIVE_BOMB_DETECTED',
      'Archive expanded size exceeds maximum allowed workspace limit.',
      400
    );
  }
  if (
    params.uncompressedBytes >= params.limits.minBytesForRatioCheck &&
    params.uncompressedBytes / Math.max(params.compressedBytes, 1) > params.limits.maxCompressionRatio
  ) {
    throw new ArchiveSecurityError(
      'ARCHIVE_BOMB_DETECTED',
      'Archive compression expansion ratio exceeds safety threshold.',
      400
    );
  }
}

export async function validateArchiveBuffer(
  buffer: Buffer,
  limits: Engine01Limits = DEFAULT_ENGINE01_LIMITS,
  onValidatedFile?: (relativePath: string, content: Buffer) => Promise<void> | void
): Promise<ArchiveValidationResult> {
  if (buffer.length === 0) {
    throw new ArchiveSecurityError('EMPTY_ARCHIVE', 'Uploaded archive is empty.');
  }
  if (buffer.length > limits.maxCompressedBytes) {
    throw new ArchiveSecurityError(
      'ARCHIVE_TOO_LARGE',
      'Uploaded archive exceeds maximum compressed size limit.',
      413
    );
  }

  const format = detectArchiveFormatByMagicBytes(buffer);
  if (!format) {
    throw new ArchiveSecurityError(
      'INVALID_ARCHIVE_FORMAT',
      'Unsupported or invalid archive format. Only valid ZIP and TAR.GZ archives are accepted.'
    );
  }

  const archiveSha256 = crypto.createHash('sha256').update(buffer).digest('hex');

  if (format === 'zip') {
    return validateZipArchive(buffer, archiveSha256, limits, onValidatedFile);
  }
  return validateTarGzArchive(buffer, archiveSha256, limits, onValidatedFile);
}

async function validateZipArchive(
  buffer: Buffer,
  archiveSha256: string,
  limits: Engine01Limits,
  onValidatedFile?: (relativePath: string, content: Buffer) => Promise<void> | void
): Promise<ArchiveValidationResult> {
  return new Promise<ArchiveValidationResult>((resolve, reject) => {
    let settled = false;
    const fail = (err: unknown) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    yauzl.fromBuffer(buffer, { lazyEntries: true, validateEntrySizes: true }, (openErr, zipfile) => {
      if (openErr || !zipfile) {
        fail(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'Malformed or corrupted ZIP archive.'));
        return;
      }

      const seenExact = new Set<string>();
      const seenLower = new Set<string>();
      const entries: ValidatedArchiveEntry[] = [];
      let totalUncompressed = 0;
      let totalEntriesSeen = 0;

      const finishError = (err: unknown) => {
        try {
          zipfile.close();
        } catch {
          // ignore close errors during abort
        }
        fail(err);
      };

      zipfile.on('error', (err) => {
        const msg = err instanceof Error ? err.message : '';
        if (msg.includes('relative path') || msg.includes('absolute path')) {
          finishError(
            new ArchiveSecurityError(
              'ARCHIVE_PATH_TRAVERSAL',
              'ZIP archive contains disallowed traversal or absolute file paths.'
            )
          );
          return;
        }
        if (msg.includes('invalid') || msg.includes('size')) {
          finishError(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'ZIP archive failed structural validation.'));
          return;
        }
        finishError(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'Failed to read ZIP archive entries.'));
      });

      zipfile.on('entry', (entry) => {
        totalEntriesSeen += 1;
        if (totalEntriesSeen > limits.maxEntryCount) {
          finishError(
            new ArchiveSecurityError(
              'ARCHIVE_LIMIT_EXCEEDED',
              `Archive exceeds maximum entry count (${limits.maxEntryCount}).`
            )
          );
          return;
        }

        // Inspect Unix file type bits in externalFileAttributes
        const unixMode = (entry.externalFileAttributes >>> 16) & S_IFMT;
        if (
          unixMode === S_IFLNK ||
          unixMode === S_IFIFO ||
          unixMode === S_IFCHR ||
          unixMode === S_IFBLK ||
          unixMode === S_IFSOCK
        ) {
          finishError(
            new ArchiveSecurityError(
              'ARCHIVE_UNSAFE_ENTRY',
              'Archive contains disallowed symlink or special file entry.'
            )
          );
          return;
        }

        const isDirectory = entry.fileName.endsWith('/') || entry.fileName.endsWith('\\');
        let normalizedPath: string | null;
        try {
          normalizedPath = normalizeAndValidateArchivePath(
            entry.fileName,
            isDirectory,
            limits.maxDirectoryDepth
          );
        } catch (err) {
          finishError(err);
          return;
        }

        if (isDirectory || normalizedPath === null) {
          zipfile.readEntry();
          return;
        }

        const lowerPath = normalizedPath.toLowerCase();
        if (seenExact.has(normalizedPath) || seenLower.has(lowerPath)) {
          finishError(
            new ArchiveSecurityError(
              'DUPLICATE_ARCHIVE_ENTRY',
              'Archive contains duplicate or case-colliding file entries.'
            )
          );
          return;
        }
        seenExact.add(normalizedPath);
        seenLower.add(lowerPath);

        if (entry.uncompressedSize > limits.maxSingleArchiveEntryBytes) {
          finishError(
            new ArchiveSecurityError(
              'ARCHIVE_LIMIT_EXCEEDED',
              'Archive contains an entry exceeding maximum allowed file size.'
            )
          );
          return;
        }

        zipfile.openReadStream(entry, (streamErr, readStream) => {
          if (streamErr || !readStream) {
            finishError(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'Failed to decompress ZIP entry.'));
            return;
          }

          let entryBytes = 0;
          const chunks: Buffer[] = [];
          let streamAborted = false;

          readStream.on('data', (chunk: Buffer) => {
            if (streamAborted) return;
            entryBytes += chunk.length;
            totalUncompressed += chunk.length;

            try {
              if (entryBytes > limits.maxSingleArchiveEntryBytes) {
                throw new ArchiveSecurityError(
                  'ARCHIVE_LIMIT_EXCEEDED',
                  'Archive entry exceeds single-file uncompressed limit.'
                );
              }
              checkBombLimits({
                compressedBytes: buffer.length,
                uncompressedBytes: totalUncompressed,
                limits,
              });
            } catch (limitErr) {
              streamAborted = true;
              readStream.destroy();
              finishError(limitErr);
              return;
            }

            if (onValidatedFile) {
              chunks.push(chunk);
            }
          });

          readStream.on('error', () => {
            if (!streamAborted) {
              finishError(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'Corrupted compressed data in ZIP entry.'));
            }
          });

          readStream.on('end', () => {
            if (streamAborted || settled) return;
            entries.push({ relativePath: normalizedPath!, sizeBytes: entryBytes });
            if (onValidatedFile) {
              Promise.resolve(onValidatedFile(normalizedPath!, Buffer.concat(chunks)))
                .then(() => {
                  zipfile.readEntry();
                })
                .catch(finishError);
            } else {
              zipfile.readEntry();
            }
          });
        });
      });

      zipfile.on('end', () => {
        if (settled) return;
        if (entries.length === 0) {
          fail(new ArchiveSecurityError('EMPTY_ARCHIVE', 'Archive does not contain any valid files.'));
          return;
        }
        settled = true;
        resolve({
          archiveFormat: 'zip',
          archiveSha256,
          compressedBytes: buffer.length,
          uncompressedBytes: totalUncompressed,
          fileCount: entries.length,
          excludedFileCount: 0,
          excludedReasons: {},
          entries,
          warnings: [],
        });
      });

      zipfile.readEntry();
    });
  });
}

async function validateTarGzArchive(
  buffer: Buffer,
  archiveSha256: string,
  limits: Engine01Limits,
  onValidatedFile?: (relativePath: string, content: Buffer) => Promise<void> | void
): Promise<ArchiveValidationResult> {
  return new Promise<ArchiveValidationResult>((resolve, reject) => {
    let settled = false;
    const seenExact = new Set<string>();
    const seenLower = new Set<string>();
    const entries: ValidatedArchiveEntry[] = [];
    let totalUncompressed = 0;
    let totalEntriesSeen = 0;

    const gunzip = zlib.createGunzip();
    const extract = tarStream.extract();

    const fail = (err: unknown) => {
      if (!settled) {
        settled = true;
        gunzip.destroy();
        extract.destroy();
        reject(err);
      }
    };

    const uncompressedCounter = new Transform({
      transform(chunk: Buffer, _enc, cb) {
        totalUncompressed += chunk.length;
        try {
          checkBombLimits({
            compressedBytes: buffer.length,
            uncompressedBytes: totalUncompressed,
            limits,
          });
          cb(null, chunk);
        } catch (err) {
          cb(err as Error);
        }
      },
    });

    uncompressedCounter.on('error', fail);
    gunzip.on('error', (err) => {
      if (err instanceof ArchiveSecurityError) {
        fail(err);
      } else {
        fail(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'Corrupted or invalid GZIP stream.'));
      }
    });
    extract.on('error', (err) => {
      if (err instanceof ArchiveSecurityError) {
        fail(err);
      } else {
        fail(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'Malformed TAR archive headers.'));
      }
    });

    extract.on('entry', (header, stream, next) => {
      totalEntriesSeen += 1;
      if (totalEntriesSeen > limits.maxEntryCount) {
        stream.resume();
        fail(
          new ArchiveSecurityError(
            'ARCHIVE_LIMIT_EXCEEDED',
            `Archive exceeds maximum entry count (${limits.maxEntryCount}).`
          )
        );
        return;
      }

      if (header.type !== 'file' && header.type !== 'directory' && header.type !== 'contiguous-file') {
        stream.resume();
        fail(
          new ArchiveSecurityError(
            'ARCHIVE_UNSAFE_ENTRY',
            `Archive contains disallowed entry type (${header.type ?? 'unknown'}).`
          )
        );
        return;
      }

      const isDirectory = header.type === 'directory';
      let normalizedPath: string | null;
      try {
        normalizedPath = normalizeAndValidateArchivePath(
          header.name,
          isDirectory,
          limits.maxDirectoryDepth
        );
      } catch (err) {
        stream.resume();
        fail(err);
        return;
      }

      if (isDirectory || normalizedPath === null) {
        stream.resume();
        next();
        return;
      }

      const lowerPath = normalizedPath.toLowerCase();
      if (seenExact.has(normalizedPath) || seenLower.has(lowerPath)) {
        stream.resume();
        fail(
          new ArchiveSecurityError(
            'DUPLICATE_ARCHIVE_ENTRY',
            'Archive contains duplicate or case-colliding file entries.'
          )
        );
        return;
      }
      seenExact.add(normalizedPath);
      seenLower.add(lowerPath);

      const declaredSize = header.size ?? 0;
      if (declaredSize > limits.maxSingleArchiveEntryBytes) {
        stream.resume();
        fail(
          new ArchiveSecurityError(
            'ARCHIVE_LIMIT_EXCEEDED',
            'Archive contains an entry exceeding maximum allowed file size.'
          )
        );
        return;
      }

      let entryBytes = 0;
      const chunks: Buffer[] = [];
      let entryAborted = false;

      stream.on('data', (rawChunk: unknown) => {
        if (entryAborted) return;
        const chunk = Buffer.isBuffer(rawChunk)
          ? rawChunk
          : Buffer.from(rawChunk as Uint8Array);
        entryBytes += chunk.length;
        if (entryBytes > limits.maxSingleArchiveEntryBytes) {
          entryAborted = true;
          stream.destroy();
          fail(
            new ArchiveSecurityError(
              'ARCHIVE_LIMIT_EXCEEDED',
              'Archive entry exceeds single-file uncompressed limit.'
            )
          );
          return;
        }
        if (onValidatedFile) {
          chunks.push(chunk);
        }
      });

      stream.on('end', () => {
        if (entryAborted || settled) return;
        entries.push({ relativePath: normalizedPath!, sizeBytes: entryBytes });
        if (onValidatedFile) {
          Promise.resolve(onValidatedFile(normalizedPath!, Buffer.concat(chunks)))
            .then(() => next())
            .catch(fail);
        } else {
          next();
        }
      });

      stream.on('error', () => {
        if (!entryAborted) {
          fail(new ArchiveSecurityError('INVALID_ARCHIVE_FORMAT', 'Failed while reading TAR entry stream.'));
        }
      });
    });

    extract.on('finish', () => {
      if (settled) return;
      if (entries.length === 0) {
        fail(new ArchiveSecurityError('EMPTY_ARCHIVE', 'Archive does not contain any valid files.'));
        return;
      }
      settled = true;
      resolve({
        archiveFormat: 'tar.gz',
        archiveSha256,
        compressedBytes: buffer.length,
        uncompressedBytes: totalUncompressed,
        fileCount: entries.length,
        excludedFileCount: 0,
        excludedReasons: {},
        entries,
        warnings: [],
      });
    });

    Readable.from(buffer).pipe(gunzip).pipe(uncompressedCounter).pipe(extract);
  });
}
