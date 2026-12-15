import { describe, expect, it } from 'vitest';
import {
  detectArchiveFormatByMagicBytes,
  normalizeAndValidateArchivePath,
  validateArchiveBuffer,
} from '../../src/server/engines/engine01-code-intelligence/c01-project-ingestion/archive-validator.ts';
import { DEFAULT_ENGINE01_LIMITS } from '../../src/server/engines/engine01-code-intelligence/contracts.ts';
import { ArchiveSecurityError } from '../../src/server/engines/engine01-code-intelligence/errors.ts';
import { buildTarGzBuffer, buildZipBuffer } from '../helpers/archive-fixtures.ts';

describe('Engine 01 C01 Archive Security & Validation', () => {
  it('validates magic bytes and rejects spoofed or corrupt archive payloads', async () => {
    const fakeZip = Buffer.from('MZ\x90\x00This is an executable pretending to be a zip', 'utf8');
    expect(detectArchiveFormatByMagicBytes(fakeZip)).toBeNull();
    await expect(validateArchiveBuffer(fakeZip)).rejects.toMatchObject({
      code: 'INVALID_ARCHIVE_FORMAT',
    });

    const empty = Buffer.alloc(0);
    await expect(validateArchiveBuffer(empty)).rejects.toMatchObject({
      code: 'EMPTY_ARCHIVE',
    });
  });

  it('normalizes safe relative paths and rejects traversal, absolute, drive, and null-byte paths', () => {
    expect(normalizeAndValidateArchivePath('./src/index.ts', false, 25)).toBe('src/index.ts');
    expect(normalizeAndValidateArchivePath('src\\routes\\api.ts', false, 25)).toBe('src/routes/api.ts');

    const badPaths = [
      '../etc/passwd',
      'src/../../secret.txt',
      '/etc/shadow',
      'C:\\Windows\\System32\\cmd.exe',
      'src/file\0.ts',
    ];
    for (const p of badPaths) {
      expect(() => normalizeAndValidateArchivePath(p, false, 25)).toThrow(ArchiveSecurityError);
    }
  });

  it('prevents ZIP Slip path traversal attacks', async () => {
    const evilZip = await buildZipBuffer([
      { name: 'src/ok.ts', content: 'export const ok = 1;' },
      { name: '../../evil.sh', content: 'echo pwned' },
    ]);

    await expect(validateArchiveBuffer(evilZip)).rejects.toMatchObject({
      code: 'ARCHIVE_PATH_TRAVERSAL',
    });
  });

  it('prevents TAR.GZ path traversal attacks', async () => {
    const evilTar = await buildTarGzBuffer([
      { name: 'src/ok.ts', content: 'export const ok = 1;' },
      { name: '../outside.txt', content: 'escape' },
    ]);

    await expect(validateArchiveBuffer(evilTar)).rejects.toMatchObject({
      code: 'ARCHIVE_PATH_TRAVERSAL',
    });
  });

  it('rejects duplicate and case-colliding archive paths in ZIP and TAR.GZ', async () => {
    const dupTar = await buildTarGzBuffer([
      { name: 'src/app.ts', content: 'export const a = 1;' },
      { name: './src/app.ts', content: 'export const b = 2;' },
    ]);
    await expect(validateArchiveBuffer(dupTar)).rejects.toMatchObject({
      code: 'DUPLICATE_ARCHIVE_ENTRY',
    });

    const caseDupZip = await buildZipBuffer([
      { name: 'src/Service.ts', content: 'export const a = 1;' },
      { name: 'src/service.ts', content: 'export const b = 2;' },
    ]);
    await expect(validateArchiveBuffer(caseDupZip)).rejects.toMatchObject({
      code: 'DUPLICATE_ARCHIVE_ENTRY',
    });
  });

  it('rejects symlinks, hardlinks, and special FIFO files in archives', async () => {
    const symlinkTar = await buildTarGzBuffer([
      { name: 'src/index.ts', content: 'console.log(1);' },
      { name: 'src/leak', type: 'symlink', linkname: '/etc/passwd' },
    ]);
    await expect(validateArchiveBuffer(symlinkTar)).rejects.toMatchObject({
      code: 'ARCHIVE_UNSAFE_ENTRY',
    });

    const hardlinkTar = await buildTarGzBuffer([
      { name: 'src/index.ts', content: 'console.log(1);' },
      { name: 'src/hard', type: 'link', linkname: '/etc/shadow' },
    ]);
    await expect(validateArchiveBuffer(hardlinkTar)).rejects.toMatchObject({
      code: 'ARCHIVE_UNSAFE_ENTRY',
    });

    const fifoTar = await buildTarGzBuffer([
      { name: 'src/index.ts', content: 'console.log(1);' },
      { name: 'src/pipe', type: 'fifo' },
    ]);
    await expect(validateArchiveBuffer(fifoTar)).rejects.toMatchObject({
      code: 'ARCHIVE_UNSAFE_ENTRY',
    });

    const symlinkZip = await buildZipBuffer([
      { name: 'src/index.ts', content: 'export const a = 1;' },
      { name: 'src/link', content: '/etc/passwd', type: 'symlink', mode: 0o120777 },
    ]);
    await expect(validateArchiveBuffer(symlinkZip)).rejects.toMatchObject({
      code: 'ARCHIVE_UNSAFE_ENTRY',
    });
  });

  it('defeats archive bombs (size, compression ratio, entry count, and depth limits)', async () => {
    const repetitive = Buffer.alloc(150 * 1024, 'A');
    const bombZip = await buildZipBuffer([{ name: 'bomb.txt', content: repetitive }]);

    await expect(
      validateArchiveBuffer(bombZip, {
        ...DEFAULT_ENGINE01_LIMITS,
        maxUncompressedBytes: 100 * 1024,
      })
    ).rejects.toMatchObject({
      code: 'ARCHIVE_BOMB_DETECTED',
    });

    await expect(
      validateArchiveBuffer(bombZip, {
        ...DEFAULT_ENGINE01_LIMITS,
        minBytesForRatioCheck: 50 * 1024,
        maxCompressionRatio: 5,
      })
    ).rejects.toMatchObject({
      code: 'ARCHIVE_BOMB_DETECTED',
    });

    const deepZip = await buildZipBuffer([
      { name: 'a/b/c/d/e/file.ts', content: 'export const x = 1;' },
    ]);
    await expect(
      validateArchiveBuffer(deepZip, {
        ...DEFAULT_ENGINE01_LIMITS,
        maxDirectoryDepth: 4,
      })
    ).rejects.toMatchObject({
      code: 'ARCHIVE_LIMIT_EXCEEDED',
    });

    const manyEntriesZip = await buildZipBuffer([
      { name: 'f1.ts', content: '1' },
      { name: 'f2.ts', content: '2' },
      { name: 'f3.ts', content: '3' },
    ]);
    await expect(
      validateArchiveBuffer(manyEntriesZip, {
        ...DEFAULT_ENGINE01_LIMITS,
        maxEntryCount: 2,
      })
    ).rejects.toMatchObject({
      code: 'ARCHIVE_LIMIT_EXCEEDED',
    });
  });
});
