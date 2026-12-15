import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  DEFAULT_ENGINE01_LIMITS,
  type Engine01Limits,
  type ExtractedWorkspaceHandle,
} from '../contracts.ts';
import { ArchiveSecurityError } from '../errors.ts';
import { normalizeAndValidateArchivePath, validateArchiveBuffer } from './archive-validator.ts';

const SAFE_ID_REGEX = /^[a-zA-Z0-9_-]{8,128}$/;

export class ConfinedWorkspaceExtractor {
  private readonly baseTempRoot: string;

  constructor(baseTempRoot = path.join(os.tmpdir(), 'zeroshield-e01-workspaces')) {
    fs.mkdirSync(baseTempRoot, { recursive: true, mode: 0o700 });
    this.baseTempRoot = fs.realpathSync(baseTempRoot);
  }

  async extractForReadOnlyAnalysis(params: {
    tenantHash: string;
    analysisRunId: string;
    archiveBuffer: Buffer;
    limits?: Engine01Limits;
  }): Promise<ExtractedWorkspaceHandle> {
    const limits = params.limits ?? DEFAULT_ENGINE01_LIMITS;
    if (!SAFE_ID_REGEX.test(params.tenantHash) || !SAFE_ID_REGEX.test(params.analysisRunId)) {
      throw new ArchiveSecurityError('INVALID_WORKSPACE_ID', 'Invalid workspace confinement identifier.', 400);
    }

    const workspaceDir = path.resolve(
      this.baseTempRoot,
      `${params.tenantHash}-${params.analysisRunId}`
    );
    if (!workspaceDir.startsWith(this.baseTempRoot + path.sep)) {
      throw new ArchiveSecurityError('INVALID_WORKSPACE_PATH', 'Workspace confinement check failed.', 500);
    }

    await fs.promises.mkdir(workspaceDir, { recursive: true, mode: 0o700 });
    const rootRealPath = await fs.promises.realpath(workspaceDir);
    if (!rootRealPath.startsWith(this.baseTempRoot + path.sep)) {
      await fs.promises.rm(workspaceDir, { recursive: true, force: true });
      throw new ArchiveSecurityError('INVALID_WORKSPACE_PATH', 'Workspace realpath confinement check failed.', 500);
    }

    const relativePaths: string[] = [];

    try {
      await validateArchiveBuffer(params.archiveBuffer, limits, async (relativePath, content) => {
        const targetPath = path.resolve(rootRealPath, relativePath);
        if (!targetPath.startsWith(rootRealPath + path.sep)) {
          throw new ArchiveSecurityError('ARCHIVE_PATH_TRAVERSAL', 'Resolved write path escapes confined workspace.');
        }

        const parentDir = path.dirname(targetPath);
        await fs.promises.mkdir(parentDir, { recursive: true, mode: 0o755 });
        const parentReal = await fs.promises.realpath(parentDir);
        if (parentReal !== rootRealPath && !parentReal.startsWith(rootRealPath + path.sep)) {
          throw new ArchiveSecurityError('ARCHIVE_PATH_TRAVERSAL', 'Resolved parent directory escapes confined workspace.');
        }

        await fs.promises.writeFile(targetPath, content, { mode: 0o444, flag: 'wx' });
        relativePaths.push(relativePath);
      });
    } catch (err) {
      await fs.promises.rm(rootRealPath, { recursive: true, force: true });
      throw err;
    }

    const resolveSafeExistingFile = async (relPath: string): Promise<string> => {
      const normalized = normalizeAndValidateArchivePath(relPath, false, limits.maxDirectoryDepth);
      if (!normalized) {
        throw new ArchiveSecurityError('INVALID_FILE_PATH', 'Invalid relative file path.');
      }
      const candidate = path.resolve(rootRealPath, normalized);
      if (!candidate.startsWith(rootRealPath + path.sep)) {
        throw new ArchiveSecurityError('ARCHIVE_PATH_TRAVERSAL', 'Read path escapes confined workspace.');
      }
      const stat = await fs.promises.lstat(candidate);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        throw new ArchiveSecurityError('ARCHIVE_UNSAFE_ENTRY', 'Disallowed symlink or non-regular file encountered.');
      }
      const real = await fs.promises.realpath(candidate);
      if (!real.startsWith(rootRealPath + path.sep)) {
        throw new ArchiveSecurityError('ARCHIVE_PATH_TRAVERSAL', 'Canonical file path escapes confined workspace.');
      }
      return real;
    };

    return {
      workspaceId: `${params.tenantHash}-${params.analysisRunId}`,
      listRelativePaths: () => [...relativePaths],
      readFileHeader: async (relPath: string, maxBytes = 8192): Promise<Buffer> => {
        const real = await resolveSafeExistingFile(relPath);
        const fh = await fs.promises.open(real, 'r');
        try {
          const stat = await fh.stat();
          const len = Math.min(stat.size, maxBytes);
          const buf = Buffer.alloc(len);
          if (len > 0) {
            await fh.read(buf, 0, len, 0);
          }
          return buf;
        } finally {
          await fh.close();
        }
      },
      readFileUtf8: async (relPath: string, maxBytes = limits.maxAnalyzedTextFileBytes): Promise<string> => {
        const real = await resolveSafeExistingFile(relPath);
        const stat = await fs.promises.stat(real);
        if (stat.size > maxBytes) {
          throw new ArchiveSecurityError('FILE_TOO_LARGE', 'File exceeds single-file analysis size limit.');
        }
        const buf = await fs.promises.readFile(real);
        return buf.toString('utf8');
      },
      cleanup: async (): Promise<void> => {
        await fs.promises.rm(rootRealPath, { recursive: true, force: true });
      },
    };
  }

  async cleanupStaleWorkspaces(maxAgeMs = 15 * 60 * 1000): Promise<number> {
    const entries = await fs.promises.readdir(this.baseTempRoot, { withFileTypes: true });
    const now = Date.now();
    let removed = 0;

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const fullPath = path.resolve(this.baseTempRoot, entry.name);
      if (!fullPath.startsWith(this.baseTempRoot + path.sep)) continue;
      try {
        const stat = await fs.promises.lstat(fullPath);
        if (now - stat.mtimeMs > maxAgeMs) {
          await fs.promises.rm(fullPath, { recursive: true, force: true });
          removed += 1;
        }
      } catch {
        // ignore races
      }
    }
    return removed;
  }
}
