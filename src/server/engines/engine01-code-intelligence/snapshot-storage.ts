import fs from 'fs';
import os from 'os';
import path from 'path';
import type { ArchiveFormat } from '../../../shared/contracts/intelligence.ts';
import type { ISnapshotStorage } from './contracts.ts';
import { ArchiveSecurityError } from './errors.ts';

const SAFE_KEY_REGEX = /^[a-f0-9]{16,64}\/[0-9a-f-]{36}\.(zip|tar\.gz)$/;

export class LocalSnapshotStorage implements ISnapshotStorage {
  private readonly rootDir: string;

  constructor(rootDir = path.join(os.tmpdir(), 'zeroshield-snapshots')) {
    fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 });
    this.rootDir = fs.realpathSync(rootDir);
  }

  private resolveSafeKey(storageObjectKey: string): string {
    if (!SAFE_KEY_REGEX.test(storageObjectKey)) {
      throw new ArchiveSecurityError('INVALID_STORAGE_KEY', 'Invalid snapshot storage reference.', 400);
    }
    const resolved = path.resolve(this.rootDir, storageObjectKey);
    if (!resolved.startsWith(this.rootDir + path.sep)) {
      throw new ArchiveSecurityError('INVALID_STORAGE_KEY', 'Snapshot storage path violation.', 400);
    }
    return resolved;
  }

  async putArchive(params: {
    tenantHash: string;
    snapshotId: string;
    format: ArchiveFormat;
    buffer: Buffer;
  }): Promise<string> {
    const ext = params.format === 'zip' ? 'zip' : 'tar.gz';
    const key = `${params.tenantHash}/${params.snapshotId}.${ext}`;
    const targetPath = this.resolveSafeKey(key);
    const parentDir = path.dirname(targetPath);

    await fs.promises.mkdir(parentDir, { recursive: true, mode: 0o700 });
    const parentReal = await fs.promises.realpath(parentDir);
    if (!parentReal.startsWith(this.rootDir + path.sep) && parentReal !== this.rootDir) {
      throw new ArchiveSecurityError('INVALID_STORAGE_KEY', 'Snapshot storage boundary violation.', 400);
    }

    await fs.promises.writeFile(targetPath, params.buffer, { mode: 0o600, flag: 'wx' });
    return key;
  }

  async getArchive(storageObjectKey: string): Promise<Buffer> {
    const targetPath = this.resolveSafeKey(storageObjectKey);
    const stat = await fs.promises.lstat(targetPath);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new ArchiveSecurityError('SNAPSHOT_UNAVAILABLE', 'Snapshot archive could not be verified.', 500);
    }
    const real = await fs.promises.realpath(targetPath);
    if (!real.startsWith(this.rootDir + path.sep)) {
      throw new ArchiveSecurityError('SNAPSHOT_UNAVAILABLE', 'Snapshot storage boundary violation.', 500);
    }
    return fs.promises.readFile(real);
  }

  async deleteArchive(storageObjectKey: string): Promise<void> {
    const targetPath = this.resolveSafeKey(storageObjectKey);
    await fs.promises.rm(targetPath, { force: true });
  }
}

export class InMemorySnapshotStorage implements ISnapshotStorage {
  private readonly store = new Map<string, Buffer>();

  async putArchive(params: {
    tenantHash: string;
    snapshotId: string;
    format: ArchiveFormat;
    buffer: Buffer;
  }): Promise<string> {
    const ext = params.format === 'zip' ? 'zip' : 'tar.gz';
    const key = `${params.tenantHash}/${params.snapshotId}.${ext}`;
    this.store.set(key, Buffer.from(params.buffer));
    return key;
  }

  async getArchive(storageObjectKey: string): Promise<Buffer> {
    const buf = this.store.get(storageObjectKey);
    if (!buf) {
      throw new ArchiveSecurityError('SNAPSHOT_NOT_FOUND', 'Snapshot archive payload is unavailable.', 404);
    }
    return Buffer.from(buf);
  }

  async deleteArchive(storageObjectKey: string): Promise<void> {
    this.store.delete(storageObjectKey);
  }
}
