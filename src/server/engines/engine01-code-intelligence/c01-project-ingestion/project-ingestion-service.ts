import crypto from 'crypto';
import type {
  DEFAULT_ENGINE01_LIMITS,
  Engine01Limits,
  ISnapshotStorage,
} from '../contracts.ts';
import type { ArchiveFormat } from '../../../../shared/contracts/intelligence.ts';
import { sanitizeOriginalFilename, validateArchiveBuffer } from './archive-validator.ts';

export interface IngestProjectArchiveInput {
  internalTenantId: string;
  snapshotId: string;
  archiveBuffer: Buffer;
  originalFilename?: string;
}

export interface IngestProjectArchiveOutput {
  archiveFormat: ArchiveFormat;
  archiveSha256: string;
  compressedBytes: number;
  uncompressedBytes: number;
  fileCount: number;
  excludedFileCount: number;
  excludedReasons: Record<string, number>;
  originalFilenameSafe: string | null;
  storageObjectKey: string;
}

export function deriveTenantStorageHash(internalTenantId: string): string {
  return crypto.createHash('sha256').update(internalTenantId).digest('hex').slice(0, 24);
}

export class ProjectIngestionService {
  constructor(
    private readonly snapshotStorage: ISnapshotStorage,
    private readonly limits?: Engine01Limits
  ) {}

  async ingestArchive(input: IngestProjectArchiveInput): Promise<IngestProjectArchiveOutput> {
    const validation = await validateArchiveBuffer(input.archiveBuffer, this.limits);
    const tenantHash = deriveTenantStorageHash(input.internalTenantId);

    const storageObjectKey = await this.snapshotStorage.putArchive({
      tenantHash,
      snapshotId: input.snapshotId,
      format: validation.archiveFormat,
      buffer: input.archiveBuffer,
    });

    return {
      archiveFormat: validation.archiveFormat,
      archiveSha256: validation.archiveSha256,
      compressedBytes: validation.compressedBytes,
      uncompressedBytes: validation.uncompressedBytes,
      fileCount: validation.fileCount,
      excludedFileCount: validation.excludedFileCount,
      excludedReasons: validation.excludedReasons,
      originalFilenameSafe: sanitizeOriginalFilename(input.originalFilename),
      storageObjectKey,
    };
  }

  async purgeSnapshotArchive(storageObjectKey: string): Promise<void> {
    await this.snapshotStorage.deleteArchive(storageObjectKey);
  }
}
