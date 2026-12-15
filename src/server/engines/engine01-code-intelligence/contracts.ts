import type {
  ArchiveFormat,
  ArchitectureClassification,
  ComplexityHotspot,
  DependencyGraph,
  DependencyManifestItem,
  DetectionConfidence,
  EntryPointCandidate,
  FileInventoryEntrySummary,
  FileInventorySummary,
  FrameworkDetections,
  LanguageDistribution,
  LimitationsAndExclusions,
  ProjectDirectoryMap,
  ProjectOverview,
} from '../../../shared/contracts/intelligence.ts';
import type { EngineWarning } from '../contracts/index.ts';

export interface Engine01Limits {
  maxCompressedBytes: number;
  maxUncompressedBytes: number;
  maxEntryCount: number;
  maxDirectoryDepth: number;
  maxCompressionRatio: number;
  minBytesForRatioCheck: number;
  maxSingleArchiveEntryBytes: number;
  maxAnalyzedTextFileBytes: number;
  maxTextLineLength: number;
  maxTotalAnalysisTimeMs: number;
  maxTreeNodes: number;
}

export const DEFAULT_ENGINE01_LIMITS: Engine01Limits = {
  maxCompressedBytes: 50 * 1024 * 1024, // 50 MB
  maxUncompressedBytes: 200 * 1024 * 1024, // 200 MB
  maxEntryCount: 10_000,
  maxDirectoryDepth: 25,
  maxCompressionRatio: 10,
  minBytesForRatioCheck: 1024 * 1024, // 1 MB floor before ratio check
  maxSingleArchiveEntryBytes: 20 * 1024 * 1024, // 20 MB
  maxAnalyzedTextFileBytes: 2 * 1024 * 1024, // 2 MB
  maxTextLineLength: 5_000,
  maxTotalAnalysisTimeMs: 45_000, // 45s
  maxTreeNodes: 5_000,
};

export interface ISnapshotStorage {
  putArchive(params: {
    tenantHash: string;
    snapshotId: string;
    format: ArchiveFormat;
    buffer: Buffer;
  }): Promise<string>;
  getArchive(storageObjectKey: string): Promise<Buffer>;
  deleteArchive(storageObjectKey: string): Promise<void>;
}

export interface ValidatedArchiveEntry {
  relativePath: string;
  sizeBytes: number;
}

export interface ArchiveValidationResult {
  archiveFormat: ArchiveFormat;
  archiveSha256: string;
  compressedBytes: number;
  uncompressedBytes: number;
  fileCount: number;
  excludedFileCount: number;
  excludedReasons: Record<string, number>;
  entries: ValidatedArchiveEntry[];
  warnings: EngineWarning[];
}

export interface ExtractedWorkspaceHandle {
  workspaceId: string;
  readFileUtf8(relativePath: string, maxBytes?: number): Promise<string>;
  readFileHeader(relativePath: string, maxBytes?: number): Promise<Buffer>;
  listRelativePaths(): string[];
  cleanup(): Promise<void>;
}

export interface ConfinedFileRecord extends FileInventoryEntrySummary {
  excludedFromDeepAnalysis: boolean;
  exclusionReason?: string;
}

export interface FileInventoryResult {
  summary: FileInventorySummary;
  analyzedFiles: ConfinedFileRecord[];
  excludedFiles: Array<{ relativePath: string; reason: string }>;
  warnings: EngineWarning[];
}

export interface DetectedFileLanguage {
  language: string;
  confidence: number;
  method: 'extension' | 'filename' | 'shebang' | 'manifest' | 'content_heuristic' | 'combined';
  ambiguous: boolean;
  signals: string[];
}

export interface LanguageDetectionResult {
  fileLanguages: Record<string, DetectedFileLanguage>;
  distribution: LanguageDistribution;
  confidenceScore: number;
  warnings: EngineWarning[];
}

export interface FrameworkDetectionResult {
  detections: FrameworkDetections;
  manifests: DependencyManifestItem[];
  confidenceScore: number;
  warnings: EngineWarning[];
}

export interface ProjectMappingResult {
  directoryMap: ProjectDirectoryMap;
  entryPoints: EntryPointCandidate[];
  dependencyGraph: DependencyGraph;
  complexityHotspots: ComplexityHotspot[];
  architectureClassification: ArchitectureClassification;
  symbolCount: number;
  parsingLimitations: Array<{ relativePath: string; component: string; reason: string }>;
  confidenceScore: number;
  warnings: EngineWarning[];
}

export interface Engine01ArtifactsPayload {
  symbolCount: number;
  architectureSummary: string;
  projectOverview: ProjectOverview;
  fileInventorySummary: FileInventorySummary;
  languageDistribution: LanguageDistribution;
  frameworkDetections: FrameworkDetections;
  dependencyManifests: DependencyManifestItem[];
  entryPoints: EntryPointCandidate[];
  directoryMap: ProjectDirectoryMap;
  dependencyGraph: DependencyGraph;
  complexityHotspots: ComplexityHotspot[];
  architectureClassification: ArchitectureClassification;
  detectionConfidence: DetectionConfidence;
  limitationsAndExclusions: LimitationsAndExclusions;
}

export interface Engine01Input {
  projectName: string;
  archiveFormat: ArchiveFormat;
  archiveSha256: string;
  storageObjectKey: string;
}
