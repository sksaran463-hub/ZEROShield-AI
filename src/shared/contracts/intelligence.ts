import { z } from 'zod';
import { UuidSchema, WorkspaceRefSchema } from './common.ts';

export const ArchiveFormatSchema = z.enum(['zip', 'tar.gz']);
export type ArchiveFormat = z.infer<typeof ArchiveFormatSchema>;

export const SnapshotIngestionStatusSchema = z.enum(['pending', 'completed', 'failed']);
export type SnapshotIngestionStatus = z.infer<typeof SnapshotIngestionStatusSchema>;

export const SnapshotParamsSchema = z
  .object({
    projectId: UuidSchema,
    snapshotId: UuidSchema,
  })
  .strict();

export const LanguageSummaryBadgeSchema = z.object({
  language: z.string(),
  fileCount: z.number().int().nonnegative(),
  percentage: z.number().min(0).max(100),
});

export const FrameworkSummaryBadgeSchema = z.object({
  name: z.string(),
  category: z.string(),
  confidence: z.number().min(0).max(1),
});

export const ProjectSnapshotSchema = z.object({
  id: UuidSchema,
  projectId: UuidSchema,
  workspaceRef: WorkspaceRefSchema,
  sourceType: z.literal('archive_upload'),
  archiveFormat: ArchiveFormatSchema,
  archiveSha256: z.string().regex(/^[a-f0-9]{64}$/),
  compressedBytes: z.number().int().nonnegative(),
  uncompressedBytes: z.number().int().nonnegative(),
  fileCount: z.number().int().nonnegative(),
  excludedFileCount: z.number().int().nonnegative(),
  excludedReasons: z.record(z.string(), z.number().int().nonnegative()),
  originalFilenameSafe: z.string().nullable(),
  ingestionStatus: SnapshotIngestionStatusSchema,
  ingestionErrorCode: z.string().nullable(),
  ingestionErrorMessageSafe: z.string().nullable(),
  languageSummary: z.array(LanguageSummaryBadgeSchema),
  frameworkSummary: z.array(FrameworkSummaryBadgeSchema),
  completedAt: z.string().datetime().nullable(),
  createdAt: z.string().datetime(),
});
export type ProjectSnapshot = z.infer<typeof ProjectSnapshotSchema>;

export const SnapshotListResponseSchema = z.object({
  items: z.array(ProjectSnapshotSchema),
  nextCursor: UuidSchema.nullable(),
});
export type SnapshotListResponse = z.infer<typeof SnapshotListResponseSchema>;

export const AnalysisRunStatusSchema = z.enum([
  'queued',
  'running',
  'completed',
  'partial',
  'failed',
]);
export type AnalysisRunStatus = z.infer<typeof AnalysisRunStatusSchema>;

export const AnalysisWarningSchema = z.object({
  component: z.string(),
  code: z.string(),
  message: z.string(),
  relativePath: z.string().optional(),
});
export type AnalysisWarning = z.infer<typeof AnalysisWarningSchema>;

export const CodeIntelligenceRunSchema = z.object({
  id: UuidSchema,
  projectId: UuidSchema,
  snapshotId: UuidSchema,
  workspaceRef: WorkspaceRefSchema,
  status: AnalysisRunStatusSchema,
  durationMs: z.number().int().nonnegative().nullable(),
  warnings: z.array(AnalysisWarningSchema),
  errorCode: z.string().nullable(),
  errorMessageSafe: z.string().nullable(),
  startedAt: z.string().datetime().nullable(),
  completedAt: z.string().datetime().nullable(),
  createdAt: z.string().datetime(),
});
export type CodeIntelligenceRun = z.infer<typeof CodeIntelligenceRunSchema>;

export const TriggerIntelligenceSchema = z
  .object({
    forceRerun: z.boolean().optional().default(false),
  })
  .strict();
export type TriggerIntelligenceInput = z.infer<typeof TriggerIntelligenceSchema>;

export const DetectionConfidenceTierSchema = z.enum(['high', 'medium', 'low']);

export const FileTypeCategorySchema = z.enum([
  'source',
  'config',
  'manifest',
  'test',
  'documentation',
  'asset',
  'binary',
  'unknown',
]);
export type FileTypeCategory = z.infer<typeof FileTypeCategorySchema>;

export const FileInventoryEntrySummarySchema = z.object({
  relativePath: z.string(),
  extension: z.string(),
  fileType: FileTypeCategorySchema,
  sizeBytes: z.number().int().nonnegative(),
  lineCount: z.number().int().nonnegative().nullable(),
  isEmpty: z.boolean(),
  isBinary: z.boolean(),
  isHidden: z.boolean(),
  isConfig: z.boolean(),
  isManifest: z.boolean(),
  sha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
});
export type FileInventoryEntrySummary = z.infer<typeof FileInventoryEntrySummarySchema>;

export const FileInventorySummarySchema = z.object({
  totalFilesScanned: z.number().int().nonnegative(),
  analyzedFilesCount: z.number().int().nonnegative(),
  excludedFilesCount: z.number().int().nonnegative(),
  totalAnalyzedBytes: z.number().int().nonnegative(),
  totalLinesOfCode: z.number().int().nonnegative(),
  emptyFilesCount: z.number().int().nonnegative(),
  binaryFilesCount: z.number().int().nonnegative(),
  hiddenFilesCount: z.number().int().nonnegative(),
  configFilesCount: z.number().int().nonnegative(),
  manifestFilesCount: z.number().int().nonnegative(),
  byFileType: z.record(z.string(), z.number().int().nonnegative()),
  exclusionCountsByDirectory: z.record(z.string(), z.number().int().nonnegative()),
  exclusionCountsByReason: z.record(z.string(), z.number().int().nonnegative()),
  configFiles: z.array(z.string()),
  manifestFiles: z.array(z.string()),
  emptyFiles: z.array(z.string()),
  hiddenFiles: z.array(z.string()),
});
export type FileInventorySummary = z.infer<typeof FileInventorySummarySchema>;

export const LanguageDetectionMethodSchema = z.enum([
  'extension',
  'filename',
  'shebang',
  'manifest',
  'content_heuristic',
  'combined',
]);

export const LanguageStatSchema = z.object({
  language: z.string(),
  fileCount: z.number().int().nonnegative(),
  lineCount: z.number().int().nonnegative(),
  percentageOfAnalyzedSourceFiles: z.number().min(0).max(100),
  detectionMethod: LanguageDetectionMethodSchema,
  confidence: z.number().min(0).max(1),
  ambiguous: z.boolean(),
  evidence: z.array(z.string()),
});
export type LanguageStat = z.infer<typeof LanguageStatSchema>;

export const LanguageDistributionSchema = z.object({
  totalAnalyzedSourceFiles: z.number().int().nonnegative(),
  primaryLanguage: z.string().nullable(),
  languages: z.array(LanguageStatSchema),
  ambiguousFiles: z.array(
    z.object({
      relativePath: z.string(),
      candidateLanguages: z.array(z.string()),
      reason: z.string(),
    })
  ),
});
export type LanguageDistribution = z.infer<typeof LanguageDistributionSchema>;

export const FrameworkCategorySchema = z.enum([
  'frontend',
  'backend',
  'mobile',
  'fullstack',
  'orm',
  'testing',
  'tooling',
]);

export const FrameworkDetectionSchema = z.object({
  name: z.string(),
  category: FrameworkCategorySchema,
  confidence: z.number().min(0).max(1),
  evidenceFiles: z.array(z.string()),
  detectionMethod: z.enum(['manifest', 'config', 'source_import', 'combined']),
});
export type FrameworkDetection = z.infer<typeof FrameworkDetectionSchema>;

export const PackageManagerDetectionSchema = z.object({
  name: z.string(),
  ecosystem: z.string(),
  evidenceFiles: z.array(z.string()),
  confidence: z.number().min(0).max(1),
});
export type PackageManagerDetection = z.infer<typeof PackageManagerDetectionSchema>;

export const FrameworkDetectionsSchema = z.object({
  frameworks: z.array(FrameworkDetectionSchema),
  packageManagers: z.array(PackageManagerDetectionSchema),
});
export type FrameworkDetections = z.infer<typeof FrameworkDetectionsSchema>;

export const DependencyManifestItemSchema = z.object({
  relativePath: z.string(),
  format: z.string(),
  ecosystem: z.string(),
  packageManager: z.string().nullable(),
  dependencyCount: z.number().int().nonnegative(),
  devDependencyCount: z.number().int().nonnegative(),
  parseStatus: z.enum(['parsed', 'partial', 'failed']),
  parseNote: z.string().optional(),
});
export type DependencyManifestItem = z.infer<typeof DependencyManifestItemSchema>;

export const EntryPointCandidateSchema = z.object({
  relativePath: z.string(),
  kind: z.enum([
    'http_server',
    'api_router',
    'frontend_root',
    'cli',
    'worker',
    'mobile_app',
    'package_main',
    'framework_entry',
  ]),
  confidence: z.number().min(0).max(1),
  reason: z.string(),
});
export type EntryPointCandidate = z.infer<typeof EntryPointCandidateSchema>;

export interface DirectoryTreeNode {
  name: string;
  relativePath: string;
  type: 'directory' | 'file';
  fileType?: FileTypeCategory;
  children?: DirectoryTreeNode[];
  truncatedChildrenCount?: number;
}

export const DirectoryTreeNodeSchema: z.ZodType<DirectoryTreeNode> = z.lazy(() =>
  z.object({
    name: z.string(),
    relativePath: z.string(),
    type: z.enum(['directory', 'file']),
    fileType: FileTypeCategorySchema.optional(),
    children: z.array(DirectoryTreeNodeSchema).optional(),
    truncatedChildrenCount: z.number().int().nonnegative().optional(),
  })
);

export const ApplicationLayerSchema = z.object({
  layer: z.enum([
    'api_routes',
    'controllers_handlers',
    'services',
    'repositories_db',
    'middleware',
    'auth_security',
    'frontend_ui',
    'mobile_ui',
    'shared_contracts',
    'configuration',
    'infrastructure',
    'tests',
    'unclassified',
  ]),
  fileCount: z.number().int().nonnegative(),
  sampleFiles: z.array(z.string()),
});
export type ApplicationLayer = z.infer<typeof ApplicationLayerSchema>;

export const SourceEdgeSchema = z.object({
  from: z.string(),
  to: z.string(),
  kind: z.enum(['internal_import', 'external_package', 'unresolved_relative']),
  confidence: z.enum(['exact', 'heuristic']),
});
export type SourceEdge = z.infer<typeof SourceEdgeSchema>;

export const DependencyGraphSchema = z.object({
  graphCompleteness: z.literal('partial_static_imports'),
  nodeCount: z.number().int().nonnegative(),
  edgeCount: z.number().int().nonnegative(),
  edges: z.array(SourceEdgeSchema),
  circularDependencies: z.array(z.array(z.string())),
  highFanInFiles: z.array(
    z.object({
      relativePath: z.string(),
      inDegree: z.number().int().nonnegative(),
    })
  ),
  highFanOutFiles: z.array(
    z.object({
      relativePath: z.string(),
      outDegree: z.number().int().nonnegative(),
    })
  ),
});
export type DependencyGraph = z.infer<typeof DependencyGraphSchema>;

export const ComplexityHotspotSchema = z.object({
  relativePath: z.string(),
  lineCount: z.number().int().nonnegative(),
  estimatedCyclomaticComplexity: z.number().int().nonnegative(),
  exportedSymbolCount: z.number().int().nonnegative(),
  reason: z.string(),
});
export type ComplexityHotspot = z.infer<typeof ComplexityHotspotSchema>;

export const ProjectDirectoryMapSchema = z.object({
  rootDirectories: z.array(z.string()),
  tree: DirectoryTreeNodeSchema,
  applicationLayers: z.array(ApplicationLayerSchema),
  configLocations: z.array(z.string()),
  dependencyManifestLocations: z.array(z.string()),
});
export type ProjectDirectoryMap = z.infer<typeof ProjectDirectoryMapSchema>;

export const ArchitectureClassificationSchema = z.object({
  primaryStyle: z.enum([
    'monorepo',
    'fullstack_web',
    'backend_api',
    'frontend_spa',
    'mobile_app',
    'library_sdk',
    'cli_tool',
    'polyglot_service',
    'unknown',
  ]),
  hasFrontend: z.boolean(),
  hasBackend: z.boolean(),
  hasMobile: z.boolean(),
  hasDatabaseLayer: z.boolean(),
  hasInfrastructure: z.boolean(),
  isMonorepo: z.boolean(),
  monorepoWorkspaces: z.array(z.string()),
  indicators: z.array(z.string()),
});
export type ArchitectureClassification = z.infer<typeof ArchitectureClassificationSchema>;

export const DetectionConfidenceSchema = z.object({
  overallScore: z.number().min(0).max(1),
  overallTier: DetectionConfidenceTierSchema,
  dimensions: z.object({
    languageDetection: z.number().min(0).max(1),
    frameworkDetection: z.number().min(0).max(1),
    projectMapping: z.number().min(0).max(1),
  }),
  evidenceNotes: z.array(z.string()),
});
export type DetectionConfidence = z.infer<typeof DetectionConfidenceSchema>;

export const ParsingLimitationSchema = z.object({
  relativePath: z.string(),
  component: z.string(),
  reason: z.string(),
});

export const LimitationsAndExclusionsSchema = z.object({
  nonExecutionGuarantee: z.literal(
    'Analysis performed passively on static files only; no customer code was executed, imported, compiled, or installed.'
  ),
  graphCompletenessNote: z.string(),
  excludedDirectories: z.record(z.string(), z.number().int().nonnegative()),
  excludedFilesByReason: z.record(z.string(), z.number().int().nonnegative()),
  parsingLimitations: z.array(ParsingLimitationSchema),
  skippedFilesSample: z.array(
    z.object({
      relativePath: z.string(),
      reason: z.string(),
    })
  ),
});
export type LimitationsAndExclusions = z.infer<typeof LimitationsAndExclusionsSchema>;

export const ProjectOverviewSchema = z.object({
  projectName: z.string(),
  snapshotId: UuidSchema,
  archiveFormat: ArchiveFormatSchema,
  archiveSha256: z.string().regex(/^[a-f0-9]{64}$/),
  totalFilesAnalyzed: z.number().int().nonnegative(),
  totalFilesExcluded: z.number().int().nonnegative(),
  totalLinesOfCode: z.number().int().nonnegative(),
  primaryLanguage: z.string().nullable(),
  detectedFrameworks: z.array(z.string()),
  detectedPackageManagers: z.array(z.string()),
  architectureStyle: z.string(),
  symbolCount: z.number().int().nonnegative(),
  entryPointCount: z.number().int().nonnegative(),
  summaryText: z.string(),
});
export type ProjectOverview = z.infer<typeof ProjectOverviewSchema>;

export const CodeIntelligenceArtifactSchema = z.object({
  id: UuidSchema,
  projectId: UuidSchema,
  snapshotId: UuidSchema,
  analysisRunId: UuidSchema.nullable(),
  workspaceRef: WorkspaceRefSchema,
  symbolCount: z.number().int().nonnegative(),
  architectureSummary: z.string().nullable(),
  projectOverview: ProjectOverviewSchema,
  fileInventorySummary: FileInventorySummarySchema,
  languageDistribution: LanguageDistributionSchema,
  frameworkDetections: FrameworkDetectionsSchema,
  dependencyManifests: z.array(DependencyManifestItemSchema),
  entryPoints: z.array(EntryPointCandidateSchema),
  directoryMap: ProjectDirectoryMapSchema,
  dependencyGraph: DependencyGraphSchema,
  complexityHotspots: z.array(ComplexityHotspotSchema),
  architectureClassification: ArchitectureClassificationSchema,
  detectionConfidence: DetectionConfidenceSchema,
  limitationsAndExclusions: LimitationsAndExclusionsSchema,
  createdAt: z.string().datetime(),
});
export type CodeIntelligenceArtifact = z.infer<typeof CodeIntelligenceArtifactSchema>;
