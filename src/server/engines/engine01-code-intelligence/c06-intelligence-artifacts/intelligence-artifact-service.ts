import type {
  ArchiveFormat,
  DetectionConfidence,
  LimitationsAndExclusions,
  ProjectOverview,
} from '../../../../shared/contracts/intelligence.ts';
import type {
  Engine01ArtifactsPayload,
  FileInventoryResult,
  FrameworkDetectionResult,
  LanguageDetectionResult,
  ProjectMappingResult,
} from '../contracts.ts';

export class IntelligenceArtifactService {
  buildArtifacts(params: {
    projectName: string;
    snapshotId: string;
    archiveFormat: ArchiveFormat;
    archiveSha256: string;
    inventory: FileInventoryResult;
    languages: LanguageDetectionResult;
    frameworks: FrameworkDetectionResult;
    mapping: ProjectMappingResult;
  }): Engine01ArtifactsPayload {
    const langOverall = params.languages.confidenceScore;
    const fwOverall = params.frameworks.confidenceScore;
    const mapOverall = params.mapping.confidenceScore;
    const overallScore = Number(((langOverall + fwOverall + mapOverall) / 3).toFixed(2));
    const overallTier: DetectionConfidence['overallTier'] =
      overallScore >= 0.8 ? 'high' : overallScore >= 0.5 ? 'medium' : 'low';

    const evidenceNotes: string[] = [];
    if (params.languages.distribution.primaryLanguage) {
      evidenceNotes.push(
        `Primary language ${params.languages.distribution.primaryLanguage} backed by ${params.languages.distribution.totalAnalyzedSourceFiles} source file(s).`
      );
    }
    if (params.frameworks.detections.frameworks.length > 0) {
      evidenceNotes.push(
        `Detected ${params.frameworks.detections.frameworks.length} framework(s) from manifests, config, or source imports.`
      );
    }
    if (params.mapping.parsingLimitations.length > 0) {
      evidenceNotes.push(
        `${params.mapping.parsingLimitations.length} file(s) encountered passive AST parsing limitations.`
      );
    }

    const detectionConfidence: DetectionConfidence = {
      overallScore,
      overallTier,
      dimensions: {
        languageDetection: langOverall,
        frameworkDetection: fwOverall,
        projectMapping: mapOverall,
      },
      evidenceNotes,
    };

    const limitationsAndExclusions: LimitationsAndExclusions = {
      nonExecutionGuarantee:
        'Analysis performed passively on static files only; no customer code was executed, imported, compiled, or installed.',
      graphCompletenessNote:
        'Source dependency graph reflects statically resolvable import/require statements only; dynamic runtime imports and cross-service RPC calls are not traced.',
      excludedDirectories: params.inventory.summary.exclusionCountsByDirectory,
      excludedFilesByReason: params.inventory.summary.exclusionCountsByReason,
      parsingLimitations: params.mapping.parsingLimitations.slice(0, 100),
      skippedFilesSample: params.inventory.excludedFiles.slice(0, 50),
    };

    const fwNames = params.frameworks.detections.frameworks.map((f) => f.name);
    const pmNames = params.frameworks.detections.packageManagers.map((p) => p.name);

    const summaryParts: string[] = [
      `Analyzed ${params.inventory.summary.analyzedFilesCount} file(s) (${params.inventory.summary.totalLinesOfCode} lines) across ${params.languages.distribution.languages.length} language(s).`,
    ];
    if (params.languages.distribution.primaryLanguage) {
      summaryParts.push(`Primary language: ${params.languages.distribution.primaryLanguage}.`);
    }
    if (fwNames.length > 0) {
      summaryParts.push(`Detected frameworks: ${fwNames.slice(0, 6).join(', ')}.`);
    }
    summaryParts.push(
      `Classified architecture style: ${params.mapping.architectureClassification.primaryStyle}.`
    );

    const architectureSummary = summaryParts.join(' ');

    const projectOverview: ProjectOverview = {
      projectName: params.projectName,
      snapshotId: params.snapshotId,
      archiveFormat: params.archiveFormat,
      archiveSha256: params.archiveSha256,
      totalFilesAnalyzed: params.inventory.summary.analyzedFilesCount,
      totalFilesExcluded: params.inventory.summary.excludedFilesCount,
      totalLinesOfCode: params.inventory.summary.totalLinesOfCode,
      primaryLanguage: params.languages.distribution.primaryLanguage,
      detectedFrameworks: fwNames,
      detectedPackageManagers: pmNames,
      architectureStyle: params.mapping.architectureClassification.primaryStyle,
      symbolCount: params.mapping.symbolCount,
      entryPointCount: params.mapping.entryPoints.length,
      summaryText: architectureSummary,
    };

    return {
      symbolCount: params.mapping.symbolCount,
      architectureSummary,
      projectOverview,
      fileInventorySummary: params.inventory.summary,
      languageDistribution: params.languages.distribution,
      frameworkDetections: params.frameworks.detections,
      dependencyManifests: params.frameworks.manifests,
      entryPoints: params.mapping.entryPoints,
      directoryMap: params.mapping.directoryMap,
      dependencyGraph: params.mapping.dependencyGraph,
      complexityHotspots: params.mapping.complexityHotspots,
      architectureClassification: params.mapping.architectureClassification,
      detectionConfidence,
      limitationsAndExclusions,
    };
  }
}
