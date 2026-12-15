import type {
  EngineExecutionContext,
  EngineResult,
  EngineWarning,
  IAnalysisEngine,
} from '../contracts/index.ts';
import { deriveTenantStorageHash } from './c01-project-ingestion/project-ingestion-service.ts';
import { ConfinedWorkspaceExtractor } from './c01-project-ingestion/workspace-extractor.ts';
import { FileInventoryService } from './c02-file-inventory/file-inventory-service.ts';
import { LanguageDetectionService } from './c03-language-detection/language-detection-service.ts';
import { FrameworkDetectionService } from './c04-framework-detection/framework-detection-service.ts';
import { ProjectMapperService } from './c05-project-mapper/project-mapper-service.ts';
import { IntelligenceArtifactService } from './c06-intelligence-artifacts/intelligence-artifact-service.ts';
import {
  DEFAULT_ENGINE01_LIMITS,
  type Engine01ArtifactsPayload,
  type Engine01Input,
  type Engine01Limits,
  type ISnapshotStorage,
} from './contracts.ts';

export class Engine01CodeIntelligence
  implements IAnalysisEngine<Engine01Input, Engine01ArtifactsPayload>
{
  readonly engineId = 'E01' as const;

  constructor(
    private readonly snapshotStorage: ISnapshotStorage,
    private readonly workspaceExtractor: ConfinedWorkspaceExtractor,
    private readonly fileInventory: FileInventoryService,
    private readonly languageDetection: LanguageDetectionService,
    private readonly frameworkDetection: FrameworkDetectionService,
    private readonly projectMapper: ProjectMapperService,
    private readonly artifactBuilder: IntelligenceArtifactService,
    private readonly limits: Engine01Limits = DEFAULT_ENGINE01_LIMITS
  ) {}

  async execute(
    ctx: EngineExecutionContext,
    input: Engine01Input
  ): Promise<EngineResult<Engine01ArtifactsPayload>> {
    const startMs = Date.now();
    const warnings: EngineWarning[] = [];

    const timeoutMs = Math.min(ctx.budgetRemainingMs, this.limits.maxTotalAnalysisTimeMs);
    const timeoutController = new AbortController();
    const timer = setTimeout(() => timeoutController.abort(), timeoutMs);

    const onParentAbort = () => timeoutController.abort();
    ctx.signal.addEventListener('abort', onParentAbort, { once: true });

    let workspaceHandle: Awaited<
      ReturnType<ConfinedWorkspaceExtractor['extractForReadOnlyAnalysis']>
    > | null = null;

    try {
      const archiveBuffer = await this.snapshotStorage.getArchive(input.storageObjectKey);
      const tenantHash = deriveTenantStorageHash(ctx.tenantId);

      workspaceHandle = await this.workspaceExtractor.extractForReadOnlyAnalysis({
        tenantHash,
        analysisRunId: ctx.analysisRunId,
        archiveBuffer,
        limits: this.limits,
      });

      const inventory = await this.fileInventory.buildInventory(
        workspaceHandle,
        timeoutController.signal
      );
      warnings.push(...inventory.warnings);

      const languages = await this.languageDetection.detectLanguages(
        workspaceHandle,
        inventory.analyzedFiles,
        timeoutController.signal
      );
      warnings.push(...languages.warnings);

      const frameworks = await this.frameworkDetection.detectFrameworks(
        workspaceHandle,
        inventory.analyzedFiles,
        timeoutController.signal
      );
      warnings.push(...frameworks.warnings);

      const mapping = await this.projectMapper.mapProject({
        workspace: workspaceHandle,
        analyzedFiles: inventory.analyzedFiles,
        fileLanguages: languages.fileLanguages,
        frameworkDetections: frameworks.detections,
        signal: timeoutController.signal,
      });
      warnings.push(...mapping.warnings);

      const payload = this.artifactBuilder.buildArtifacts({
        projectName: input.projectName,
        snapshotId: ctx.snapshotId,
        archiveFormat: input.archiveFormat,
        archiveSha256: input.archiveSha256,
        inventory,
        languages,
        frameworks,
        mapping,
      });

      const status = warnings.length > 0 ? 'partial' : 'completed';
      return {
        engineId: 'E01',
        status,
        durationMs: Date.now() - startMs,
        warnings,
        data: payload,
      };
    } finally {
      clearTimeout(timer);
      ctx.signal.removeEventListener('abort', onParentAbort);
      if (workspaceHandle) {
        await workspaceHandle.cleanup().catch(() => undefined);
      }
    }
  }
}
