import { Router, type Request, type RequestHandler } from 'express';
import { PaginationQuerySchema, type PaginationQuery } from '../../shared/contracts/common.ts';
import {
  SnapshotParamsSchema,
  TriggerIntelligenceSchema,
} from '../../shared/contracts/intelligence.ts';
import { ProjectParamsSchema } from '../../shared/contracts/project.ts';
import { requireRole } from '../middleware/rbac.ts';
import { createArchiveUploadMiddleware } from '../middleware/upload-archive.ts';
import { validateRequest } from '../middleware/validate.ts';
import type { Engine01Service } from '../services/engine01-service.ts';
import type { SnapshotService } from '../services/snapshot-service.ts';

export function createIntelligenceRouter(
  requireAuth: RequestHandler,
  resolveTenant: RequestHandler,
  uploadLimiter: RequestHandler,
  analysisLimiter: RequestHandler,
  snapshotService: SnapshotService,
  engine01Service: Engine01Service,
  maxCompressedBytes?: number
): Router {
  const router = Router();
  const uploadArchive = createArchiveUploadMiddleware(maxCompressedBytes);

  // Component 01: Upload archive & create immutable snapshot
  router.post(
    '/projects/:projectId/snapshots',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst'),
    uploadLimiter,
    validateRequest({ params: ProjectParamsSchema }),
    uploadArchive,
    async (req, res, next) => {
      try {
        const snapshot = await snapshotService.uploadProjectArchive({
          ctx: req.tenantContext!,
          projectId: req.params.projectId,
          archiveBuffer: req.uploadedArchive!.buffer,
          originalFilename: req.uploadedArchive!.originalFilename,
          requestId: req.requestId,
        });
        res.status(201).json({ snapshot });
      } catch (err) {
        next(err);
      }
    }
  );

  // List project snapshots
  router.get(
    '/projects/:projectId/snapshots',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: ProjectParamsSchema, query: PaginationQuerySchema }),
    async (req, res, next) => {
      try {
        const query = (req as Request & { validatedQuery?: PaginationQuery }).validatedQuery!;
        const result = await snapshotService.listProjectSnapshots(
          req.tenantContext!,
          req.params.projectId,
          query.limit,
          query.cursor
        );
        res.status(200).json(result);
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve ingestion status & snapshot metadata
  router.get(
    '/projects/:projectId/snapshots/:snapshotId',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const snapshot = await snapshotService.getProjectSnapshot(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({ snapshot });
      } catch (err) {
        next(err);
      }
    }
  );

  // Start Engine 01 analysis for a snapshot
  router.post(
    '/projects/:projectId/snapshots/:snapshotId/intelligence',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst'),
    analysisLimiter,
    validateRequest({
      params: SnapshotParamsSchema,
      body: TriggerIntelligenceSchema.optional().default({ forceRerun: false }),
    }),
    async (req, res, next) => {
      try {
        const analysis = await engine01Service.startAnalysis({
          ctx: req.tenantContext!,
          projectId: req.params.projectId,
          snapshotId: req.params.snapshotId,
          requestId: req.requestId,
        });
        res.status(202).json({ analysis });
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve Engine 01 analysis status
  router.get(
    '/projects/:projectId/snapshots/:snapshotId/intelligence/status',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const analysis = await engine01Service.getAnalysisStatus(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({ analysis });
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve full Engine 01 intelligence artifacts
  router.get(
    '/projects/:projectId/snapshots/:snapshotId/intelligence',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const intelligence = await engine01Service.getIntelligenceArtifact(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({ intelligence });
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve project intelligence overview
  router.get(
    '/projects/:projectId/snapshots/:snapshotId/intelligence/overview',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const artifact = await engine01Service.getIntelligenceArtifact(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({
          overview: artifact.projectOverview,
          architectureClassification: artifact.architectureClassification,
          detectionConfidence: artifact.detectionConfidence,
          architectureSummary: artifact.architectureSummary,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve language distribution
  router.get(
    '/projects/:projectId/snapshots/:snapshotId/intelligence/languages',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const artifact = await engine01Service.getIntelligenceArtifact(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({
          languageDistribution: artifact.languageDistribution,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve framework detections
  router.get(
    '/projects/:projectId/snapshots/:snapshotId/intelligence/frameworks',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const artifact = await engine01Service.getIntelligenceArtifact(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({
          frameworkDetections: artifact.frameworkDetections,
          dependencyManifests: artifact.dependencyManifests,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve file inventory summaries
  router.get(
    '/projects/:projectId/snapshots/:snapshotId/intelligence/inventory',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const artifact = await engine01Service.getIntelligenceArtifact(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({
          fileInventorySummary: artifact.fileInventorySummary,
          dependencyManifests: artifact.dependencyManifests,
          limitationsAndExclusions: artifact.limitationsAndExclusions,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // Retrieve project mapping
  router.get(
    '/projects/:projectId/snapshots/:snapshotId/intelligence/mapping',
    requireAuth,
    resolveTenant,
    requireRole('owner', 'admin', 'analyst', 'viewer'),
    validateRequest({ params: SnapshotParamsSchema }),
    async (req, res, next) => {
      try {
        const artifact = await engine01Service.getIntelligenceArtifact(
          req.tenantContext!,
          req.params.projectId,
          req.params.snapshotId
        );
        res.status(200).json({
          directoryMap: artifact.directoryMap,
          entryPoints: artifact.entryPoints,
          dependencyGraph: artifact.dependencyGraph,
          complexityHotspots: artifact.complexityHotspots,
          architectureClassification: artifact.architectureClassification,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
