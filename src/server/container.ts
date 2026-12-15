import { createDrizzleDb } from './db/index.ts';
import { Engine01Repository } from './db/repositories/engine01-repository.ts';
import { ProjectRepository } from './db/repositories/project-repository.ts';
import { SnapshotRepository } from './db/repositories/snapshot-repository.ts';
import { UserRepository } from './db/repositories/user-repository.ts';
import { WorkspaceRepository } from './db/repositories/workspace-repository.ts';
import type { TransactionalDatabase } from './db/rls.ts';
import { ProjectIngestionService } from './engines/engine01-code-intelligence/c01-project-ingestion/project-ingestion-service.ts';
import { ConfinedWorkspaceExtractor } from './engines/engine01-code-intelligence/c01-project-ingestion/workspace-extractor.ts';
import { FileInventoryService } from './engines/engine01-code-intelligence/c02-file-inventory/file-inventory-service.ts';
import { LanguageDetectionService } from './engines/engine01-code-intelligence/c03-language-detection/language-detection-service.ts';
import { FrameworkDetectionService } from './engines/engine01-code-intelligence/c04-framework-detection/framework-detection-service.ts';
import { ProjectMapperService } from './engines/engine01-code-intelligence/c05-project-mapper/project-mapper-service.ts';
import { IntelligenceArtifactService } from './engines/engine01-code-intelligence/c06-intelligence-artifacts/intelligence-artifact-service.ts';
import {
  DEFAULT_ENGINE01_LIMITS,
  type Engine01Limits,
  type ISnapshotStorage,
} from './engines/engine01-code-intelligence/contracts.ts';
import { Engine01CodeIntelligence } from './engines/engine01-code-intelligence/engine.ts';
import { LocalSnapshotStorage } from './engines/engine01-code-intelligence/snapshot-storage.ts';
import { FirebaseAdminTokenVerifier, type ITokenVerifier } from './middleware/auth.ts';
import { Engine01Service } from './services/engine01-service.ts';
import { ProjectService } from './services/project-service.ts';
import { SnapshotService } from './services/snapshot-service.ts';
import { WorkspaceService } from './services/workspace-service.ts';

export interface AppContainerDependencies {
  db?: TransactionalDatabase;
  tokenVerifier?: ITokenVerifier;
  firebaseProjectId?: string;
  isProduction?: boolean;
  appRole?: string;
  snapshotStorage?: ISnapshotStorage;
  engine01Limits?: Engine01Limits;
  workspaceBaseTempRoot?: string;
}

export interface AppContainer {
  isProduction: boolean;
  tokenVerifier: ITokenVerifier;
  engine01Limits: Engine01Limits;
  userRepository: UserRepository;
  workspaceRepository: WorkspaceRepository;
  projectRepository: ProjectRepository;
  snapshotRepository: SnapshotRepository;
  engine01Repository: Engine01Repository;
  workspaceService: WorkspaceService;
  projectService: ProjectService;
  snapshotService: SnapshotService;
  engine01Service: Engine01Service;
}

export function createAppContainer(deps: AppContainerDependencies = {}): AppContainer {
  const db = deps.db ?? createDrizzleDb();
  const tokenVerifier =
    deps.tokenVerifier ?? new FirebaseAdminTokenVerifier(deps.firebaseProjectId);
  const engine01Limits = deps.engine01Limits ?? DEFAULT_ENGINE01_LIMITS;
  const snapshotStorage = deps.snapshotStorage ?? new LocalSnapshotStorage();

  const userRepository = new UserRepository(db);
  const workspaceRepository = new WorkspaceRepository(db, deps.appRole);
  const projectRepository = new ProjectRepository(db, deps.appRole);
  const snapshotRepository = new SnapshotRepository(db, deps.appRole);
  const engine01Repository = new Engine01Repository(db, deps.appRole);

  const projectIngestionService = new ProjectIngestionService(snapshotStorage, engine01Limits);
  const workspaceExtractor = new ConfinedWorkspaceExtractor(deps.workspaceBaseTempRoot);
  const fileInventoryService = new FileInventoryService(engine01Limits);
  const languageDetectionService = new LanguageDetectionService();
  const frameworkDetectionService = new FrameworkDetectionService();
  const projectMapperService = new ProjectMapperService(engine01Limits);
  const artifactService = new IntelligenceArtifactService();

  const engine01 = new Engine01CodeIntelligence(
    snapshotStorage,
    workspaceExtractor,
    fileInventoryService,
    languageDetectionService,
    frameworkDetectionService,
    projectMapperService,
    artifactService,
    engine01Limits
  );

  const workspaceService = new WorkspaceService(workspaceRepository);
  const projectService = new ProjectService(projectRepository, snapshotStorage);
  const snapshotService = new SnapshotService(snapshotRepository, projectIngestionService);
  const engine01Service = new Engine01Service(
    snapshotRepository,
    engine01Repository,
    engine01
  );

  return {
    isProduction: deps.isProduction ?? process.env.NODE_ENV === 'production',
    tokenVerifier,
    engine01Limits,
    userRepository,
    workspaceRepository,
    projectRepository,
    snapshotRepository,
    engine01Repository,
    workspaceService,
    projectService,
    snapshotService,
    engine01Service,
  };
}
