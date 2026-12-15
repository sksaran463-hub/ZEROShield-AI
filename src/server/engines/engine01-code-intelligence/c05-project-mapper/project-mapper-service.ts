import { parse as babelParse } from '@babel/parser';
import path from 'path';
import type {
  ApplicationLayer,
  ArchitectureClassification,
  ComplexityHotspot,
  DependencyGraph,
  DirectoryTreeNode,
  EntryPointCandidate,
  FrameworkDetections,
  ProjectDirectoryMap,
  SourceEdge,
} from '../../../../shared/contracts/intelligence.ts';
import type { EngineWarning } from '../../contracts/index.ts';
import {
  DEFAULT_ENGINE01_LIMITS,
  type ConfinedFileRecord,
  type DetectedFileLanguage,
  type Engine01Limits,
  type ExtractedWorkspaceHandle,
  type ProjectMappingResult,
} from '../contracts.ts';
import { Engine01TimeoutError } from '../errors.ts';

interface PassiveFileAnalysis {
  imports: string[];
  exportedSymbolCount: number;
  declaredSymbolCount: number;
  cyclomaticComplexity: number;
  hasServerListen: boolean;
  hasRouterDef: boolean;
  hasFrontendRoot: boolean;
  parseLimitation?: string;
}

const JS_TS_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']);

function walkBabelAst(
  node: unknown,
  visitor: (n: Record<string, unknown>) => void,
  depth = 0
): void {
  if (!node || typeof node !== 'object' || depth > 80) return;
  if (Array.isArray(node)) {
    for (const item of node) {
      walkBabelAst(item, visitor, depth + 1);
    }
    return;
  }
  const rec = node as Record<string, unknown>;
  if (typeof rec.type === 'string') {
    visitor(rec);
  }
  for (const key of Object.keys(rec)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'extra' || key === 'tokens') {
      continue;
    }
    const child = rec[key];
    if (child && typeof child === 'object') {
      walkBabelAst(child, visitor, depth + 1);
    }
  }
}

function analyzeJsTsPassively(relativePath: string, content: string): PassiveFileAnalysis {
  const imports: string[] = [];
  let exportedSymbolCount = 0;
  let declaredSymbolCount = 0;
  let cyclomaticComplexity = 1;
  let hasServerListen = false;
  let hasRouterDef = false;
  let hasFrontendRoot = false;
  let parseLimitation: string | undefined;

  try {
    const ast = babelParse(content, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      plugins: [
        'typescript',
        'jsx',
        'decorators-legacy',
      ],
    });

    if (Array.isArray(ast.errors) && ast.errors.length > 0) {
      parseLimitation = `Recovered from ${ast.errors.length} syntax issue(s) during passive AST parse.`;
    }

    walkBabelAst(ast.program, (n) => {
      switch (n.type) {
        case 'ImportDeclaration': {
          const src = n.source as { value?: unknown } | undefined;
          if (typeof src?.value === 'string') imports.push(src.value);
          break;
        }
        case 'ExportNamedDeclaration':
        case 'ExportDefaultDeclaration':
          exportedSymbolCount += 1;
          break;
        case 'FunctionDeclaration':
        case 'ClassDeclaration':
        case 'TSInterfaceDeclaration':
        case 'TSTypeAliasDeclaration':
          declaredSymbolCount += 1;
          break;
        case 'ArrowFunctionExpression':
        case 'FunctionExpression':
          declaredSymbolCount += 1;
          break;
        case 'IfStatement':
        case 'ForStatement':
        case 'ForInStatement':
        case 'ForOfStatement':
        case 'WhileStatement':
        case 'DoWhileStatement':
        case 'ConditionalExpression':
        case 'CatchClause':
        case 'SwitchCase':
        case 'LogicalExpression':
          cyclomaticComplexity += 1;
          break;
        case 'CallExpression': {
          const callee = n.callee as Record<string, unknown> | undefined;
          const args = Array.isArray(n.arguments) ? (n.arguments as Array<Record<string, unknown>>) : [];
          if (callee?.type === 'Identifier' && callee.name === 'require' && args[0]?.type === 'StringLiteral') {
            if (typeof args[0].value === 'string') imports.push(args[0].value);
          }
          if (callee?.type === 'Identifier' && callee.name === 'createRoot') {
            hasFrontendRoot = true;
          }
          if (callee?.type === 'MemberExpression') {
            const prop = callee.property as Record<string, unknown> | undefined;
            const obj = callee.object as Record<string, unknown> | undefined;
            if (prop?.type === 'Identifier' && prop.name === 'listen') {
              hasServerListen = true;
            }
            if (
              prop?.type === 'Identifier' &&
              ['get', 'post', 'put', 'patch', 'delete'].includes(String(prop.name)) &&
              obj?.type === 'Identifier' &&
              /router|app|fastify/i.test(String(obj.name))
            ) {
              hasRouterDef = true;
            }
          }
          break;
        }
        default:
          break;
      }
    });
  } catch {
    parseLimitation = 'Syntax parsing failed; fell back to line/structural metrics only.';
  }

  return {
    imports,
    exportedSymbolCount,
    declaredSymbolCount,
    cyclomaticComplexity,
    hasServerListen,
    hasRouterDef,
    hasFrontendRoot,
    parseLimitation,
  };
}

function analyzeGenericSourcePassively(language: string, content: string): PassiveFileAnalysis {
  const imports: string[] = [];
  let declaredSymbolCount = 0;
  let cyclomaticComplexity = 1;
  let hasServerListen = false;
  let hasRouterDef = false;
  let hasFrontendRoot = false;

  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (language === 'Python') {
      const fromImp = /^from\s+([a-zA-Z0-9_.]+)\s+import\b/.exec(trimmed);
      const imp = /^import\s+([a-zA-Z0-9_.]+)/.exec(trimmed);
      if (fromImp) imports.push(fromImp[1]);
      else if (imp) imports.push(imp[1]);
      if (/^(async\s+)?def\s+|^class\s+/.test(trimmed)) declaredSymbolCount += 1;
      if (/^(if|elif|for|while|except)\b/.test(trimmed)) cyclomaticComplexity += 1;
      if (trimmed.includes('__name__') && trimmed.includes('__main__')) hasServerListen = true;
      if (/FastAPI\s*\(|Flask\s*\(/.test(trimmed)) hasServerListen = true;
      if (/@(app|router)\.(get|post|put|delete)\(/.test(trimmed)) hasRouterDef = true;
    } else if (language === 'Go') {
      const goImp = /^import\s+"([^"]+)"/.exec(trimmed) || /^"([^"]+)"$/.exec(trimmed);
      if (goImp) imports.push(goImp[1]);
      if (/^func\s+/.test(trimmed)) declaredSymbolCount += 1;
      if (/^func\s+main\s*\(/.test(trimmed)) hasServerListen = true;
      if (/^(if|for|case|select)\b/.test(trimmed)) cyclomaticComplexity += 1;
    } else if (language === 'Dart') {
      const dartImp = /^import\s+['"]([^'"]+)['"]/.exec(trimmed);
      if (dartImp) imports.push(dartImp[1]);
      if (/^void\s+main\s*\(/.test(trimmed)) hasFrontendRoot = true;
      if (/^(class|Widget)\s+/.test(trimmed)) declaredSymbolCount += 1;
      if (/^(if|for|while|case|catch)\b/.test(trimmed)) cyclomaticComplexity += 1;
    } else if (language === 'Java' || language === 'Kotlin' || language === 'C#') {
      const imp = /^(import|using)\s+([a-zA-Z0-9_.]+)/.exec(trimmed);
      if (imp) imports.push(imp[2]);
      if (/\b(class|interface|fun|void)\s+/.test(trimmed)) declaredSymbolCount += 1;
      if (/public\s+static\s+void\s+main|@SpringBootApplication|WebApplication\.CreateBuilder/.test(trimmed)) {
        hasServerListen = true;
      }
      if (/^(if|for|while|case|catch)\b/.test(trimmed)) cyclomaticComplexity += 1;
    } else {
      if (/\b(function|class|def|fn|sub)\s+/.test(trimmed)) declaredSymbolCount += 1;
      if (/^(if|for|while|case|catch)\b/.test(trimmed)) cyclomaticComplexity += 1;
    }
  }

  return {
    imports,
    exportedSymbolCount: declaredSymbolCount,
    declaredSymbolCount,
    cyclomaticComplexity,
    hasServerListen,
    hasRouterDef,
    hasFrontendRoot,
  };
}

function resolveRelativeImport(
  fromFile: string,
  specifier: string,
  existingSet: Set<string>
): string | null {
  const fromDir = path.posix.dirname(fromFile);
  const baseTarget = path.posix.normalize(
    fromDir === '.' ? specifier : `${fromDir}/${specifier}`
  );
  if (baseTarget.startsWith('..')) return null;

  const candidates = [
    baseTarget,
    `${baseTarget}.ts`,
    `${baseTarget}.tsx`,
    `${baseTarget}.js`,
    `${baseTarget}.jsx`,
    `${baseTarget}.py`,
    `${baseTarget}/index.ts`,
    `${baseTarget}/index.tsx`,
    `${baseTarget}/index.js`,
  ];
  // Also handle ESM `.ts` written directly or `.js` mapping to `.ts`
  if (baseTarget.endsWith('.js')) {
    candidates.push(baseTarget.slice(0, -3) + '.ts');
  }

  for (const c of candidates) {
    if (existingSet.has(c)) return c;
  }
  return null;
}

function classifyLayer(relativePath: string, file: ConfinedFileRecord): ApplicationLayer['layer'] {
  const lower = relativePath.toLowerCase();
  if (file.fileType === 'test') return 'tests';
  if (file.isConfig || file.isManifest) {
    if (lower.includes('dockerfile') || lower.includes('docker-compose') || lower.endsWith('.tf') || lower.startsWith('.github/workflows/')) {
      return 'infrastructure';
    }
    return 'configuration';
  }
  if (/(^|\/)(routes?|router|endpoints?|api)\//i.test(lower)) return 'api_routes';
  if (/(^|\/)(controllers?|handlers?)\//i.test(lower)) return 'controllers_handlers';
  if (/(^|\/)services?\//i.test(lower)) return 'services';
  if (/(^|\/)(repositories?|repos?|db|database|models?|entities|migrations)\//i.test(lower)) {
    return 'repositories_db';
  }
  if (/(^|\/)middleware\//i.test(lower)) return 'middleware';
  if (/(^|\/)(auth|security|rbac|guards?)\//i.test(lower)) return 'auth_security';
  if (/(^|\/)(components?|pages?|views?|screens?|client|ui|styles?)\//i.test(lower) || lower.endsWith('.tsx') || lower.endsWith('.jsx') || lower.endsWith('.vue') || lower.endsWith('.svelte')) {
    return 'frontend_ui';
  }
  if (/(^|\/)(lib|mobile|android|ios)\//i.test(lower) && lower.endsWith('.dart')) return 'mobile_ui';
  if (/(^|\/)(shared|contracts?|schemas?|types?)\//i.test(lower)) return 'shared_contracts';
  return 'unclassified';
}

function buildDirectoryTree(
  analyzedFiles: ConfinedFileRecord[],
  maxNodes: number
): DirectoryTreeNode {
  const root: DirectoryTreeNode = {
    name: '.',
    relativePath: '.',
    type: 'directory',
    children: [],
  };
  let nodeCount = 1;

  for (const file of analyzedFiles) {
    const segments = file.relativePath.split('/');
    let current = root;

    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i];
      const isLeaf = i === segments.length - 1;
      const rel = segments.slice(0, i + 1).join('/');
      if (!current.children) current.children = [];

      let child = current.children.find((c) => c.name === seg);
      if (!child) {
        if (nodeCount >= maxNodes) {
          current.truncatedChildrenCount = (current.truncatedChildrenCount ?? 0) + 1;
          break;
        }
        child = isLeaf
          ? {
              name: seg,
              relativePath: rel,
              type: 'file',
              fileType: file.fileType,
            }
          : {
              name: seg,
              relativePath: rel,
              type: 'directory',
              children: [],
            };
        current.children.push(child);
        nodeCount += 1;
      }
      current = child;
    }
  }

  return root;
}

function detectBoundedCycles(adjacency: Map<string, string[]>, maxCycles = 10): string[][] {
  const cycles: string[][] = [];
  const state = new Map<string, number>(); // 0=unvisited, 1=visiting, 2=done
  const stack: string[] = [];

  const dfs = (node: string) => {
    if (cycles.length >= maxCycles) return;
    state.set(node, 1);
    stack.push(node);

    for (const next of adjacency.get(node) ?? []) {
      if (cycles.length >= maxCycles) break;
      const st = state.get(next) ?? 0;
      if (st === 1) {
        const idx = stack.indexOf(next);
        if (idx >= 0) {
          cycles.push([...stack.slice(idx), next]);
        }
      } else if (st === 0) {
        dfs(next);
      }
    }

    stack.pop();
    state.set(node, 2);
  };

  for (const node of adjacency.keys()) {
    if ((state.get(node) ?? 0) === 0) {
      dfs(node);
    }
    if (cycles.length >= maxCycles) break;
  }

  return cycles;
}

export class ProjectMapperService {
  constructor(private readonly limits: Engine01Limits = DEFAULT_ENGINE01_LIMITS) {}

  async mapProject(params: {
    workspace: ExtractedWorkspaceHandle;
    analyzedFiles: ConfinedFileRecord[];
    fileLanguages: Record<string, DetectedFileLanguage>;
    frameworkDetections: FrameworkDetections;
    signal?: AbortSignal;
  }): Promise<ProjectMappingResult> {
    const warnings: EngineWarning[] = [];
    const parsingLimitations: Array<{ relativePath: string; component: string; reason: string }> = [];
    const existingSet = new Set(params.analyzedFiles.map((f) => f.relativePath));

    const edges: SourceEdge[] = [];
    const adjacency = new Map<string, string[]>();
    const inDegree = new Map<string, number>();
    const outDegree = new Map<string, number>();
    const entryPoints: EntryPointCandidate[] = [];
    const complexityHotspots: ComplexityHotspot[] = [];
    const layerMap = new Map<ApplicationLayer['layer'], string[]>();
    const configLocations: string[] = [];
    const dependencyManifestLocations: string[] = [];

    let symbolCount = 0;

    for (const file of params.analyzedFiles) {
      if (params.signal?.aborted) {
        throw new Engine01TimeoutError('Project mapping aborted due to timeout.');
      }

      const layer = classifyLayer(file.relativePath, file);
      const list = layerMap.get(layer) ?? [];
      list.push(file.relativePath);
      layerMap.set(layer, list);

      if (file.isConfig) configLocations.push(file.relativePath);
      if (file.isManifest) dependencyManifestLocations.push(file.relativePath);

      const base = (file.relativePath.split('/').pop() ?? '').toLowerCase();

      // Check package.json main / bin entry points
      if (base === 'package.json') {
        try {
          const pkgJson = JSON.parse(await params.workspace.readFileUtf8(file.relativePath)) as Record<
            string,
            unknown
          >;
          if (typeof pkgJson.main === 'string') {
            const resolved = resolveRelativeImport(file.relativePath, './' + pkgJson.main.replace(/^\.\//, ''), existingSet);
            if (resolved) {
              entryPoints.push({
                relativePath: resolved,
                kind: 'package_main',
                confidence: 0.9,
                reason: `Declared as "main" entry in ${file.relativePath}.`,
              });
            }
          }
        } catch {
          // already flagged in C04
        }
      }

      if (file.fileType !== 'source' || file.isEmpty) continue;

      const langInfo = params.fileLanguages[file.relativePath];
      const language = langInfo?.language ?? 'Unknown';
      const content = await params.workspace.readFileUtf8(file.relativePath);

      const analysis = JS_TS_EXTENSIONS.has(file.extension)
        ? analyzeJsTsPassively(file.relativePath, content)
        : analyzeGenericSourcePassively(language, content);

      if (analysis.parseLimitation) {
        parsingLimitations.push({
          relativePath: file.relativePath,
          component: 'C05_PROJECT_MAPPER',
          reason: analysis.parseLimitation,
        });
        warnings.push({
          component: 'C05_PROJECT_MAPPER',
          code: 'PASSIVE_AST_PARTIAL',
          message: analysis.parseLimitation,
          relativePath: file.relativePath,
        });
      }

      symbolCount += analysis.declaredSymbolCount + analysis.exportedSymbolCount;

      // Edges
      for (const spec of analysis.imports) {
        if (spec.startsWith('./') || spec.startsWith('../')) {
          const target = resolveRelativeImport(file.relativePath, spec, existingSet);
          if (target) {
            edges.push({
              from: file.relativePath,
              to: target,
              kind: 'internal_import',
              confidence: 'exact',
            });
            const adj = adjacency.get(file.relativePath) ?? [];
            adj.push(target);
            adjacency.set(file.relativePath, adj);
            outDegree.set(file.relativePath, (outDegree.get(file.relativePath) ?? 0) + 1);
            inDegree.set(target, (inDegree.get(target) ?? 0) + 1);
          } else {
            edges.push({
              from: file.relativePath,
              to: spec,
              kind: 'unresolved_relative',
              confidence: 'heuristic',
            });
          }
        } else {
          edges.push({
            from: file.relativePath,
            to: spec,
            kind: 'external_package',
            confidence: 'exact',
          });
        }
      }

      // Entry-point candidates
      if (analysis.hasServerListen) {
        entryPoints.push({
          relativePath: file.relativePath,
          kind: 'http_server',
          confidence: 0.9,
          reason: 'Contains HTTP/server startup or main execution entry call.',
        });
      } else if (analysis.hasFrontendRoot) {
        entryPoints.push({
          relativePath: file.relativePath,
          kind: 'frontend_root',
          confidence: 0.88,
          reason: 'Contains client UI root mount / main application entry.',
        });
      } else if (analysis.hasRouterDef) {
        entryPoints.push({
          relativePath: file.relativePath,
          kind: 'api_router',
          confidence: 0.78,
          reason: 'Registers HTTP route handlers.',
        });
      } else if (/^(server|index|main|app)\.(ts|tsx|js|jsx|py|go)$/.test(base) || /^src\/(main|index|app|server)\.(ts|tsx|js|jsx)$/.test(file.relativePath)) {
        entryPoints.push({
          relativePath: file.relativePath,
          kind: 'framework_entry',
          confidence: 0.74,
          reason: 'Conventional application bootstrap filename.',
        });
      }

      // Complexity hotspots
      const lineCount = file.lineCount ?? 0;
      if (analysis.cyclomaticComplexity >= 12 || lineCount >= 250) {
        complexityHotspots.push({
          relativePath: file.relativePath,
          lineCount,
          estimatedCyclomaticComplexity: analysis.cyclomaticComplexity,
          exportedSymbolCount: analysis.exportedSymbolCount,
          reason:
            analysis.cyclomaticComplexity >= 12
              ? `High control-flow branching complexity (${analysis.cyclomaticComplexity}).`
              : `Large source file (${lineCount} lines).`,
        });
      }
    }

    // Deduplicate entry points by relativePath keeping highest confidence
    const dedupedEntries = new Map<string, EntryPointCandidate>();
    for (const ep of entryPoints) {
      const existing = dedupedEntries.get(ep.relativePath);
      if (!existing || ep.confidence > existing.confidence) {
        dedupedEntries.set(ep.relativePath, ep);
      }
    }
    const finalEntryPoints = Array.from(dedupedEntries.values())
      .sort((a, b) => b.confidence - a.confidence)
      .slice(0, 100);

    complexityHotspots.sort(
      (a, b) =>
        b.estimatedCyclomaticComplexity - a.estimatedCyclomaticComplexity ||
        b.lineCount - a.lineCount
    );

    const circularDependencies = detectBoundedCycles(adjacency, 10);

    const highFanInFiles = Array.from(inDegree.entries())
      .map(([relativePath, count]) => ({ relativePath, inDegree: count }))
      .sort((a, b) => b.inDegree - a.inDegree)
      .slice(0, 15);

    const highFanOutFiles = Array.from(outDegree.entries())
      .map(([relativePath, count]) => ({ relativePath, outDegree: count }))
      .sort((a, b) => b.outDegree - a.outDegree)
      .slice(0, 15);

    const internalNodeSet = new Set<string>();
    for (const e of edges) {
      if (e.kind === 'internal_import') {
        internalNodeSet.add(e.from);
        internalNodeSet.add(e.to);
      }
    }

    const dependencyGraph: DependencyGraph = {
      graphCompleteness: 'partial_static_imports',
      nodeCount: internalNodeSet.size,
      edgeCount: edges.length,
      edges: edges.slice(0, 1000),
      circularDependencies,
      highFanInFiles,
      highFanOutFiles,
    };

    const applicationLayers: ApplicationLayer[] = Array.from(layerMap.entries())
      .map(([layer, files]) => ({
        layer,
        fileCount: files.length,
        sampleFiles: files.slice(0, 10),
      }))
      .sort((a, b) => b.fileCount - a.fileCount);

    const rootDirectories = Array.from(
      new Set(
        params.analyzedFiles
          .filter((f) => f.relativePath.includes('/'))
          .map((f) => f.relativePath.split('/')[0])
      )
    ).sort();

    const directoryMap: ProjectDirectoryMap = {
      rootDirectories,
      tree: buildDirectoryTree(params.analyzedFiles, this.limits.maxTreeNodes),
      applicationLayers,
      configLocations: configLocations.slice(0, 200),
      dependencyManifestLocations,
    };

    // Architecture classification from actual evidence
    const fwCategories = new Set(params.frameworkDetections.frameworks.map((f) => f.category));
    const hasFrontend =
      fwCategories.has('frontend') || (layerMap.get('frontend_ui')?.length ?? 0) > 0;
    const hasBackend =
      fwCategories.has('backend') ||
      (layerMap.get('api_routes')?.length ?? 0) > 0 ||
      (layerMap.get('services')?.length ?? 0) > 0 ||
      finalEntryPoints.some((e) => e.kind === 'http_server' || e.kind === 'api_router');
    const hasMobile =
      fwCategories.has('mobile') || (layerMap.get('mobile_ui')?.length ?? 0) > 0;
    const hasDatabaseLayer =
      fwCategories.has('orm') || (layerMap.get('repositories_db')?.length ?? 0) > 0;
    const hasInfrastructure = (layerMap.get('infrastructure')?.length ?? 0) > 0;

    const monorepoWorkspaces = Array.from(
      new Set(
        params.analyzedFiles
          .filter((f) => /^(apps|packages|services)\/[^/]+\/package\.json$/.test(f.relativePath))
          .map((f) => f.relativePath.split('/').slice(0, 2).join('/'))
      )
    ).sort();
    const isMonorepo = monorepoWorkspaces.length >= 2;

    const indicators: string[] = [];
    if (isMonorepo) indicators.push(`monorepo_workspaces:${monorepoWorkspaces.length}`);
    if (hasFrontend) indicators.push('frontend_layer_detected');
    if (hasBackend) indicators.push('backend_api_layer_detected');
    if (hasMobile) indicators.push('mobile_app_detected');
    if (hasDatabaseLayer) indicators.push('database_orm_layer_detected');
    if (hasInfrastructure) indicators.push('infrastructure_manifests_detected');

    let primaryStyle: ArchitectureClassification['primaryStyle'] = 'unknown';
    if (isMonorepo) primaryStyle = 'monorepo';
    else if (hasMobile && !hasBackend) primaryStyle = 'mobile_app';
    else if (hasFrontend && hasBackend) primaryStyle = 'fullstack_web';
    else if (hasBackend) primaryStyle = 'backend_api';
    else if (hasFrontend) primaryStyle = 'frontend_spa';
    else if (dependencyManifestLocations.length > 0 && params.analyzedFiles.some((f) => f.fileType === 'source')) {
      primaryStyle = 'library_sdk';
    }

    const architectureClassification: ArchitectureClassification = {
      primaryStyle,
      hasFrontend,
      hasBackend,
      hasMobile,
      hasDatabaseLayer,
      hasInfrastructure,
      isMonorepo,
      monorepoWorkspaces,
      indicators,
    };

    const confidenceScore =
      parsingLimitations.length === 0
        ? finalEntryPoints.length > 0
          ? 0.9
          : 0.78
        : 0.7;

    return {
      directoryMap,
      entryPoints: finalEntryPoints,
      dependencyGraph,
      complexityHotspots: complexityHotspots.slice(0, 50),
      architectureClassification,
      symbolCount,
      parsingLimitations,
      confidenceScore,
      warnings,
    };
  }
}
