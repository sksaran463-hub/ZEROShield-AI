import yaml from 'yaml';
import type {
  DependencyManifestItem,
  FrameworkDetection,
  FrameworkDetections,
  PackageManagerDetection,
} from '../../../../shared/contracts/intelligence.ts';
import type { EngineWarning } from '../../contracts/index.ts';
import type {
  ConfinedFileRecord,
  ExtractedWorkspaceHandle,
  FrameworkDetectionResult,
} from '../contracts.ts';
import { Engine01TimeoutError } from '../errors.ts';

interface FrameworkRule {
  name: string;
  category: FrameworkDetection['category'];
  npmPackages?: string[];
  pythonPackages?: string[];
  javaMarkers?: string[];
  phpPackages?: string[];
  rubyGems?: string[];
  dotnetMarkers?: string[];
  dartPackages?: string[];
  configFiles?: string[];
  importPatterns?: RegExp[];
}

const FRAMEWORK_RULES: FrameworkRule[] = [
  // Frontend
  {
    name: 'React',
    category: 'frontend',
    npmPackages: ['react', 'react-dom'],
    importPatterns: [/from\s+['"]react['"]/, /require\(\s*['"]react['"]\s*\)/],
  },
  {
    name: 'Next.js',
    category: 'frontend',
    npmPackages: ['next'],
    configFiles: ['next.config.js', 'next.config.mjs', 'next.config.ts'],
    importPatterns: [/from\s+['"]next\//],
  },
  {
    name: 'Vue',
    category: 'frontend',
    npmPackages: ['vue'],
    configFiles: ['vue.config.js', 'nuxt.config.ts', 'nuxt.config.js'],
    importPatterns: [/from\s+['"]vue['"]/],
  },
  {
    name: 'Angular',
    category: 'frontend',
    npmPackages: ['@angular/core'],
    configFiles: ['angular.json'],
    importPatterns: [/from\s+['"]@angular\/core['"]/],
  },
  {
    name: 'Svelte',
    category: 'frontend',
    npmPackages: ['svelte', '@sveltejs/kit'],
    configFiles: ['svelte.config.js', 'svelte.config.ts'],
    importPatterns: [/from\s+['"]svelte['"]/],
  },
  {
    name: 'Vite',
    category: 'tooling',
    npmPackages: ['vite'],
    configFiles: ['vite.config.ts', 'vite.config.js', 'vite.config.mjs'],
  },
  // Backend
  {
    name: 'Express',
    category: 'backend',
    npmPackages: ['express'],
    importPatterns: [/from\s+['"]express['"]/, /require\(\s*['"]express['"]\s*\)/],
  },
  {
    name: 'NestJS',
    category: 'backend',
    npmPackages: ['@nestjs/core'],
    configFiles: ['nest-cli.json'],
    importPatterns: [/from\s+['"]@nestjs\/(core|common)['"]/],
  },
  {
    name: 'Fastify',
    category: 'backend',
    npmPackages: ['fastify'],
    importPatterns: [/from\s+['"]fastify['"]/, /require\(\s*['"]fastify['"]\s*\)/],
  },
  {
    name: 'Django',
    category: 'backend',
    pythonPackages: ['django'],
    importPatterns: [/^\s*(from\s+django|import\s+django)\b/m],
  },
  {
    name: 'Flask',
    category: 'backend',
    pythonPackages: ['flask'],
    importPatterns: [/^\s*(from\s+flask\s+import|import\s+flask)\b/m],
  },
  {
    name: 'FastAPI',
    category: 'backend',
    pythonPackages: ['fastapi'],
    importPatterns: [/^\s*(from\s+fastapi\s+import|import\s+fastapi)\b/m],
  },
  {
    name: 'Spring Boot',
    category: 'backend',
    javaMarkers: ['org.springframework.boot', 'spring-boot-starter'],
    importPatterns: [/@SpringBootApplication\b/, /import\s+org\.springframework\.boot\./],
  },
  {
    name: 'Laravel',
    category: 'backend',
    phpPackages: ['laravel/framework'],
    importPatterns: [/use\s+Illuminate\\/],
  },
  {
    name: 'Ruby on Rails',
    category: 'backend',
    rubyGems: ['rails'],
    importPatterns: [/<\s*ApplicationController\b/, /Rails\.application\.routes/],
  },
  {
    name: 'ASP.NET Core',
    category: 'backend',
    dotnetMarkers: ['Microsoft.NET.Sdk.Web', 'Microsoft.AspNetCore'],
    importPatterns: [/using\s+Microsoft\.AspNetCore\./, /WebApplication\.CreateBuilder/],
  },
  // Mobile
  {
    name: 'Flutter',
    category: 'mobile',
    dartPackages: ['flutter'],
    importPatterns: [/import\s+['"]package:flutter\//],
  },
  {
    name: 'React Native',
    category: 'mobile',
    npmPackages: ['react-native'],
    importPatterns: [/from\s+['"]react-native['"]/],
  },
  {
    name: 'Android',
    category: 'mobile',
    javaMarkers: ['com.android.application', 'androidx.appcompat'],
    configFiles: ['androidmanifest.xml'],
    importPatterns: [/import\s+android\./],
  },
  {
    name: 'iOS',
    category: 'mobile',
    configFiles: ['info.plist', 'podfile'],
    importPatterns: [/import\s+(SwiftUI|UIKit)\b/],
  },
  // ORMs
  {
    name: 'Drizzle ORM',
    category: 'orm',
    npmPackages: ['drizzle-orm'],
    configFiles: ['drizzle.config.ts', 'drizzle.config.js'],
    importPatterns: [/from\s+['"]drizzle-orm/],
  },
  {
    name: 'Prisma',
    category: 'orm',
    npmPackages: ['prisma', '@prisma/client'],
    importPatterns: [/from\s+['"]@prisma\/client['"]/],
  },
];

function parseRequirementsTxt(content: string): string[] {
  const pkgs: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
    if (!line || line.startsWith('-')) continue;
    const match = /^([a-zA-Z0-9_.-]+)/.exec(line);
    if (match) pkgs.push(match[1].toLowerCase());
  }
  return pkgs;
}

function parsePyprojectTomlPackages(content: string): string[] {
  const pkgs: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    const quotedDep = /^["']([a-zA-Z0-9_.-]+)(?:[<>=!~;\[].*)?["']/.exec(line);
    if (quotedDep) {
      pkgs.push(quotedDep[1].toLowerCase());
      continue;
    }
    const keyDep = /^([a-zA-Z0-9_.-]+)\s*=/.exec(line);
    if (keyDep && !['name', 'version', 'description', 'python', 'requires-python'].includes(keyDep[1].toLowerCase())) {
      pkgs.push(keyDep[1].toLowerCase());
    }
  }
  return pkgs;
}

export class FrameworkDetectionService {
  async detectFrameworks(
    workspace: ExtractedWorkspaceHandle,
    analyzedFiles: ConfinedFileRecord[],
    signal?: AbortSignal
  ): Promise<FrameworkDetectionResult> {
    const warnings: EngineWarning[] = [];
    const manifests: DependencyManifestItem[] = [];
    const pmMap = new Map<string, { ecosystem: string; evidence: Set<string>; confidence: number }>();

    const registerPm = (name: string, ecosystem: string, file: string, confidence: number) => {
      const existing = pmMap.get(name) ?? { ecosystem, evidence: new Set<string>(), confidence };
      existing.evidence.add(file);
      existing.confidence = Math.max(existing.confidence, confidence);
      pmMap.set(name, existing);
    };

    const npmDepsFound = new Map<string, Set<string>>();
    const pythonDepsFound = new Map<string, Set<string>>();
    const javaMarkersFound = new Map<string, Set<string>>();
    const phpDepsFound = new Map<string, Set<string>>();
    const rubyGemsFound = new Map<string, Set<string>>();
    const dotnetMarkersFound = new Map<string, Set<string>>();
    const dartDepsFound = new Map<string, Set<string>>();
    const configEvidence = new Map<string, Set<string>>();
    const importEvidence = new Map<string, Set<string>>();

    for (const file of analyzedFiles) {
      if (signal?.aborted) {
        throw new Engine01TimeoutError('Framework detection aborted due to timeout.');
      }

      const lowerPath = file.relativePath.toLowerCase();
      const base = (file.relativePath.split('/').pop() ?? '').toLowerCase();

      // Package manager lockfile & manifest signals
      if (base === 'package-lock.json') registerPm('npm', 'npm', file.relativePath, 0.98);
      if (base === 'pnpm-lock.yaml') registerPm('pnpm', 'npm', file.relativePath, 0.98);
      if (base === 'yarn.lock') registerPm('yarn', 'npm', file.relativePath, 0.98);
      if (base === 'bun.lock' || base === 'bun.lockb') registerPm('bun', 'npm', file.relativePath, 0.98);
      if (base === 'poetry.lock') registerPm('poetry', 'PyPI', file.relativePath, 0.96);
      if (base === 'requirements.txt') registerPm('pip', 'PyPI', file.relativePath, 0.85);
      if (base === 'go.mod') registerPm('go', 'Go', file.relativePath, 0.98);
      if (base === 'cargo.toml' || base === 'cargo.lock') registerPm('cargo', 'crates.io', file.relativePath, 0.98);
      if (base === 'pom.xml') registerPm('maven', 'Maven', file.relativePath, 0.96);
      if (base === 'build.gradle' || base === 'build.gradle.kts') registerPm('gradle', 'Maven', file.relativePath, 0.96);
      if (base === 'composer.json' || base === 'composer.lock') registerPm('composer', 'Packagist', file.relativePath, 0.96);
      if (base === 'gemfile' || base === 'gemfile.lock') registerPm('bundler', 'RubyGems', file.relativePath, 0.96);
      if (base === 'pubspec.yaml' || base === 'pubspec.lock') registerPm('pub', 'Pub', file.relativePath, 0.96);
      if (base === 'package.swift') registerPm('swiftpm', 'SwiftPM', file.relativePath, 0.95);
      if (base.endsWith('.csproj')) registerPm('nuget', 'NuGet', file.relativePath, 0.92);

      // Config file match
      for (const rule of FRAMEWORK_RULES) {
        if (rule.configFiles?.includes(base)) {
          const set = configEvidence.get(rule.name) ?? new Set<string>();
          set.add(file.relativePath);
          configEvidence.set(rule.name, set);
        }
      }

      // Manifest parsing (data-only, never execute!)
      if (base === 'package.json') {
        const content = await workspace.readFileUtf8(file.relativePath);
        try {
          const parsed = JSON.parse(content) as Record<string, unknown>;
          const deps =
            parsed.dependencies && typeof parsed.dependencies === 'object'
              ? Object.keys(parsed.dependencies as Record<string, unknown>)
              : [];
          const devDeps =
            parsed.devDependencies && typeof parsed.devDependencies === 'object'
              ? Object.keys(parsed.devDependencies as Record<string, unknown>)
              : [];
          const peerDeps =
            parsed.peerDependencies && typeof parsed.peerDependencies === 'object'
              ? Object.keys(parsed.peerDependencies as Record<string, unknown>)
              : [];

          for (const pkg of [...deps, ...devDeps, ...peerDeps]) {
            const set = npmDepsFound.get(pkg) ?? new Set<string>();
            set.add(file.relativePath);
            npmDepsFound.set(pkg, set);
          }

          if (!pmMap.has('npm') && !pmMap.has('pnpm') && !pmMap.has('yarn') && !pmMap.has('bun')) {
            registerPm('npm', 'npm', file.relativePath, 0.72);
          }

          manifests.push({
            relativePath: file.relativePath,
            format: 'json',
            ecosystem: 'npm',
            packageManager: typeof parsed.packageManager === 'string' ? parsed.packageManager.split('@')[0] : 'npm',
            dependencyCount: deps.length,
            devDependencyCount: devDeps.length,
            parseStatus: 'parsed',
          });
        } catch {
          warnings.push({
            component: 'C04_FRAMEWORK_DETECTION',
            code: 'MANIFEST_PARSE_WARNING',
            message: 'Malformed package.json could not be parsed safely.',
            relativePath: file.relativePath,
          });
          manifests.push({
            relativePath: file.relativePath,
            format: 'json',
            ecosystem: 'npm',
            packageManager: null,
            dependencyCount: 0,
            devDependencyCount: 0,
            parseStatus: 'failed',
            parseNote: 'Invalid JSON syntax.',
          });
        }
      } else if (base === 'requirements.txt') {
        const content = await workspace.readFileUtf8(file.relativePath);
        const pkgs = parseRequirementsTxt(content);
        for (const pkg of pkgs) {
          const set = pythonDepsFound.get(pkg) ?? new Set<string>();
          set.add(file.relativePath);
          pythonDepsFound.set(pkg, set);
        }
        manifests.push({
          relativePath: file.relativePath,
          format: 'requirements',
          ecosystem: 'PyPI',
          packageManager: 'pip',
          dependencyCount: pkgs.length,
          devDependencyCount: 0,
          parseStatus: 'parsed',
        });
      } else if (base === 'pyproject.toml') {
        const content = await workspace.readFileUtf8(file.relativePath);
        const pkgs = parsePyprojectTomlPackages(content);
        for (const pkg of pkgs) {
          const set = pythonDepsFound.get(pkg) ?? new Set<string>();
          set.add(file.relativePath);
          pythonDepsFound.set(pkg, set);
        }
        if (/\[tool\.poetry\]/.test(content)) {
          registerPm('poetry', 'PyPI', file.relativePath, 0.92);
        } else {
          registerPm('pip', 'PyPI', file.relativePath, 0.8);
        }
        manifests.push({
          relativePath: file.relativePath,
          format: 'toml',
          ecosystem: 'PyPI',
          packageManager: /\[tool\.poetry\]/.test(content) ? 'poetry' : 'pip',
          dependencyCount: pkgs.length,
          devDependencyCount: 0,
          parseStatus: 'partial',
        });
      } else if (base === 'pubspec.yaml') {
        const content = await workspace.readFileUtf8(file.relativePath);
        try {
          const parsed = yaml.parse(content, { maxAliasCount: 25 }) as Record<string, unknown> | null;
          const deps =
            parsed?.dependencies && typeof parsed.dependencies === 'object'
              ? Object.keys(parsed.dependencies as Record<string, unknown>)
              : [];
          const devDeps =
            parsed?.dev_dependencies && typeof parsed.dev_dependencies === 'object'
              ? Object.keys(parsed.dev_dependencies as Record<string, unknown>)
              : [];
          for (const pkg of [...deps, ...devDeps]) {
            const set = dartDepsFound.get(pkg) ?? new Set<string>();
            set.add(file.relativePath);
            dartDepsFound.set(pkg, set);
          }
          manifests.push({
            relativePath: file.relativePath,
            format: 'yaml',
            ecosystem: 'Pub',
            packageManager: 'pub',
            dependencyCount: deps.length,
            devDependencyCount: devDeps.length,
            parseStatus: 'parsed',
          });
        } catch {
          warnings.push({
            component: 'C04_FRAMEWORK_DETECTION',
            code: 'MANIFEST_PARSE_WARNING',
            message: 'Malformed or alias-exceeding pubspec.yaml skipped safely.',
            relativePath: file.relativePath,
          });
          manifests.push({
            relativePath: file.relativePath,
            format: 'yaml',
            ecosystem: 'Pub',
            packageManager: 'pub',
            dependencyCount: 0,
            devDependencyCount: 0,
            parseStatus: 'failed',
            parseNote: 'YAML parse or alias limit error.',
          });
        }
      } else if (base === 'composer.json') {
        const content = await workspace.readFileUtf8(file.relativePath);
        try {
          const parsed = JSON.parse(content) as Record<string, unknown>;
          const reqs =
            parsed.require && typeof parsed.require === 'object'
              ? Object.keys(parsed.require as Record<string, unknown>)
              : [];
          for (const pkg of reqs) {
            const set = phpDepsFound.get(pkg) ?? new Set<string>();
            set.add(file.relativePath);
            phpDepsFound.set(pkg, set);
          }
          manifests.push({
            relativePath: file.relativePath,
            format: 'json',
            ecosystem: 'Packagist',
            packageManager: 'composer',
            dependencyCount: reqs.length,
            devDependencyCount: 0,
            parseStatus: 'parsed',
          });
        } catch {
          manifests.push({
            relativePath: file.relativePath,
            format: 'json',
            ecosystem: 'Packagist',
            packageManager: 'composer',
            dependencyCount: 0,
            devDependencyCount: 0,
            parseStatus: 'failed',
          });
        }
      } else if (base === 'gemfile') {
        const content = await workspace.readFileUtf8(file.relativePath);
        const gems = Array.from(content.matchAll(/gem\s+['"]([a-zA-Z0-9_-]+)['"]/g)).map((m) => m[1]);
        for (const g of gems) {
          const set = rubyGemsFound.get(g) ?? new Set<string>();
          set.add(file.relativePath);
          rubyGemsFound.set(g, set);
        }
        manifests.push({
          relativePath: file.relativePath,
          format: 'ruby',
          ecosystem: 'RubyGems',
          packageManager: 'bundler',
          dependencyCount: gems.length,
          devDependencyCount: 0,
          parseStatus: 'parsed',
        });
      } else if (base === 'pom.xml' || base === 'build.gradle' || base === 'build.gradle.kts') {
        const content = await workspace.readFileUtf8(file.relativePath);
        for (const marker of ['org.springframework.boot', 'spring-boot-starter', 'com.android.application', 'androidx.appcompat']) {
          if (content.includes(marker)) {
            const set = javaMarkersFound.get(marker) ?? new Set<string>();
            set.add(file.relativePath);
            javaMarkersFound.set(marker, set);
          }
        }
        manifests.push({
          relativePath: file.relativePath,
          format: base.endsWith('.xml') ? 'xml' : 'gradle',
          ecosystem: 'Maven',
          packageManager: base === 'pom.xml' ? 'maven' : 'gradle',
          dependencyCount: 0,
          devDependencyCount: 0,
          parseStatus: 'partial',
        });
      } else if (base.endsWith('.csproj')) {
        const content = await workspace.readFileUtf8(file.relativePath);
        for (const marker of ['Microsoft.NET.Sdk.Web', 'Microsoft.AspNetCore']) {
          if (content.includes(marker)) {
            const set = dotnetMarkersFound.get(marker) ?? new Set<string>();
            set.add(file.relativePath);
            dotnetMarkersFound.set(marker, set);
          }
        }
        manifests.push({
          relativePath: file.relativePath,
          format: 'xml',
          ecosystem: 'NuGet',
          packageManager: 'nuget',
          dependencyCount: 0,
          devDependencyCount: 0,
          parseStatus: 'partial',
        });
      } else if (base === 'go.mod' || base === 'cargo.toml' || base === 'package.swift') {
        const eco = base === 'go.mod' ? 'Go' : base === 'cargo.toml' ? 'crates.io' : 'SwiftPM';
        const pm = base === 'go.mod' ? 'go' : base === 'cargo.toml' ? 'cargo' : 'swiftpm';
        manifests.push({
          relativePath: file.relativePath,
          format: base === 'cargo.toml' ? 'toml' : 'text',
          ecosystem: eco,
          packageManager: pm,
          dependencyCount: 0,
          devDependencyCount: 0,
          parseStatus: 'partial',
        });
      }

      // Check source file imports ONLY on actual source files (not docs/text!)
      if (file.fileType === 'source' && !lowerPath.endsWith('.md')) {
        const sample = (await workspace.readFileHeader(file.relativePath, 16_384)).toString('utf8');
        for (const rule of FRAMEWORK_RULES) {
          if (!rule.importPatterns) continue;
          if (rule.importPatterns.some((re) => re.test(sample))) {
            const set = importEvidence.get(rule.name) ?? new Set<string>();
            if (set.size < 10) set.add(file.relativePath);
            importEvidence.set(rule.name, set);
          }
        }
      }
    }

    const frameworks: FrameworkDetection[] = [];

    for (const rule of FRAMEWORK_RULES) {
      const manifestHits = new Set<string>();
      for (const pkg of rule.npmPackages ?? []) {
        npmDepsFound.get(pkg)?.forEach((f) => manifestHits.add(f));
      }
      for (const pkg of rule.pythonPackages ?? []) {
        pythonDepsFound.get(pkg)?.forEach((f) => manifestHits.add(f));
      }
      for (const m of rule.javaMarkers ?? []) {
        javaMarkersFound.get(m)?.forEach((f) => manifestHits.add(f));
      }
      for (const pkg of rule.phpPackages ?? []) {
        phpDepsFound.get(pkg)?.forEach((f) => manifestHits.add(f));
      }
      for (const g of rule.rubyGems ?? []) {
        rubyGemsFound.get(g)?.forEach((f) => manifestHits.add(f));
      }
      for (const m of rule.dotnetMarkers ?? []) {
        dotnetMarkersFound.get(m)?.forEach((f) => manifestHits.add(f));
      }
      for (const pkg of rule.dartPackages ?? []) {
        dartDepsFound.get(pkg)?.forEach((f) => manifestHits.add(f));
      }

      const cfgHits = configEvidence.get(rule.name) ?? new Set<string>();
      const impHits = importEvidence.get(rule.name) ?? new Set<string>();

      const signalCount =
        (manifestHits.size > 0 ? 1 : 0) +
        (cfgHits.size > 0 ? 1 : 0) +
        (impHits.size > 0 ? 1 : 0);

      if (signalCount === 0) continue;

      let method: FrameworkDetection['detectionMethod'];
      let confidence: number;
      if (signalCount >= 2) {
        method = 'combined';
        confidence = Math.min(0.99, 0.85 + (signalCount === 3 ? 0.13 : 0.08));
      } else if (manifestHits.size > 0) {
        method = 'manifest';
        confidence = 0.84;
      } else if (cfgHits.size > 0) {
        method = 'config';
        confidence = 0.78;
      } else {
        method = 'source_import';
        confidence = 0.72;
      }

      const evidenceFiles = Array.from(new Set([...manifestHits, ...cfgHits, ...impHits])).slice(0, 15);
      frameworks.push({
        name: rule.name,
        category: rule.category,
        confidence: Number(confidence.toFixed(2)),
        evidenceFiles,
        detectionMethod: method,
      });
    }

    frameworks.sort((a, b) => b.confidence - a.confidence || a.name.localeCompare(b.name));

    const packageManagers: PackageManagerDetection[] = Array.from(pmMap.entries()).map(
      ([name, info]) => ({
        name,
        ecosystem: info.ecosystem,
        evidenceFiles: Array.from(info.evidence),
        confidence: info.confidence,
      })
    );

    const detections: FrameworkDetections = {
      frameworks,
      packageManagers,
    };

    const confidenceScore =
      frameworks.length > 0
        ? Number(
            (frameworks.reduce((s, f) => s + f.confidence, 0) / frameworks.length).toFixed(2)
          )
        : manifests.length > 0
          ? 0.75
          : 0.45;

    return {
      detections,
      manifests,
      confidenceScore,
      warnings,
    };
  }
}
