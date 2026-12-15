import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterAll, describe, expect, it } from 'vitest';
import { ConfinedWorkspaceExtractor } from '../../src/server/engines/engine01-code-intelligence/c01-project-ingestion/workspace-extractor.ts';
import { FileInventoryService } from '../../src/server/engines/engine01-code-intelligence/c02-file-inventory/file-inventory-service.ts';
import { LanguageDetectionService } from '../../src/server/engines/engine01-code-intelligence/c03-language-detection/language-detection-service.ts';
import { FrameworkDetectionService } from '../../src/server/engines/engine01-code-intelligence/c04-framework-detection/framework-detection-service.ts';
import { ProjectMapperService } from '../../src/server/engines/engine01-code-intelligence/c05-project-mapper/project-mapper-service.ts';
import { IntelligenceArtifactService } from '../../src/server/engines/engine01-code-intelligence/c06-intelligence-artifacts/intelligence-artifact-service.ts';
import { DEFAULT_ENGINE01_LIMITS } from '../../src/server/engines/engine01-code-intelligence/contracts.ts';
import { Engine01CodeIntelligence } from '../../src/server/engines/engine01-code-intelligence/engine.ts';
import { InMemorySnapshotStorage } from '../../src/server/engines/engine01-code-intelligence/snapshot-storage.ts';
import { CodeIntelligenceArtifactSchema } from '../../src/shared/contracts/intelligence.ts';
import { buildTarGzBuffer, buildZipBuffer } from '../helpers/archive-fixtures.ts';

describe('Engine 01 Components 02–06 Unit Suite', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'zs-e01-unit-'));

  afterAll(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('C02 builds accurate file inventory, detects binary/empty/hidden/config/manifest files, and records exclusions', async () => {
    const extractor = new ConfinedWorkspaceExtractor(tempRoot);
    const archive = await buildZipBuffer([
      { name: 'package.json', content: '{"name":"demo","dependencies":{"express":"^4.21.0"}}' },
      { name: '.env.example', content: 'PORT=3000\n' },
      { name: 'src/index.ts', content: 'export const x = 1;\n' },
      { name: 'src/empty.ts', content: '' },
      { name: 'src/minified.js', content: 'a'.repeat(6000) },
      { name: 'assets/logo.png', content: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
      { name: 'node_modules/pkg/index.js', content: 'module.exports = 1;' },
      { name: 'dist/bundle.js', content: 'console.log(1);' },
    ]);

    const handle = await extractor.extractForReadOnlyAnalysis({
      tenantHash: 'abcdef1234567890',
      analysisRunId: 'run-unit-c02',
      archiveBuffer: archive,
    });

    try {
      const inv = await new FileInventoryService().buildInventory(handle);
      expect(inv.summary.totalFilesScanned).toBe(8);
      expect(inv.summary.analyzedFilesCount).toBe(4);
      expect(inv.summary.excludedFilesCount).toBe(4);
      expect(inv.summary.emptyFilesCount).toBe(1);
      expect(inv.summary.binaryFilesCount).toBe(1);
      expect(inv.summary.hiddenFilesCount).toBe(1);
      expect(inv.summary.manifestFiles).toContain('package.json');
      expect(inv.summary.configFiles).toContain('.env.example');
      expect(inv.summary.exclusionCountsByDirectory).toEqual({
        dist: 1,
        node_modules: 1,
      });
      expect(inv.summary.exclusionCountsByReason.minified_or_long_line).toBe(1);
      expect(inv.summary.exclusionCountsByReason.binary_file).toBe(1);
    } finally {
      await handle.cleanup();
    }
    expect(fs.readdirSync(tempRoot)).toHaveLength(0);
  });

  it('C03 detects languages using multi-signal scoring, handles shebangs, and flags ambiguous headers', async () => {
    const extractor = new ConfinedWorkspaceExtractor(tempRoot);
    const archive = await buildZipBuffer([
      { name: 'tsconfig.json', content: '{}' },
      { name: 'src/server.ts', content: 'interface User { id: string }\nexport const ok: string = "hi";\n' },
      { name: 'scripts/run', content: '#!/usr/bin/env python3\ndef main():\n    pass\n' },
      { name: 'db/schema.sql', content: 'CREATE TABLE users (id UUID PRIMARY KEY);\nSELECT * FROM users;\n' },
      { name: 'include/ambig.h', content: '#define FOO 1\n' },
      { name: 'include/vec.h', content: '#pragma once\nnamespace geo { class Vec {}; }\n' },
    ]);

    const handle = await extractor.extractForReadOnlyAnalysis({
      tenantHash: 'abcdef1234567890',
      analysisRunId: 'run-unit-c03',
      archiveBuffer: archive,
    });

    try {
      const inv = await new FileInventoryService().buildInventory(handle);
      const langRes = await new LanguageDetectionService().detectLanguages(handle, inv.analyzedFiles);

      expect(langRes.distribution.primaryLanguage).toBe('Python');
      expect(langRes.fileLanguages['src/server.ts'].language).toBe('TypeScript');
      expect(langRes.fileLanguages['src/server.ts'].method).toBe('combined');
      expect(langRes.fileLanguages['scripts/run'].language).toBe('Python');
      expect(langRes.fileLanguages['db/schema.sql'].language).toBe('SQL');
      expect(langRes.fileLanguages['include/vec.h'].language).toBe('C++');
      expect(langRes.fileLanguages['include/ambig.h'].ambiguous).toBe(true);
      expect(langRes.distribution.ambiguousFiles.some((a) => a.relativePath === 'include/ambig.h')).toBe(
        true
      );
    } finally {
      await handle.cleanup();
    }
  });

  it('C04 detects frameworks strictly from manifests/config/imports and ignores filename-only lookalikes or YAML alias bombs', async () => {
    const extractor = new ConfinedWorkspaceExtractor(tempRoot);
    const billionLaughs = [
      'name: evil',
      'a: &a ["lol","lol"]',
      ...Array.from({ length: 30 }, (_, i) => `k${i}: *a`),
    ].join('\n');

    const archive = await buildZipBuffer([
      {
        name: 'package.json',
        content: JSON.stringify({
          name: 'web-api',
          dependencies: { react: '^19.0.0', express: '^4.21.0' },
          devDependencies: { vite: '^8.0.0' },
        }),
      },
      { name: 'vite.config.ts', content: 'export default {};' },
      { name: 'src/routes/users.ts', content: "import express from 'express';\nconst r = express.Router();\n" },
      { name: 'docs/django-flask-spring-boot-notes.txt', content: 'react nextjs django flask angular' },
      { name: 'mobile/pubspec.yaml', content: billionLaughs },
      { name: 'backend/requirements.txt', content: 'fastapi==0.115.0\nuvicorn==0.32.0\n' },
    ]);

    const handle = await extractor.extractForReadOnlyAnalysis({
      tenantHash: 'abcdef1234567890',
      analysisRunId: 'run-unit-c04',
      archiveBuffer: archive,
    });

    try {
      const inv = await new FileInventoryService().buildInventory(handle);
      const fwRes = await new FrameworkDetectionService().detectFrameworks(handle, inv.analyzedFiles);
      const names = fwRes.detections.frameworks.map((f) => f.name);

      expect(names).toContain('React');
      expect(names).toContain('Express');
      expect(names).toContain('Vite');
      expect(names).toContain('FastAPI');
      // Must NOT falsely detect Django, Flask, Angular, or Spring Boot from docs/*.txt
      expect(names).not.toContain('Django');
      expect(names).not.toContain('Flask');
      expect(names).not.toContain('Angular');
      expect(names).not.toContain('Spring Boot');
      // Billion-laughs YAML must fail safely with warning
      expect(fwRes.warnings.some((w) => w.relativePath === 'mobile/pubspec.yaml')).toBe(true);
    } finally {
      await handle.cleanup();
    }
  });

  it('C05 & E01 map project passively without ever executing customer code and recover gracefully on syntax errors', async () => {
    const storage = new InMemorySnapshotStorage();
    const extractor = new ConfinedWorkspaceExtractor(tempRoot);
    const engine = new Engine01CodeIntelligence(
      storage,
      extractor,
      new FileInventoryService(),
      new LanguageDetectionService(),
      new FrameworkDetectionService(),
      new ProjectMapperService(),
      new IntelligenceArtifactService(),
      DEFAULT_ENGINE01_LIMITS
    );

    const trapMarker = path.join(tempRoot, 'should-never-exist.txt');
    const archive = await buildTarGzBuffer([
      {
        name: 'package.json',
        content: JSON.stringify({
          name: 'app',
          main: 'src/server.ts',
          dependencies: { express: '^4.21.0', react: '^19.0.0' },
        }),
      },
      {
        name: 'src/server.ts',
        // Contains fatal runtime trap that would create a file or exit if ever imported/executed!
        content: `
          import fs from 'fs';
          import express from 'express';
          import { a } from './cycleA';
          fs.writeFileSync(${JSON.stringify(trapMarker)}, 'EXECUTED');
          process.exit(99);
          const app = express();
          app.listen(3000);
        `,
      },
      { name: 'src/cycleA.ts', content: "import { b } from './cycleB';\nexport const a = b;\n" },
      { name: 'src/cycleB.ts', content: "import { a } from './cycleA';\nexport const b = a;\n" },
      { name: 'src/broken.ts', content: 'export function broken( { if (true { return ;;;' },
      { name: 'src/components/App.tsx', content: 'export function App() { return <div />; }\n' },
    ]);

    const key = await storage.putArchive({
      tenantHash: 'abcdef1234567890',
      snapshotId: '11111111-1111-4111-8111-111111111111',
      format: 'tar.gz',
      buffer: archive,
    });

    const result = await engine.execute(
      {
        tenantId: '22222222-2222-4222-8222-222222222222',
        projectId: '33333333-3333-4333-8333-333333333333',
        snapshotId: '11111111-1111-4111-8111-111111111111',
        analysisRunId: 'run-unit-e01',
        correlationId: 'corr-1',
        signal: new AbortController().signal,
        budgetRemainingMs: 30_000,
      },
      {
        projectName: 'trap-test',
        archiveFormat: 'tar.gz',
        archiveSha256: 'a'.repeat(64),
        storageObjectKey: key,
      }
    );

    // Proof customer code was never executed or imported
    expect(fs.existsSync(trapMarker)).toBe(false);
    // Ephemeral extraction directory was cleaned up
    expect(fs.readdirSync(tempRoot)).toHaveLength(0);

    expect(result.status).toBe('partial'); // because src/broken.ts had syntax errors
    expect(result.data.dependencyGraph.circularDependencies.length).toBeGreaterThanOrEqual(1);
    expect(result.data.entryPoints.some((e) => e.relativePath === 'src/server.ts')).toBe(true);
    expect(result.data.architectureClassification.primaryStyle).toBe('fullstack_web');
    expect(
      result.data.limitationsAndExclusions.parsingLimitations.some(
        (p) => p.relativePath === 'src/broken.ts'
      )
    ).toBe(true);

    // Validate complete artifact shape against shared Zod contract
    const validated = CodeIntelligenceArtifactSchema.parse({
      id: '44444444-4444-4444-8444-444444444444',
      projectId: '33333333-3333-4333-8333-333333333333',
      snapshotId: '11111111-1111-4111-8111-111111111111',
      analysisRunId: '55555555-5555-4555-8555-555555555555',
      workspaceRef: 'ws_abcdef1234567890',
      ...result.data,
      createdAt: new Date().toISOString(),
    });
    expect(validated.projectOverview.detectedFrameworks).toContain('Express');
  });
});
