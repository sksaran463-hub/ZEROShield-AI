import crypto from 'crypto';
import type {
  FileInventorySummary,
  FileTypeCategory,
} from '../../../../shared/contracts/intelligence.ts';
import type { EngineWarning } from '../../contracts/index.ts';
import {
  DEFAULT_ENGINE01_LIMITS,
  type ConfinedFileRecord,
  type Engine01Limits,
  type ExtractedWorkspaceHandle,
  type FileInventoryResult,
} from '../contracts.ts';
import { Engine01TimeoutError } from '../errors.ts';

const IGNORED_DIRECTORIES = new Set([
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  'vendor',
  '.git',
  '.cache',
  'out',
  '.turbo',
  '.pytest_cache',
  '.mypy_cache',
  'Pods',
]);

const MANIFEST_FILENAMES = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'requirements.txt',
  'pyproject.toml',
  'poetry.lock',
  'pipfile',
  'pipfile.lock',
  'go.mod',
  'go.sum',
  'cargo.toml',
  'cargo.lock',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'settings.gradle',
  'settings.gradle.kts',
  'composer.json',
  'composer.lock',
  'gemfile',
  'gemfile.lock',
  'pubspec.yaml',
  'pubspec.lock',
  'package.swift',
  'podfile',
  'podfile.lock',
  'packages.config',
]);

const CONFIG_FILENAMES = new Set([
  'tsconfig.json',
  'jsconfig.json',
  'vite.config.ts',
  'vite.config.js',
  'vite.config.mjs',
  'next.config.js',
  'next.config.mjs',
  'next.config.ts',
  'nuxt.config.ts',
  'nuxt.config.js',
  'svelte.config.js',
  'angular.json',
  'nest-cli.json',
  'drizzle.config.ts',
  'prisma.config.ts',
  'docker-compose.yml',
  'docker-compose.yaml',
  'dockerfile',
  'makefile',
  'nginx.conf',
  'tailwind.config.js',
  'tailwind.config.ts',
  'postcss.config.js',
  'eslint.config.js',
  'eslint.config.mjs',
  '.eslintrc.json',
  '.eslintrc.js',
  'vitest.config.ts',
  'jest.config.js',
  'jest.config.ts',
  'pytest.ini',
  'tsconfig.base.json',
  'androidmanifest.xml',
  'info.plist',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.pdf', '.zip', '.gz', '.tar', '.rar', '.7z',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.pyc', '.class', '.jar',
  '.mp3', '.mp4', '.wav', '.mov', '.avi', '.sqlite', '.db',
]);

const DOC_EXTENSIONS = new Set(['.md', '.mdx', '.txt', '.rst', '.adoc', '.license']);
const ASSET_EXTENSIONS = new Set(['.svg', '.csv', '.tsv']);
const CONFIG_EXTENSIONS = new Set(['.json', '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg', '.xml', '.plist']);

export function isLikelyBinaryBuffer(buf: Buffer): boolean {
  if (buf.length === 0) return false;
  // Known binary magic bytes: ELF, PE/MZ, PNG, JPEG, GIF, PDF, WASM, ZIP, GZIP
  if (buf.length >= 4) {
    if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return true; // ELF
    if (buf[0] === 0x4d && buf[1] === 0x5a) return true; // PE MZ
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return true; // PNG
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return true; // JPEG
    if (buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) return true; // PDF
    if (buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d) return true; // WASM
  }

  let controlOrNullCount = 0;
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (b === 0x00) {
      return true;
    }
    if (b < 0x09 || (b > 0x0d && b < 0x20)) {
      controlOrNullCount += 1;
    }
  }
  return controlOrNullCount / buf.length > 0.1;
}

export function getExtension(relativePath: string): string {
  const base = relativePath.split('/').pop() ?? '';
  const idx = base.lastIndexOf('.');
  if (idx <= 0) return '';
  return base.slice(idx).toLowerCase();
}

function classifyFile(params: {
  relativePath: string;
  extension: string;
  isBinary: boolean;
  isManifest: boolean;
  isConfig: boolean;
}): FileTypeCategory {
  if (params.isBinary) {
    if (BINARY_EXTENSIONS.has(params.extension)) {
      const media = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.woff', '.woff2', '.ttf', '.mp3', '.mp4']);
      return media.has(params.extension) ? 'asset' : 'binary';
    }
    return 'binary';
  }
  if (params.isManifest) return 'manifest';
  if (params.isConfig || CONFIG_EXTENSIONS.has(params.extension)) return 'config';
  if (
    /(^|\/)(tests?|__tests__|spec|specs)\//i.test(params.relativePath) ||
    /\.(test|spec)\.[a-z0-9]+$/i.test(params.relativePath) ||
    /_test\.(go|py|rs)$/i.test(params.relativePath)
  ) {
    return 'test';
  }
  if (DOC_EXTENSIONS.has(params.extension)) return 'documentation';
  if (ASSET_EXTENSIONS.has(params.extension)) return 'asset';
  return 'source';
}

export class FileInventoryService {
  constructor(private readonly limits: Engine01Limits = DEFAULT_ENGINE01_LIMITS) {}

  async buildInventory(
    workspace: ExtractedWorkspaceHandle,
    signal?: AbortSignal
  ): Promise<FileInventoryResult> {
    const allPaths = workspace.listRelativePaths().sort();
    const exclusionCountsByDirectory: Record<string, number> = {};
    const exclusionCountsByReason: Record<string, number> = {};
    const byFileType: Record<string, number> = {};
    const analyzedFiles: ConfinedFileRecord[] = [];
    const excludedFiles: Array<{ relativePath: string; reason: string }> = [];
    const warnings: EngineWarning[] = [];

    const configFiles: string[] = [];
    const manifestFiles: string[] = [];
    const emptyFiles: string[] = [];
    const hiddenFiles: string[] = [];

    let totalAnalyzedBytes = 0;
    let totalLinesOfCode = 0;
    let emptyFilesCount = 0;
    let binaryFilesCount = 0;
    let hiddenFilesCount = 0;
    let configFilesCount = 0;
    let manifestFilesCount = 0;

    for (const relativePath of allPaths) {
      if (signal?.aborted) {
        throw new Engine01TimeoutError('File inventory aborted due to timeout or cancellation.');
      }

      const segments = relativePath.split('/');
      const ignoredDir = segments.find((seg) => IGNORED_DIRECTORIES.has(seg));
      if (ignoredDir) {
        exclusionCountsByDirectory[ignoredDir] = (exclusionCountsByDirectory[ignoredDir] ?? 0) + 1;
        exclusionCountsByReason['ignored_directory'] =
          (exclusionCountsByReason['ignored_directory'] ?? 0) + 1;
        excludedFiles.push({ relativePath, reason: `ignored_directory:${ignoredDir}` });
        continue;
      }

      const basename = segments[segments.length - 1] ?? relativePath;
      const lowerBasename = basename.toLowerCase();
      const extension = getExtension(relativePath);
      const isHidden = segments.some((seg) => seg.startsWith('.'));
      const isManifest =
        MANIFEST_FILENAMES.has(lowerBasename) || lowerBasename.endsWith('.csproj');
      const isConfig =
        CONFIG_FILENAMES.has(lowerBasename) ||
        lowerBasename.startsWith('.env') ||
        relativePath.startsWith('.github/workflows/') ||
        extension === '.tf' ||
        extension === '.tfvars' ||
        CONFIG_EXTENSIONS.has(extension);

      const headerBuf = await workspace.readFileHeader(relativePath, 8192);
      const isBinary =
        BINARY_EXTENSIONS.has(extension) || isLikelyBinaryBuffer(headerBuf);

      if (isBinary) {
        binaryFilesCount += 1;
        const fileType = classifyFile({
          relativePath,
          extension,
          isBinary: true,
          isManifest: false,
          isConfig: false,
        });
        byFileType[fileType] = (byFileType[fileType] ?? 0) + 1;
        exclusionCountsByReason['binary_file'] = (exclusionCountsByReason['binary_file'] ?? 0) + 1;
        excludedFiles.push({ relativePath, reason: 'binary_file' });
        if (isHidden) {
          hiddenFilesCount += 1;
          if (hiddenFiles.length < 100) hiddenFiles.push(relativePath);
        }
        continue;
      }

      let utf8Content: string;
      try {
        utf8Content = await workspace.readFileUtf8(
          relativePath,
          this.limits.maxAnalyzedTextFileBytes
        );
      } catch {
        exclusionCountsByReason['file_too_large'] =
          (exclusionCountsByReason['file_too_large'] ?? 0) + 1;
        excludedFiles.push({ relativePath, reason: 'file_too_large' });
        warnings.push({
          component: 'C02_FILE_INVENTORY',
          code: 'FILE_TOO_LARGE_SKIPPED',
          message: 'Skipped oversized text file exceeding 2 MB analysis limit.',
          relativePath,
        });
        continue;
      }

      const sizeBytes = Buffer.byteLength(utf8Content, 'utf8');
      const isEmpty = sizeBytes === 0;
      const lines = isEmpty ? [] : utf8Content.split(/\r?\n/);
      const maxLineLen = lines.reduce((m, l) => (l.length > m ? l.length : m), 0);

      if (maxLineLen > this.limits.maxTextLineLength) {
        exclusionCountsByReason['minified_or_long_line'] =
          (exclusionCountsByReason['minified_or_long_line'] ?? 0) + 1;
        excludedFiles.push({ relativePath, reason: 'minified_or_long_line' });
        warnings.push({
          component: 'C02_FILE_INVENTORY',
          code: 'MINIFIED_FILE_EXCLUDED',
          message: 'Excluded minified or single-long-line file from deep parsing.',
          relativePath,
        });
        continue;
      }

      const lineCount = lines.length;
      const sha256 = crypto.createHash('sha256').update(utf8Content).digest('hex');
      const fileType = classifyFile({
        relativePath,
        extension,
        isBinary: false,
        isManifest,
        isConfig,
      });

      totalAnalyzedBytes += sizeBytes;
      totalLinesOfCode += lineCount;
      byFileType[fileType] = (byFileType[fileType] ?? 0) + 1;

      if (isEmpty) {
        emptyFilesCount += 1;
        if (emptyFiles.length < 100) emptyFiles.push(relativePath);
      }
      if (isHidden) {
        hiddenFilesCount += 1;
        if (hiddenFiles.length < 100) hiddenFiles.push(relativePath);
      }
      if (isManifest) {
        manifestFilesCount += 1;
        manifestFiles.push(relativePath);
      }
      if (isConfig) {
        configFilesCount += 1;
        if (configFiles.length < 200) configFiles.push(relativePath);
      }

      analyzedFiles.push({
        relativePath,
        extension,
        fileType,
        sizeBytes,
        lineCount,
        isEmpty,
        isBinary: false,
        isHidden,
        isConfig,
        isManifest,
        sha256,
        excludedFromDeepAnalysis: false,
      });
    }

    const summary: FileInventorySummary = {
      totalFilesScanned: allPaths.length,
      analyzedFilesCount: analyzedFiles.length,
      excludedFilesCount: excludedFiles.length,
      totalAnalyzedBytes,
      totalLinesOfCode,
      emptyFilesCount,
      binaryFilesCount,
      hiddenFilesCount,
      configFilesCount,
      manifestFilesCount,
      byFileType,
      exclusionCountsByDirectory,
      exclusionCountsByReason,
      configFiles,
      manifestFiles,
      emptyFiles,
      hiddenFiles,
    };

    return {
      summary,
      analyzedFiles,
      excludedFiles,
      warnings,
    };
  }
}
