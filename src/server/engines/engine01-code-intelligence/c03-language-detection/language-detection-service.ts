import type {
  LanguageDistribution,
  LanguageStat,
} from '../../../../shared/contracts/intelligence.ts';
import type { EngineWarning } from '../../contracts/index.ts';
import type {
  ConfinedFileRecord,
  DetectedFileLanguage,
  ExtractedWorkspaceHandle,
  LanguageDetectionResult,
} from '../contracts.ts';
import { Engine01TimeoutError } from '../errors.ts';

const EXTENSION_LANGUAGE_MAP: Record<string, string> = {
  '.py': 'Python',
  '.pyw': 'Python',
  '.js': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.jsx': 'JavaScript',
  '.ts': 'TypeScript',
  '.mts': 'TypeScript',
  '.cts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.java': 'Java',
  '.c': 'C',
  '.cpp': 'C++',
  '.cc': 'C++',
  '.cxx': 'C++',
  '.hpp': 'C++',
  '.hxx': 'C++',
  '.cs': 'C#',
  '.go': 'Go',
  '.rs': 'Rust',
  '.php': 'PHP',
  '.phtml': 'PHP',
  '.rb': 'Ruby',
  '.rake': 'Ruby',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.swift': 'Swift',
  '.dart': 'Dart',
  '.html': 'HTML',
  '.htm': 'HTML',
  '.css': 'CSS',
  '.scss': 'CSS',
  '.sass': 'CSS',
  '.less': 'CSS',
  '.sql': 'SQL',
  '.sh': 'Shell',
  '.bash': 'Shell',
  '.zsh': 'Shell',
};

const NON_SOURCE_CONFIG_EXTENSIONS = new Set([
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.ini',
  '.conf',
  '.cfg',
  '.xml',
  '.plist',
  '.md',
  '.mdx',
  '.txt',
  '.rst',
  '.svg',
  '.csv',
  '.tsv',
  '.lock',
]);

function detectByShebang(firstLine: string): { language: string; signal: string } | null {
  const trimmed = firstLine.trim();
  if (!trimmed.startsWith('#!')) return null;
  const lower = trimmed.toLowerCase();
  if (lower.includes('python')) return { language: 'Python', signal: 'shebang:python' };
  if (lower.includes('node') || lower.includes('deno') || lower.includes('bun')) {
    return { language: 'JavaScript', signal: 'shebang:node' };
  }
  if (/(bash|sh|zsh|ash|dash)\b/.test(lower)) {
    return { language: 'Shell', signal: 'shebang:shell' };
  }
  if (lower.includes('ruby')) return { language: 'Ruby', signal: 'shebang:ruby' };
  if (lower.includes('php')) return { language: 'PHP', signal: 'shebang:php' };
  return null;
}

function inspectSyntaxIndicators(language: string, sample: string): string[] {
  const signals: string[] = [];
  switch (language) {
    case 'TypeScript':
      if (/\b(interface|type)\s+[A-Z][A-Za-z0-9_]*/.test(sample) || /:\s*(string|number|boolean|unknown)\b/.test(sample)) {
        signals.push('syntax:ts_type_annotations');
      }
      if (/\b(import|export)\s+/.test(sample)) signals.push('syntax:esm_module');
      break;
    case 'JavaScript':
      if (/\b(import|export|require\s*\(|module\.exports)\b/.test(sample)) {
        signals.push('syntax:js_module');
      }
      break;
    case 'Python':
      if (/^\s*(def|class|async\s+def)\s+[A-Za-z_]/m.test(sample) || /^\s*(from\s+\S+\s+import|import\s+\S+)/m.test(sample)) {
        signals.push('syntax:python_defs');
      }
      break;
    case 'Go':
      if (/^\s*package\s+[a-z_][a-z0-9_]*/m.test(sample) || /\bfunc\s+/.test(sample)) {
        signals.push('syntax:go_package_func');
      }
      break;
    case 'Rust':
      if (/\b(fn\s+[a-z_]|pub\s+struct|impl\s+|use\s+[a-z_]+::)/.test(sample)) {
        signals.push('syntax:rust_items');
      }
      break;
    case 'Java':
      if (/\b(public\s+class|package\s+[a-z0-9_.]+;|import\s+java\.)/.test(sample)) {
        signals.push('syntax:java_class_pkg');
      }
      break;
    case 'C#':
      if (/\b(namespace\s+[A-Z]|using\s+System|public\s+class\s+)/.test(sample)) {
        signals.push('syntax:csharp_namespace');
      }
      break;
    case 'PHP':
      if (/<\?php\b/.test(sample)) {
        signals.push('syntax:php_open_tag');
      }
      break;
    case 'Ruby':
      if (/\b(class\s+[A-Z]|module\s+[A-Z]|def\s+[a-z_]|require\s+['"])/.test(sample)) {
        signals.push('syntax:ruby_def_module');
      }
      break;
    case 'Kotlin':
      if (/\b(fun\s+[a-z_]|val\s+|var\s+|package\s+[a-z0-9_.]+)\b/.test(sample)) {
        signals.push('syntax:kotlin_fun');
      }
      break;
    case 'Swift':
      if (/\b(import\s+(Foundation|SwiftUI|UIKit)|struct\s+|func\s+)\b/.test(sample)) {
        signals.push('syntax:swift_decl');
      }
      break;
    case 'Dart':
      if (/\b(import\s+['"]package:|void\s+main\s*\(|class\s+[A-Z]\w*\s+extends\s+(StatelessWidget|StatefulWidget))/.test(sample)) {
        signals.push('syntax:dart_flutter');
      }
      break;
    case 'SQL':
      if (/\b(SELECT|CREATE\s+TABLE|ALTER\s+TABLE|INSERT\s+INTO|UPDATE\s+\w+\s+SET)\b/i.test(sample)) {
        signals.push('syntax:sql_dml_ddl');
      }
      break;
    case 'HTML':
      if (/<!DOCTYPE\s+html|<html[\s>]|<div[\s>]/i.test(sample)) {
        signals.push('syntax:html_tags');
      }
      break;
    case 'CSS':
      if (/[.#@a-zA-Z_-][^{]*\{[^}]*:[^}]*\}/.test(sample)) {
        signals.push('syntax:css_rules');
      }
      break;
    case 'Shell':
      if (/\b(echo|export|set\s+-e|fi|done)\b/.test(sample)) {
        signals.push('syntax:shell_cmds');
      }
      break;
    default:
      break;
  }
  return signals;
}

function disambiguateHeaderFile(sample: string): {
  language: string;
  confidence: number;
  ambiguous: boolean;
  signals: string[];
  candidates?: string[];
} {
  const hasCpp =
    /\b(namespace\s+\w+|class\s+\w+|template\s*<|std::|public:|private:|protected:)\b/.test(sample);
  const hasC = /#include\s*<(stdio|stdlib|stdint|string)\.h>|\btypedef\s+struct\b/.test(sample);

  if (hasCpp && !hasC) {
    return {
      language: 'C++',
      confidence: 0.82,
      ambiguous: false,
      signals: ['extension:.h', 'syntax:cpp_header'],
    };
  }
  if (hasC && !hasCpp) {
    return {
      language: 'C',
      confidence: 0.76,
      ambiguous: false,
      signals: ['extension:.h', 'syntax:c_header'],
    };
  }
  return {
    language: 'C',
    confidence: 0.45,
    ambiguous: true,
    signals: ['extension:.h', 'ambiguous_c_or_cpp_header'],
    candidates: ['C', 'C++'],
  };
}

export class LanguageDetectionService {
  async detectLanguages(
    workspace: ExtractedWorkspaceHandle,
    analyzedFiles: ConfinedFileRecord[],
    signal?: AbortSignal
  ): Promise<LanguageDetectionResult> {
    const fileLanguages: Record<string, DetectedFileLanguage> = {};
    const warnings: EngineWarning[] = [];
    const ambiguousFiles: Array<{
      relativePath: string;
      candidateLanguages: string[];
      reason: string;
    }> = [];

    const allPathsSet = new Set(analyzedFiles.map((f) => f.relativePath.toLowerCase()));
    const hasTsManifest = allPathsSet.has('tsconfig.json') || allPathsSet.has('tsconfig.base.json');
    const hasNodeManifest = allPathsSet.has('package.json');
    const hasPyManifest =
      allPathsSet.has('pyproject.toml') || allPathsSet.has('requirements.txt');
    const hasGoManifest = allPathsSet.has('go.mod');
    const hasRustManifest = allPathsSet.has('cargo.toml');
    const hasDartManifest = allPathsSet.has('pubspec.yaml');

    const aggregates = new Map<
      string,
      {
        fileCount: number;
        lineCount: number;
        confidenceSum: number;
        methods: Set<DetectedFileLanguage['method']>;
        anyAmbiguous: boolean;
        evidence: Set<string>;
      }
    >();

    for (const file of analyzedFiles) {
      if (signal?.aborted) {
        throw new Engine01TimeoutError('Language detection aborted due to timeout.');
      }

      if (file.isEmpty) {
        continue;
      }

      const ext = file.extension;
      const base = (file.relativePath.split('/').pop() ?? '').toLowerCase();

      // Skip pure config/doc files unless they are SQL/HTML/CSS/Shell
      if (
        (file.isManifest || file.isConfig || NON_SOURCE_CONFIG_EXTENSIONS.has(ext)) &&
        !EXTENSION_LANGUAGE_MAP[ext]
      ) {
        continue;
      }

      const sampleBuf = await workspace.readFileHeader(file.relativePath, 8192);
      const sampleText = sampleBuf.toString('utf8');
      const firstLine = sampleText.split(/\r?\n/, 1)[0] ?? '';

      let detected: DetectedFileLanguage | null = null;

      if (ext === '.h') {
        const res = disambiguateHeaderFile(sampleText);
        detected = {
          language: res.language,
          confidence: res.confidence,
          method: res.ambiguous ? 'extension' : 'content_heuristic',
          ambiguous: res.ambiguous,
          signals: res.signals,
        };
        if (res.ambiguous && res.candidates) {
          ambiguousFiles.push({
            relativePath: file.relativePath,
            candidateLanguages: res.candidates,
            reason: 'C/C++ header lacks unambiguous C++ or C standard markers.',
          });
        }
      } else if (EXTENSION_LANGUAGE_MAP[ext]) {
        const lang = EXTENSION_LANGUAGE_MAP[ext];
        const signals = [`extension:${ext}`];
        const syntax = inspectSyntaxIndicators(lang, sampleText);
        signals.push(...syntax);

        if (lang === 'TypeScript' && hasTsManifest) signals.push('manifest:tsconfig.json');
        if (lang === 'JavaScript' && hasNodeManifest) signals.push('manifest:package.json');
        if (lang === 'Python' && hasPyManifest) signals.push('manifest:python');
        if (lang === 'Go' && hasGoManifest) signals.push('manifest:go.mod');
        if (lang === 'Rust' && hasRustManifest) signals.push('manifest:Cargo.toml');
        if (lang === 'Dart' && hasDartManifest) signals.push('manifest:pubspec.yaml');

        const shebang = detectByShebang(firstLine);
        if (shebang && shebang.language === lang) {
          signals.push(shebang.signal);
        }

        const hasMultipleSignals = signals.length >= 2;
        const confidence = Math.min(
          0.99,
          0.78 + (syntax.length > 0 ? 0.14 : 0) + (signals.length >= 3 ? 0.06 : 0)
        );
        detected = {
          language: lang,
          confidence: Number(confidence.toFixed(2)),
          method: hasMultipleSignals ? 'combined' : 'extension',
          ambiguous: false,
          signals,
        };
      } else if (ext === '' || base === 'dockerfile' || base === 'makefile') {
        const shebang = detectByShebang(firstLine);
        if (shebang) {
          const syntax = inspectSyntaxIndicators(shebang.language, sampleText);
          detected = {
            language: shebang.language,
            confidence: syntax.length > 0 ? 0.94 : 0.88,
            method: syntax.length > 0 ? 'combined' : 'shebang',
            ambiguous: false,
            signals: [shebang.signal, ...syntax],
          };
        }
      } else if (file.fileType === 'source') {
        ambiguousFiles.push({
          relativePath: file.relativePath,
          candidateLanguages: [],
          reason: `Unrecognized source extension (${ext || 'none'}) without unambiguous shebang.`,
        });
      }

      if (!detected) continue;

      fileLanguages[file.relativePath] = detected;
      const current = aggregates.get(detected.language) ?? {
        fileCount: 0,
        lineCount: 0,
        confidenceSum: 0,
        methods: new Set<DetectedFileLanguage['method']>(),
        anyAmbiguous: false,
        evidence: new Set<string>(),
      };

      current.fileCount += 1;
      current.lineCount += file.lineCount ?? 0;
      current.confidenceSum += detected.confidence;
      current.methods.add(detected.method);
      if (detected.ambiguous) current.anyAmbiguous = true;
      if (current.evidence.size < 5) {
        current.evidence.add(`${file.relativePath} (${detected.signals.slice(0, 2).join(', ')})`);
      }
      aggregates.set(detected.language, current);
    }

    const totalAnalyzedSourceFiles = Object.keys(fileLanguages).length;
    const languages: LanguageStat[] = Array.from(aggregates.entries())
      .map(([language, agg]) => {
        const method: LanguageStat['detectionMethod'] =
          agg.methods.size > 1 ? 'combined' : Array.from(agg.methods)[0] ?? 'extension';
        const pct =
          totalAnalyzedSourceFiles > 0
            ? Number(((agg.fileCount / totalAnalyzedSourceFiles) * 100).toFixed(2))
            : 0;
        return {
          language,
          fileCount: agg.fileCount,
          lineCount: agg.lineCount,
          percentageOfAnalyzedSourceFiles: pct,
          detectionMethod: method,
          confidence: Number((agg.confidenceSum / agg.fileCount).toFixed(2)),
          ambiguous: agg.anyAmbiguous,
          evidence: Array.from(agg.evidence),
        };
      })
      .sort((a, b) => b.fileCount - a.fileCount || b.lineCount - a.lineCount);

    const primaryLanguage = languages.length > 0 ? languages[0].language : null;
    const confidenceScore =
      languages.length > 0
        ? Number(
            (
              languages.reduce((sum, l) => sum + l.confidence * l.fileCount, 0) /
              Math.max(1, totalAnalyzedSourceFiles)
            ).toFixed(2)
          )
        : 0.3;

    if (ambiguousFiles.length > 0) {
      warnings.push({
        component: 'C03_LANGUAGE_DETECTION',
        code: 'AMBIGUOUS_LANGUAGE_FILES',
        message: `${ambiguousFiles.length} file(s) had ambiguous or unrecognized language signals.`,
      });
    }

    const distribution: LanguageDistribution = {
      totalAnalyzedSourceFiles,
      primaryLanguage,
      languages,
      ambiguousFiles: ambiguousFiles.slice(0, 50),
    };

    return {
      fileLanguages,
      distribution,
      confidenceScore,
      warnings,
    };
  }
}
