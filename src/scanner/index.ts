import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import type {
  RuleId,
  ScanFileInput,
  ScanFinding,
  ScanOptions,
  ScanProjectOptions,
  ScanReport,
  ScanSummary,
  Severity,
} from '../types.js';
import {
  buildLineIndex,
  detectModuleDirective,
  extractImports,
  extractJsxPropExpressions,
  extractReturnStatements,
  extractServerActions,
  extractSuppressionDirectives,
  getLineAndColumn,
  getLineSnippet,
  stripCommentsPreservingLines,
  type LineIndex,
} from './parser.js';
import { ALL_RULE_IDS, RSC_RULES } from './rules.js';
export {
  formatScanReportSarif,
  type SarifLevel,
  type SarifLocation,
  type SarifLog,
  type SarifMessage,
  type SarifPhysicalLocation,
  type SarifResult,
  type SarifRule,
  type SarifRun,
} from './sarif.js';

const DEFAULT_IGNORE_DIRS = new Set([
  'node_modules',
  '.next',
  'dist',
  'build',
  '.git',
  'coverage',
  '.turbo',
  '.vercel',
  '.output',
]);

const DEFAULT_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mts',
  '.cts',
  '.mjs',
  '.cjs',
]);

const SERVER_ONLY_PACKAGES = new Set([
  'server-only',
  'fs',
  'fs/promises',
  'node:fs',
  'node:fs/promises',
  'crypto',
  'node:crypto',
  'child_process',
  'node:child_process',
  'pg',
  'pg-pool',
  'mysql2',
  'prisma',
  '@prisma/client',
  'drizzle-orm',
]);

const SECRET_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'AWS Access Key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    label: 'OpenAI API key',
    regex: /\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    label: 'Stripe secret/restricted key',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g,
  },
  {
    label: 'GitHub token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  },
  {
    label: 'Bearer token literal',
    regex: /(['"`])Bearer\s+[A-Za-z0-9\-._~+/]{12,}=*\1/g,
  },
  {
    label: 'PEM private key header',
    regex: /-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE KEY-----/g,
  },
];

function isServerOnlySpecifier(specifier: string): boolean {
  if (SERVER_ONLY_PACKAGES.has(specifier)) {
    return true;
  }
  for (const pkg of SERVER_ONLY_PACKAGES) {
    if (specifier.startsWith(`${pkg}/`)) {
      return true;
    }
  }
  return false;
}

function redactSecret(raw: string): string {
  if (raw.length <= 10) {
    return '***REDACTED***';
  }
  return `${raw.slice(0, 6)}...***`;
}

function createFinding(
  ruleId: RuleId,
  file: string,
  lineIndex: LineIndex,
  offset: number,
  message: string,
  redactValue?: string,
): ScanFinding {
  const rule = RSC_RULES[ruleId];
  const { line, column } = getLineAndColumn(lineIndex, offset);
  let snippet = getLineSnippet(lineIndex, line);
  if (redactValue && snippet.includes(redactValue)) {
    snippet = snippet.split(redactValue).join(redactSecret(redactValue));
  }
  return {
    ruleId,
    title: rule.title,
    severity: rule.severity,
    file,
    line,
    column,
    message,
    remediation: rule.remediation,
    snippet,
  };
}

function findNonSerializableReason(expression: string, isJsxProp: boolean): string | null {
  const withoutSafeDate = expression.replace(
    /\bnew\s+Date\s*\([^)]*\)\s*\.(?:toISOString|toJSON|getTime|valueOf|toUTCString|toDateString|toLocaleString|toLocaleDateString|toLocaleTimeString|getFullYear|getMonth|getDate|getHours|getMinutes|getSeconds|getMilliseconds|getUTCFullYear|getUTCMonth|getUTCDate)\s*\(/g,
    'safeDatePrimitive(',
  );
  if (/\bnew\s+Date\s*\(/.test(withoutSafeDate)) {
    return 'new Date() instance';
  }

  const withoutSafeBigInt = expression.replace(
    /\bBigInt\s*\([^)]*\)\s*\.toString\s*\(/g,
    'safeBigIntString(',
  );
  if (/\bBigInt\s*\(/.test(withoutSafeBigInt) || /\b\d+n\b/.test(withoutSafeBigInt)) {
    return 'BigInt value';
  }

  const withoutSafeMap = expression.replace(
    /\bObject\.fromEntries\s*\(\s*new\s+Map\s*\(/g,
    'safePlainObject(',
  );
  if (/\bnew\s+Map\s*\(/.test(withoutSafeMap)) {
    return 'new Map() instance';
  }

  const withoutSafeSet = expression
    .replace(/\bArray\.from\s*\(\s*new\s+Set\s*\(/g, 'safeArray(')
    .replace(/\[\s*\.\.\.\s*new\s+Set\s*\(/g, '[safeSpread(');
  if (/\bnew\s+Set\s*\(/.test(withoutSafeSet)) {
    return 'new Set() instance';
  }

  const trimmed = expression.trim();
  const topLevelFn =
    /^(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/.test(trimmed) ||
    /^(?:async\s+)?function\b/.test(trimmed);
  const objectPropFn =
    /:\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/.test(trimmed) ||
    /:\s*(?:async\s+)?function\b/.test(trimmed);

  if (topLevelFn || objectPropFn) {
    return isJsxProp ? 'inline function/event handler prop' : 'function value';
  }

  return null;
}

interface SingleFileScanResult {
  findings: ScanFinding[];
  suppressedCount: number;
}

function scanSingleFile(
  filePath: string,
  content: string,
  enabledRules: ReadonlySet<RuleId>,
): SingleFileScanResult {
  const findings: ScanFinding[] = [];
  const normalizedPath = filePath.replace(/\\/g, '/');
  const lineIndex = buildLineIndex(content);
  const code = stripCommentsPreservingLines(content);
  const suppressions = extractSuppressionDirectives(content);
  const directive = detectModuleDirective(code);

  // Client Component checks: RSC-001, RSC-002, RSC-003
  if (directive === 'use client') {
    if (enabledRules.has('RSC-001')) {
      const envDotRe = /\bprocess\.env\.([A-Za-z_$][\w$]*)\b/g;
      let match: RegExpExecArray | null;
      while ((match = envDotRe.exec(code)) !== null) {
        const key = match[1];
        if (key && !key.startsWith('NEXT_PUBLIC_')) {
          findings.push(
            createFinding(
              'RSC-001',
              normalizedPath,
              lineIndex,
              match.index,
              `Non-public environment variable "process.env.${key}" accessed inside a 'use client' module.`,
            ),
          );
        }
      }

      const envBracketRe = /\bprocess\.env\[\s*(['"])([^'"\]]+)\1\s*\]/g;
      while ((match = envBracketRe.exec(code)) !== null) {
        const key = match[2];
        if (key && !key.startsWith('NEXT_PUBLIC_')) {
          findings.push(
            createFinding(
              'RSC-001',
              normalizedPath,
              lineIndex,
              match.index,
              `Non-public environment variable "process.env['${key}']" accessed inside a 'use client' module.`,
            ),
          );
        }
      }

      const envDestructureRe = /\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*process\.env\b/g;
      while ((match = envDestructureRe.exec(code)) !== null) {
        const keysText = match[1] ?? '';
        const parts = keysText.split(',');
        for (const part of parts) {
          const propName = part.trim().split(/[:=]/)[0]?.trim();
          if (propName && /^[A-Za-z_$][\w$]*$/.test(propName) && !propName.startsWith('NEXT_PUBLIC_')) {
            findings.push(
              createFinding(
                'RSC-001',
                normalizedPath,
                lineIndex,
                match.index,
                `Non-public environment variable "${propName}" destructured from process.env inside a 'use client' module.`,
              ),
            );
          }
        }
      }
    }

    if (enabledRules.has('RSC-002')) {
      for (const pattern of SECRET_PATTERNS) {
        pattern.regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = pattern.regex.exec(code)) !== null) {
          const raw = match[0];
          findings.push(
            createFinding(
              'RSC-002',
              normalizedPath,
              lineIndex,
              match.index,
              `Detected hardcoded ${pattern.label} (${redactSecret(raw)}) inside a 'use client' module.`,
              raw,
            ),
          );
        }
      }
    }

    if (enabledRules.has('RSC-003')) {
      const imports = extractImports(code);
      for (const imp of imports) {
        if (!imp.isTypeOnly && isServerOnlySpecifier(imp.specifier)) {
          findings.push(
            createFinding(
              'RSC-003',
              normalizedPath,
              lineIndex,
              imp.index,
              `Server-only module "${imp.specifier}" imported inside a 'use client' module.`,
            ),
          );
        }
      }
    }
  }

  // Server Action checks: RSC-004, RSC-005, RSC-006, RSC-007 (returns), RSC-008
  const actions = extractServerActions(code, directive === 'use server');
  for (const action of actions) {
    if (enabledRules.has('RSC-004')) {
      const hasParams = action.params.length > 0;
      const hasValidation = action.isGuardedWrapper
        ? /\binputSchema\s*:/.test(action.body) &&
          !/\binputSchema\s*:\s*(?:false|null|undefined)\b/.test(action.body)
        : /(?:\.safeParse\s*\(|\.parse\s*\(|\.safeParseAsync\s*\(|\.parseAsync\s*\(|\binputSchema\b|\bschema\.|\bz\.object\b|\bzod\b|\bvalidate\s*\(|\bvalidateInput\s*\(|\bassertValid\b|\['~standard'\]|\bvalibot\b|\byup\b|\bjoi\b)/.test(
            action.body,
          );

      if (hasParams && !hasValidation) {
        findings.push(
          createFinding(
            'RSC-004',
            normalizedPath,
            lineIndex,
            action.declarationIndex,
            `Server Action "${action.name}" accepts input (${action.params}) without schema or input validation.`,
          ),
        );
      }
    }

    if (enabledRules.has('RSC-005')) {
      const hasAuth = action.isGuardedWrapper
        ? /\brequireAuth\s*:/.test(action.body) &&
          !/\brequireAuth\s*:\s*(?:false|null|undefined)\b/.test(action.body)
        : /(?:\brequireAuth\b|\bgetSession\b|\bgetServerSession\b|\bauth\s*\(|\bcurrentUser\b|\bgetCurrentUser\b|\bverifySession\b|\brequireSession\b|\brequireUser\b|\bauthenticate\b|\bgetUser\s*\(|\bsession\?\.user\b|\bunauthorized\s*\(|cookies\(\)\.get\s*\(\s*['"](?:session|auth|token))/.test(
            action.body,
          );

      if (!hasAuth) {
        findings.push(
          createFinding(
            'RSC-005',
            normalizedPath,
            lineIndex,
            action.declarationIndex,
            `Server Action "${action.name}" does not verify authentication or user session.`,
          ),
        );
      }
    }

    if (enabledRules.has('RSC-006')) {
      const hasRateLimit = action.isGuardedWrapper
        ? /\brateLimiter\s*:/.test(action.body) &&
          !/\brateLimiter\s*:\s*(?:false|null|undefined)\b/.test(action.body)
        : /(?:\brateLimit\b|\brateLimiter\b|\bcheckLimit\b|\bratelimit\b|\bRatelimit\b|\bconsume\s*\(|\blimiter\.|\btooManyRequests\b|\bRATE_LIMITED\b)/.test(
            action.body,
          );

      if (!hasRateLimit) {
        findings.push(
          createFinding(
            'RSC-006',
            normalizedPath,
            lineIndex,
            action.declarationIndex,
            `Server Action "${action.name}" does not perform a rate-limit check.`,
          ),
        );
      }
    }

    const returns = extractReturnStatements(action.body, action.bodyStartIndex);
    if (enabledRules.has('RSC-007')) {
      for (const ret of returns) {
        const reason = findNonSerializableReason(ret.expression, false);
        if (reason) {
          findings.push(
            createFinding(
              'RSC-007',
              normalizedPath,
              lineIndex,
              ret.index,
              `Server Action "${action.name}" returns non-serializable ${reason} across the RSC boundary.`,
            ),
          );
        }
      }
    }

    if (enabledRules.has('RSC-008')) {
      const catchVars = new Set<string>();
      const catchRe = /\bcatch\s*\(\s*([A-Za-z_$][\w$]*)(?:\s*:[^)]+)?\s*\)/g;
      let catchMatch: RegExpExecArray | null;
      while ((catchMatch = catchRe.exec(action.body)) !== null) {
        if (catchMatch[1]) {
          catchVars.add(catchMatch[1]);
        }
      }

      for (const ret of returns) {
        const expr = ret.expression;
        if (/(?:[A-Za-z_$][\w$]*|\))\??\.stack\b/.test(expr)) {
          findings.push(
            createFinding(
              'RSC-008',
              normalizedPath,
              lineIndex,
              ret.index,
              `Server Action "${action.name}" leaks raw error.stack in its return payload.`,
            ),
          );
          continue;
        }

        if (/\b(?:sqlMessage|sqlState|pgError)\b/.test(expr)) {
          findings.push(
            createFinding(
              'RSC-008',
              normalizedPath,
              lineIndex,
              ret.index,
              `Server Action "${action.name}" leaks internal database error metadata in its return payload.`,
            ),
          );
          continue;
        }

        let leakedCatchVar = false;
        for (const errVar of catchVars) {
          const rawReturnRe = new RegExp(
            `^(?:${errVar})$|\\b(?:error|err|detail|cause)\\s*:\\s*${errVar}(?:\\??\\.cause)?\\b|\\.\\.\\.${errVar}\\b|\\b${errVar}\\??\\.cause\\b|JSON\\.stringify\\s*\\(\\s*${errVar}\\s*\\)`,
          );
          if (rawReturnRe.test(expr)) {
            leakedCatchVar = true;
            findings.push(
              createFinding(
                'RSC-008',
                normalizedPath,
                lineIndex,
                ret.index,
                `Server Action "${action.name}" returns raw caught error "${errVar}" or sensitive error details.`,
              ),
            );
            break;
          }
        }
        if (leakedCatchVar) continue;
      }
    }
  }

  // Server Component JSX props crossing RSC boundary into Client Components: RSC-007
  if (
    enabledRules.has('RSC-007') &&
    directive === 'none' &&
    (normalizedPath.endsWith('.tsx') || normalizedPath.endsWith('.jsx'))
  ) {
    const jsxProps = extractJsxPropExpressions(code);
    for (const prop of jsxProps) {
      const reason = findNonSerializableReason(prop.expression, true);
      if (reason) {
        findings.push(
          createFinding(
            'RSC-007',
            normalizedPath,
            lineIndex,
            prop.index,
            `Server Component passes non-serializable ${reason} in JSX prop "${prop.propName}".`,
          ),
        );
      }
    }
  }

  if (suppressions.size === 0) {
    return { findings, suppressedCount: 0 };
  }

  const activeFindings: ScanFinding[] = [];
  let suppressedCount = 0;
  for (const finding of findings) {
    if (suppressions.get(finding.line)?.has(finding.ruleId)) {
      suppressedCount += 1;
    } else {
      activeFindings.push(finding);
    }
  }

  return { findings: activeFindings, suppressedCount };
}

function buildSummary(findings: readonly ScanFinding[]): ScanSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
  };
  const byRule: Record<RuleId, number> = {
    'RSC-001': 0,
    'RSC-002': 0,
    'RSC-003': 0,
    'RSC-004': 0,
    'RSC-005': 0,
    'RSC-006': 0,
    'RSC-007': 0,
    'RSC-008': 0,
  };

  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
    byRule[finding.ruleId] += 1;
  }

  return {
    total: findings.length,
    bySeverity,
    byRule,
  };
}

export function scanFiles(
  files: readonly ScanFileInput[],
  options: ScanOptions = {},
): ScanReport {
  const enabledRules = new Set<RuleId>(options.rules ?? ALL_RULE_IDS);
  const findings: ScanFinding[] = [];
  let suppressedCount = 0;

  for (const file of files) {
    const fileResult = scanSingleFile(file.path, file.content, enabledRules);
    findings.push(...fileResult.findings);
    suppressedCount += fileResult.suppressedCount;
  }

  findings.sort((a, b) => {
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    return a.ruleId.localeCompare(b.ruleId);
  });

  return {
    scannedFiles: files.length,
    suppressedCount,
    findings,
    summary: buildSummary(findings),
  };
}

async function collectFiles(
  currentDir: string,
  rootDir: string,
  ignoreDirs: ReadonlySet<string>,
  extensions: ReadonlySet<string>,
  collected: ScanFileInput[],
): Promise<void> {
  const entries = await readdir(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (!ignoreDirs.has(entry.name)) {
        await collectFiles(fullPath, rootDir, ignoreDirs, extensions, collected);
      }
      continue;
    }

    if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (extensions.has(ext)) {
        const content = await readFile(fullPath, 'utf8');
        const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
        collected.push({ path: relPath, content });
      }
    }
  }
}

export async function scanProject(
  rootDir: string,
  options: ScanProjectOptions = {},
): Promise<ScanReport> {
  const resolvedRoot = path.resolve(rootDir);
  const ignoreDirs = new Set(DEFAULT_IGNORE_DIRS);
  if (options.ignoreDirs) {
    for (const dir of options.ignoreDirs) {
      ignoreDirs.add(dir);
    }
  }
  const extensions = options.extensions
    ? new Set(options.extensions.map((ext) => (ext.startsWith('.') ? ext.toLowerCase() : `.${ext.toLowerCase()}`)))
    : DEFAULT_EXTENSIONS;

  const files: ScanFileInput[] = [];
  await collectFiles(resolvedRoot, resolvedRoot, ignoreDirs, extensions, files);

  const report = scanFiles(files, { rules: options.rules });
  return {
    rootDir: resolvedRoot,
    scannedFiles: report.scannedFiles,
    suppressedCount: report.suppressedCount,
    findings: report.findings,
    summary: report.summary,
  };
}

export function formatScanReportJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function formatScanReportMarkdown(report: ScanReport): string {
  const lines: string[] = [];
  lines.push('# Next.js RSC Boundary Guard Report');
  lines.push('');
  if (report.rootDir) {
    lines.push(`- **Target:** \`${report.rootDir}\``);
  }
  lines.push(`- **Scanned Files:** ${report.scannedFiles}`);
  lines.push(`- **Total Findings:** ${report.summary.total}`);
  if (report.suppressedCount > 0) {
    lines.push(`- **Suppressed Findings:** ${report.suppressedCount}`);
  }
  lines.push(
    `- **By Severity:** critical: ${report.summary.bySeverity.critical}, high: ${report.summary.bySeverity.high}, medium: ${report.summary.bySeverity.medium}`,
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No RSC boundary or Server Action violations detected.');
    return lines.join('\n');
  }

  lines.push('| Rule | Severity | Location | Message |');
  lines.push('| --- | --- | --- | --- |');
  for (const finding of report.findings) {
    const escapedMsg = finding.message.replace(/\|/g, '\\|');
    lines.push(
      `| ${finding.ruleId} | ${finding.severity} | \`${finding.file}:${finding.line}:${finding.column}\` | ${escapedMsg} |`,
    );
  }
  lines.push('');
  lines.push('## Remediation');
  lines.push('');

  const seenRules = new Set<RuleId>();
  for (const finding of report.findings) {
    if (seenRules.has(finding.ruleId)) continue;
    seenRules.add(finding.ruleId);
    const rule = RSC_RULES[finding.ruleId];
    lines.push(`- **${rule.id} (${rule.title}):** ${rule.remediation}`);
  }

  return lines.join('\n');
}
