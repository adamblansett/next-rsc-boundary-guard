#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { stat } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  formatScanReportJson,
  formatScanReportMarkdown,
  formatScanReportSarif,
  scanProject,
} from './scanner/index.js';
import type { ScanReport, Severity } from './types.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd?: string;
}

type OutputFormat = 'markdown' | 'json' | 'sarif';

const CLI_VERSION = '0.1.0';

const USAGE = `Usage:
  next-rsc-guard scan [dir] [--format markdown|json|sarif] [--fail-on critical|high|medium]
  next-rsc-guard --help
  next-rsc-guard --version`;

function defaultIo(): CliIo {
  return {
    stdout: (text: string) => {
      process.stdout.write(text);
    },
    stderr: (text: string) => {
      process.stderr.write(text);
    },
    cwd: process.cwd(),
  };
}

function shouldFail(report: ScanReport, failOn: Severity | undefined): boolean {
  if (!failOn) {
    return false;
  }
  const { critical, high, medium } = report.summary.bySeverity;
  if (failOn === 'critical') {
    return critical > 0;
  }
  if (failOn === 'high') {
    return critical + high > 0;
  }
  return critical + high + medium > 0;
}

function isOutputFormat(value: string): value is OutputFormat {
  return value === 'markdown' || value === 'json' || value === 'sarif';
}

function isSeverity(value: string): value is Severity {
  return value === 'critical' || value === 'high' || value === 'medium';
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = defaultIo(),
): Promise<number> {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    io.stdout(`${USAGE}\n`);
    return 0;
  }

  if (argv.includes('--version') || argv.includes('-v')) {
    io.stdout(`${CLI_VERSION}\n`);
    return 0;
  }

  const command = argv[0];
  if (command !== 'scan') {
    io.stderr(`Unknown command: "${command ?? ''}".\n${USAGE}\n`);
    return 2;
  }

  let targetDir = '.';
  let hasTargetDir = false;
  let format: OutputFormat = 'markdown';
  let failOn: Severity | undefined;

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--format') {
      const next = argv[i + 1];
      if (!next || !isOutputFormat(next)) {
        io.stderr(
          `Invalid --format value "${next ?? ''}". Expected "markdown", "json", or "sarif".\n`,
        );
        return 2;
      }
      format = next;
      i += 1;
      continue;
    }
    if (arg.startsWith('--format=')) {
      const val = arg.slice('--format='.length);
      if (!isOutputFormat(val)) {
        io.stderr(`Invalid --format value "${val}". Expected "markdown", "json", or "sarif".\n`);
        return 2;
      }
      format = val;
      continue;
    }
    if (arg === '--fail-on') {
      const next = argv[i + 1];
      if (!next || !isSeverity(next)) {
        io.stderr(
          `Invalid --fail-on value "${next ?? ''}". Expected "critical", "high", or "medium".\n`,
        );
        return 2;
      }
      failOn = next;
      i += 1;
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      const val = arg.slice('--fail-on='.length);
      if (!isSeverity(val)) {
        io.stderr(
          `Invalid --fail-on value "${val}". Expected "critical", "high", or "medium".\n`,
        );
        return 2;
      }
      failOn = val;
      continue;
    }
    if (arg.startsWith('-')) {
      io.stderr(`Unknown option: "${arg}".\n${USAGE}\n`);
      return 2;
    }
    if (hasTargetDir) {
      io.stderr(`Unexpected positional argument: "${arg}".\n${USAGE}\n`);
      return 2;
    }
    targetDir = arg;
    hasTargetDir = true;
  }

  const resolvedDir = path.resolve(io.cwd ?? process.cwd(), targetDir);
  try {
    const info = await stat(resolvedDir);
    if (!info.isDirectory()) {
      io.stderr(`Target path is not a directory: "${resolvedDir}".\n`);
      return 2;
    }
  } catch {
    io.stderr(`Target directory does not exist: "${resolvedDir}".\n`);
    return 2;
  }

  const report = await scanProject(resolvedDir);
  let rendered: string;
  if (format === 'json') {
    rendered = formatScanReportJson(report);
  } else if (format === 'sarif') {
    rendered = formatScanReportSarif(report);
  } else {
    rendered = formatScanReportMarkdown(report);
  }
  io.stdout(`${rendered}\n`);

  return shouldFail(report, failOn) ? 1 : 0;
}

function isExecutedAsEntrypoint(): boolean {
  const scriptPath = process.argv[1];
  if (!scriptPath) {
    return false;
  }
  try {
    const realScript = realpathSync(path.resolve(scriptPath));
    return pathToFileURL(realScript).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isExecutedAsEntrypoint()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`Fatal error: ${msg}\n`);
      process.exitCode = 1;
    });
}
