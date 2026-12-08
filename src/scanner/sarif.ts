import type { RuleId, ScanFinding, ScanReport, Severity } from '../types.js';
import { ALL_RULE_IDS, RSC_RULES } from './rules.js';

export type SarifLevel = 'error' | 'warning' | 'note' | 'none';

export interface SarifMessage {
  text: string;
  markdown?: string;
}

export interface SarifRule {
  id: RuleId;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: SarifMessage;
  defaultConfiguration: { level: SarifLevel };
  properties: {
    tags: string[];
    severity: Severity;
    'security-severity': string;
  };
}

export interface SarifPhysicalLocation {
  artifactLocation: {
    uri: string;
    uriBaseId: '%SRCROOT%';
  };
  region: {
    startLine: number;
    startColumn: number;
    snippet?: { text: string };
  };
}

export interface SarifLocation {
  physicalLocation: SarifPhysicalLocation;
}

export interface SarifResult {
  ruleId: RuleId;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: [SarifLocation];
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      semanticVersion: string;
      informationUri: string;
      rules: SarifRule[];
    };
  };
  results: SarifResult[];
  properties: {
    scannedFiles: number;
    suppressedCount: number;
  };
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: [SarifRun];
}

const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const TOOL_INFORMATION_URI = 'https://github.com/adamblansett/next-rsc-boundary-guard';
const TOOL_VERSION = '0.1.0';

function mapSeverityToSarifLevel(severity: Severity): SarifLevel {
  if (severity === 'critical' || severity === 'high') {
    return 'error';
  }
  return 'warning';
}

function mapSeverityToSecurityScore(severity: Severity): string {
  if (severity === 'critical') return '9.0';
  if (severity === 'high') return '7.5';
  return '5.0';
}

function buildSarifRules(): SarifRule[] {
  return ALL_RULE_IDS.map((ruleId) => {
    const rule = RSC_RULES[ruleId];
    return {
      id: rule.id,
      name: rule.title,
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      help: {
        text: rule.remediation,
        markdown: `**${rule.id}: ${rule.title}**\n\n${rule.description}\n\n**Remediation:** ${rule.remediation}`,
      },
      defaultConfiguration: {
        level: mapSeverityToSarifLevel(rule.severity),
      },
      properties: {
        tags: ['security', 'nextjs', 'react-server-components'],
        severity: rule.severity,
        'security-severity': mapSeverityToSecurityScore(rule.severity),
      },
    };
  });
}

function toSarifResult(finding: ScanFinding, ruleIndexById: ReadonlyMap<RuleId, number>): SarifResult {
  const region: SarifPhysicalLocation['region'] = {
    startLine: finding.line,
    startColumn: finding.column,
  };
  if (finding.snippet) {
    region.snippet = { text: finding.snippet };
  }

  return {
    ruleId: finding.ruleId,
    ruleIndex: ruleIndexById.get(finding.ruleId) ?? 0,
    level: mapSeverityToSarifLevel(finding.severity),
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: finding.file.replace(/\\/g, '/'),
            uriBaseId: '%SRCROOT%',
          },
          region,
        },
      },
    ],
  };
}

export function formatScanReportSarif(report: ScanReport): string {
  const rules = buildSarifRules();
  const ruleIndexById = new Map<RuleId, number>(
    rules.map((rule, index) => [rule.id, index]),
  );

  const sarifLog: SarifLog = {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'next-rsc-boundary-guard',
            semanticVersion: TOOL_VERSION,
            informationUri: TOOL_INFORMATION_URI,
            rules,
          },
        },
        results: report.findings.map((finding) => toSarifResult(finding, ruleIndexById)),
        properties: {
          scannedFiles: report.scannedFiles,
          suppressedCount: report.suppressedCount,
        },
      },
    ],
  };

  return JSON.stringify(sarifLog, null, 2);
}
