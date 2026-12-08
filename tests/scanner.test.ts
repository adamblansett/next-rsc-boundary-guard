import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  ALL_RULE_IDS,
  formatScanReportJson,
  formatScanReportMarkdown,
  formatScanReportSarif,
  scanFiles,
  scanProject,
  type SarifLog,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.resolve(__dirname, '../fixtures');

describe('RSC static scanner (RSC-001..RSC-008)', () => {
  it('RSC-001: flags non-NEXT_PUBLIC_ process.env access in use client modules', () => {
    const report = scanFiles([
      {
        path: 'app/client.tsx',
        content: `'use client';
export const pub = process.env.NEXT_PUBLIC_SITE_URL;
export const secret = process.env.STRIPE_SECRET_KEY;
export const bracket = process.env['DATABASE_URL'];
export function read() {
  const { JWT_SECRET } = process.env;
  return JWT_SECRET;
}`,
      },
    ]);

    const rsc001 = report.findings.filter((f) => f.ruleId === 'RSC-001');
    expect(rsc001).toHaveLength(3);
    expect(rsc001[0]?.severity).toBe('critical');
    expect(rsc001.some((f) => f.message.includes('NEXT_PUBLIC_SITE_URL'))).toBe(false);
  });

  it('RSC-001: ignores process.env in Server Components and comments', () => {
    const report = scanFiles([
      {
        path: 'app/server.tsx',
        content: `export async function ServerComponent() {
  return process.env.DATABASE_URL;
}`,
      },
      {
        path: 'app/client-comment.tsx',
        content: `'use client';
// process.env.DATABASE_URL
export const ok = process.env.NEXT_PUBLIC_APP_ENV;`,
      },
    ]);

    expect(report.findings.filter((f) => f.ruleId === 'RSC-001')).toHaveLength(0);
  });

  it('RSC-002: detects AWS, OpenAI, Stripe, GitHub, Bearer, and PEM patterns in use client', () => {
    const awsKey = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const openAiKey = 'sk-proj-' + 'a'.repeat(24);
    const stripeKey = 'sk_live_' + 'b'.repeat(24);
    const ghToken = 'ghp_' + 'c'.repeat(24);
    const bearer = 'Bearer ' + 'tok1234567890abcdef';
    const pem = '-----BEGIN PRIVATE KEY-----';

    const report = scanFiles([
      {
        path: 'components/secrets.tsx',
        content: `'use client';
export const a = "${awsKey}";
export const b = "${openAiKey}";
export const c = "${stripeKey}";
export const d = "${ghToken}";
export const e = "${bearer}";
export const f = "${pem}";`,
      },
    ]);

    const rsc002 = report.findings.filter((f) => f.ruleId === 'RSC-002');
    expect(rsc002.length).toBeGreaterThanOrEqual(6);
    expect(rsc002.every((f) => f.severity === 'critical')).toBe(true);
    // Secret should be redacted in snippets
    expect(rsc002.every((f) => !f.snippet?.includes(ghToken))).toBe(true);
  });

  it('RSC-003: flags server-only imports in use client but allows import type', () => {
    const report = scanFiles([
      {
        path: 'components/db.tsx',
        content: `'use client';
import type { PrismaClient as PrismaType } from '@prisma/client';
import 'server-only';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { Pool } from 'pg';
import mysql from 'mysql2/promise';
import { drizzle } from 'drizzle-orm/node-postgres';
export type T = PrismaType;
export { fs, createHash, Pool, mysql, drizzle };`,
      },
    ]);

    const rsc003 = report.findings.filter((f) => f.ruleId === 'RSC-003');
    expect(rsc003).toHaveLength(6);
    expect(rsc003.some((f) => f.message.includes('import type'))).toBe(false);
  });

  it('RSC-004: flags Server Actions with params missing validation, allows validated or 0-param actions', () => {
    const report = scanFiles([
      {
        path: 'actions/user.ts',
        content: `'use server';
export async function unsafeCreate(input: { name: string }) {
  const session = await getSession();
  await rateLimiter.check(session.userId);
  return { name: input.name };
}

export async function safeCreate(input: unknown) {
  const session = await getSession();
  await rateLimiter.check(session.userId);
  const parsed = userSchema.safeParse(input);
  return { ok: parsed.success };
}

export async function pingAction() {
  const session = await getSession();
  await rateLimiter.check(session.userId);
  return { ok: true };
}`,
      },
    ]);

    const rsc004 = report.findings.filter((f) => f.ruleId === 'RSC-004');
    expect(rsc004).toHaveLength(1);
    expect(rsc004[0]?.message).toContain('unsafeCreate');
  });

  it('RSC-005 & RSC-006: flags Server Actions missing auth or rate limit', () => {
    const report = scanFiles([
      {
        path: 'actions/billing.ts',
        content: `'use server';
export async function noAuthOrLimit(raw: unknown) {
  const parsed = schema.parse(raw);
  return { id: parsed.id };
}`,
      },
    ]);

    expect(report.findings.some((f) => f.ruleId === 'RSC-005')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'RSC-006')).toBe(true);
  });

  it('RSC-007: flags non-serializable values returned from Server Actions and passed in Server Component JSX', () => {
    const report = scanFiles([
      {
        path: 'actions/items.ts',
        content: `'use server';
export async function getItems() {
  const session = await requireAuth();
  await checkLimit(session.id);
  return {
    createdAt: new Date(),
    items: new Map(),
    tags: new Set(['a']),
    total: BigInt(10),
    callback: () => 'nope',
  };
}`,
      },
      {
        path: 'app/page.tsx',
        content: `export default function Page() {
  const rows = [{ id: '1' }];
  return (
    <ClientTable
      rows={rows.map((r) => r.id)}
      generatedAt={new Date()}
      onRowClick={() => console.log('hi')}
      safeIso={new Date().toISOString()}
      safeSet={Array.from(new Set(['a']))}
    />
  );
}`,
      },
    ]);

    const rsc007 = report.findings.filter((f) => f.ruleId === 'RSC-007');
    expect(rsc007).toHaveLength(3);
    expect(rsc007.some((f) => f.file === 'actions/items.ts')).toBe(true);
    expect(rsc007.filter((f) => f.file === 'app/page.tsx')).toHaveLength(2);
  });

  it('RSC-008: flags raw error.stack and raw caught error leakage in Server Actions', () => {
    const report = scanFiles([
      {
        path: 'actions/orders.ts',
        content: `'use server';
export async function createOrder(raw: unknown) {
  const session = await requireAuth();
  await checkLimit(session.id);
  const parsed = orderSchema.parse(raw);
  try {
    return { id: parsed.id };
  } catch (err) {
    return {
      ok: false,
      stack: (err as Error).stack,
    };
  }
}

export async function deleteOrder(raw: unknown) {
  const session = await requireAuth();
  await checkLimit(session.id);
  const parsed = orderSchema.parse(raw);
  try {
    return { deleted: parsed.id };
  } catch (caughtErr) {
    return { ok: false, error: caughtErr };
  }
}`,
      },
    ]);

    const rsc008 = report.findings.filter((f) => f.ruleId === 'RSC-008');
    expect(rsc008).toHaveLength(2);
  });

  it('supports inline use server functions and createGuardedServerAction wrapper scanning', () => {
    const report = scanFiles([
      {
        path: 'app/inline-action.tsx',
        content: `export function FormPage() {
  async function inlineSubmit(formData: FormData) {
    'use server';
    return { raw: formData.get('name') };
  }
  return <form action={inlineSubmit} />;
}`,
      },
    ]);

    expect(report.findings.some((f) => f.ruleId === 'RSC-004')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'RSC-005')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'RSC-006')).toBe(true);
  });

  it('scans fixtures/vulnerable-app for all 8 rules and fixtures/safe-app with zero findings', async () => {
    const vulnerableReport = await scanProject(path.join(FIXTURES_DIR, 'vulnerable-app'));
    expect(vulnerableReport.scannedFiles).toBe(5);
    expect(vulnerableReport.summary.byRule['RSC-001']).toBeGreaterThan(0);
    expect(vulnerableReport.summary.byRule['RSC-002']).toBeGreaterThan(0);
    expect(vulnerableReport.summary.byRule['RSC-003']).toBeGreaterThan(0);
    expect(vulnerableReport.summary.byRule['RSC-004']).toBeGreaterThan(0);
    expect(vulnerableReport.summary.byRule['RSC-005']).toBeGreaterThan(0);
    expect(vulnerableReport.summary.byRule['RSC-006']).toBeGreaterThan(0);
    expect(vulnerableReport.summary.byRule['RSC-007']).toBeGreaterThan(0);
    expect(vulnerableReport.summary.byRule['RSC-008']).toBeGreaterThan(0);

    const safeReport = await scanProject(path.join(FIXTURES_DIR, 'safe-app'));
    expect(safeReport.scannedFiles).toBe(3);
    expect(safeReport.summary.total).toBe(0);
    expect(safeReport.findings).toEqual([]);
  });

  it('formats reports cleanly as Markdown and JSON', () => {
    const report = scanFiles([
      {
        path: 'client.tsx',
        content: `'use client';\nexport const secret = process.env.DB_PASS;`,
      },
    ]);

    const markdown = formatScanReportMarkdown(report);
    expect(markdown).toContain('# Next.js RSC Boundary Guard Report');
    expect(markdown).toContain('RSC-001');
    expect(markdown).toContain('client.tsx:2:');

    const json = formatScanReportJson(report);
    const parsed = JSON.parse(json) as { summary: { total: number }; suppressedCount: number };
    expect(parsed.summary.total).toBe(1);
    expect(parsed.suppressedCount).toBe(0);
  });

  it('formats reports as valid SARIF 2.1.0 with all 8 rules and physicalLocation mappings', () => {
    const report = scanFiles([
      {
        path: 'app\\client.tsx',
        content: `'use client';\nexport const secret = process.env.DB_PASS;`,
      },
      {
        path: 'actions/public.ts',
        content: `'use server';
export async function submit(raw: unknown) {
  const session = await getSession();
  const parsed = schema.parse(raw);
  return { session, parsed };
}`,
      },
    ]);

    const sarifRaw = formatScanReportSarif(report);
    const sarif = JSON.parse(sarifRaw) as SarifLog;

    expect(sarif.$schema).toContain('sarif-2.1.0');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1);

    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe('next-rsc-boundary-guard');
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual([...ALL_RULE_IDS]);
    expect(run.results).toHaveLength(2);

    const rsc001Result = run.results.find((r) => r.ruleId === 'RSC-001');
    expect(rsc001Result).toBeDefined();
    expect(rsc001Result?.level).toBe('error');
    expect(rsc001Result?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('app/client.tsx');
    expect(rsc001Result?.locations[0]?.physicalLocation.region.startLine).toBe(2);
    expect(rsc001Result?.locations[0]?.physicalLocation.region.startColumn).toBeGreaterThan(0);

    const rsc006Result = run.results.find((r) => r.ruleId === 'RSC-006');
    expect(rsc006Result).toBeDefined();
    expect(rsc006Result?.level).toBe('warning');
    expect(run.properties.scannedFiles).toBe(2);
    expect(run.properties.suppressedCount).toBe(0);
  });

  it('formats zero-finding reports as valid SARIF 2.1.0 with empty results', () => {
    const report = scanFiles([
      {
        path: 'app/safe.tsx',
        content: `'use client';\nexport const site = process.env.NEXT_PUBLIC_SITE_URL;`,
      },
    ]);

    const sarif = JSON.parse(formatScanReportSarif(report)) as SarifLog;
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.rules).toHaveLength(8);
    expect(sarif.runs[0].results).toEqual([]);
    expect(sarif.runs[0].properties.suppressedCount).toBe(0);
  });

  it('suppresses findings with // rsc-guard-ignore on the same or immediately following line', () => {
    const report = scanFiles([
      {
        path: 'actions/contact.ts',
        content: `'use server';
// rsc-guard-ignore RSC-006
export async function submitContact(raw: unknown) {
  const session = await getSession();
  const parsed = schema.parse(raw);
  return { session, parsed };
}

export async function pingPublic() { // rsc-guard-ignore RSC-005
  await rateLimiter.check('global');
  return { ok: true };
}`,
      },
    ]);

    expect(report.findings).toEqual([]);
    expect(report.summary.total).toBe(0);
    expect(report.suppressedCount).toBe(2);
  });

  it('suppresses multiple comma-separated rules with /* rsc-guard-ignore ... */ and reports suppressedCount', () => {
    const report = scanFiles([
      {
        path: 'client-suppressed.tsx',
        content: `'use client';
/* rsc-guard-ignore RSC-001, RSC-006 */
export const debugFlag = process.env.INTERNAL_DEBUG_FLAG;`,
      },
      {
        path: 'actions/multi.ts',
        content: `'use server';
/* rsc-guard-ignore RSC-005, RSC-006 */
export async function publicWebhook(raw: unknown) {
  const parsed = schema.parse(raw);
  return { parsed };
}`,
      },
    ]);

    expect(report.findings).toEqual([]);
    expect(report.suppressedCount).toBe(3);

    const sarif = JSON.parse(formatScanReportSarif(report)) as SarifLog;
    expect(sarif.runs[0].properties.suppressedCount).toBe(3);
  });

  it('does not suppress unrelated rules, distant lines, or directives inside string literals', () => {
    const report = scanFiles([
      {
        path: 'client-edge.tsx',
        content: `'use client';
// rsc-guard-ignore RSC-006

export const a = process.env.SECRET_A;
const note = '// rsc-guard-ignore RSC-001';
export const b = process.env.SECRET_B;
/* rsc-guard-ignore RSC-002 */
export const c = process.env.SECRET_C;`,
      },
    ]);

    expect(report.suppressedCount).toBe(0);
    expect(report.findings.filter((f) => f.ruleId === 'RSC-001')).toHaveLength(3);
  });

  it('includes suppressedCount in markdown report when findings are suppressed', () => {
    const report = scanFiles([
      {
        path: 'client.tsx',
        content: `'use client';
// rsc-guard-ignore RSC-001
export const flag = process.env.DEBUG_MODE;
export const exposed = process.env.SECRET_KEY;`,
      },
    ]);

    expect(report.suppressedCount).toBe(1);
    expect(report.summary.total).toBe(1);
    const md = formatScanReportMarkdown(report);
    expect(md).toContain('- **Suppressed Findings:** 1');
  });
});
