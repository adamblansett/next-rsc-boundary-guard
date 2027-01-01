# `@adamblansett/next-rsc-boundary-guard`

Zero-dependency static RSC boundary scanner, runtime serialization inspector, and hardened Server Action wrapper for Next.js App Router (`next >=14`, `react >=18`).

> **Important Security Boundary Disclaimer (Not a Security Certification):**
> `next-rsc-boundary-guard` is an automated static RSC boundary scanner and wrapper provided **"as is"**, without warranty of any kind, under the MIT License. Checks **do not guarantee complete prevention of server-to-client secret leaks, regulatory compliance, or production readiness**; validate boundaries and Server Actions with qualified engineers before production deployment.
> **AI & Automated Output Notice:** AI models and automated tools can make mistakes—outputs may be inaccurate, incomplete, outdated, or hallucinated and do not constitute financial, investment, accounting, tax, legal, or other professional advice. Always verify results independently with a qualified professional before acting or relying on them.
> **No Liability (Use at Your Own Risk):** Neither the author nor any contributors shall be held liable for any direct, indirect, incidental, consequential, financial, or other damages, losses, penalties, or decisions arising from the use of or reliance on this software or its outputs.

## 60-Second Quickstart

### 1. Scan your Next.js codebase from the CLI

```bash
npx @adamblansett/next-rsc-boundary-guard scan ./src --format markdown --fail-on high
```

Or install as a dev dependency:

```bash
npm install -D @adamblansett/next-rsc-boundary-guard
npx next-rsc-guard scan ./app --format json --fail-on critical
npx next-rsc-guard scan ./app --format sarif > rsc-guard.sarif
```

See [`examples/guarded-action.ts`](./examples/guarded-action.ts) for a complete runnable Server Action example.

### 2. Harden Server Actions at runtime

```ts
'use server';

import {
  createGuardedServerAction,
  MemoryRateLimiter,
} from '@adamblansett/next-rsc-boundary-guard/server-actions';
import { z } from 'zod';

const limiter = new MemoryRateLimiter({ maxRequests: 20, windowMs: 60_000 });
const UpdateProfileSchema = z.object({ displayName: z.string().min(2).max(60) });

export const updateProfile = createGuardedServerAction({
  requireAuth: async () => {
    // Return null/undefined/false to reject with { ok: false, error: { code: 'UNAUTHORIZED' } }
    return { userId: 'usr_123' };
  },
  rateLimiter: limiter,
  inputSchema: UpdateProfileSchema, // Standard Schema v1 (~standard) or validator fn
  handler: async ({ input, auth }) => {
    return {
      userId: auth.userId,
      displayName: input.displayName,
      updatedAtIso: new Date().toISOString(),
    };
  },
});
```

### 3. Verify RSC boundary serializability

```ts
import {
  assertRscSerializable,
  inspectRscSerialization,
} from '@adamblansett/next-rsc-boundary-guard';

const check = inspectRscSerialization({ createdAt: new Date(), tags: new Set(['a']) });
// check.serializable === false
// check.issues -> [{ path: '$.createdAt', kind: 'date', ... }, { path: '$.tags', kind: 'set', ... }]

const safeDto = assertRscSerializable({ id: '1', createdAtIso: '2026-01-01T00:00:00.000Z' });
```

## Rules (`RSC-001` .. `RSC-008`)

| Rule | Severity | Description | Remediation |
| --- | --- | --- | --- |
| `RSC-001` | `critical` | Non-`NEXT_PUBLIC_` `process.env.*` accessed inside `'use client'` module | Move secret reads to Server Components/Actions or prefix public values with `NEXT_PUBLIC_` |
| `RSC-002` | `critical` | Hardcoded secret/token pattern (AWS, OpenAI, Stripe, GitHub, Bearer, PEM) inside `'use client'` | Remove & rotate exposed secret; keep sensitive credentials strictly server-side |
| `RSC-003` | `critical` | Server-only module import (`server-only`, `node:fs`, `node:crypto`, `pg`, `mysql2`, `prisma`, `drizzle-orm`) inside `'use client'` | Keep server SDKs/Node built-ins in server modules; pass DTOs or use Server Actions |
| `RSC-004` | `high` | `'use server'` exported Server Action missing input validation (`zod`/schema/`validate`/`parse`) | Validate inputs via Standard Schema v1 (`~standard`) or `createGuardedServerAction({ inputSchema })` |
| `RSC-005` | `critical` | `'use server'` exported Server Action missing auth/session verification | Verify session/user at top of action or via `createGuardedServerAction({ requireAuth })` |
| `RSC-006` | `medium` | `'use server'` exported Server Action missing rate-limit check | Enforce rate limiting via `MemoryRateLimiter` or `createGuardedServerAction({ rateLimiter })` |
| `RSC-007` | `high` | Unsafe non-serializable value (`new Date()`, `BigInt`, `new Map`, `new Set`, functions) returned from Server Action or passed across RSC JSX boundary | Convert to JSON-safe primitives/arrays/ISO strings and verify with `assertRscSerializable` |
| `RSC-008` | `high` | Raw `error.stack` or sensitive caught error leakage returned from Server Action | Log internals server-side and return `{ ok: false, error: { code, message } }` |

## GitHub Code Scanning (SARIF 2.1.0)

Generate a SARIF 2.1.0 report with `--format sarif` and upload it to GitHub Security alerts via `github/codeql-action/upload-sarif`:

```yaml
name: RSC Boundary Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  rsc-guard:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Run Next.js RSC Boundary Guard
        run: npx -y @adamblansett/next-rsc-boundary-guard scan ./src --format sarif > rsc-guard.sarif
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: rsc-guard.sarif
```

## Inline Suppressions

Suppress intentional exceptions on the **same line** or the **immediately following line** with `rsc-guard-ignore` comments:

```ts
'use server';

// Suppress a single rule on the following line (e.g. intentionally public contact form):
// rsc-guard-ignore RSC-006
export async function submitPublicContact(raw: unknown) {
  const session = await getSession();
  const parsed = contactSchema.parse(raw);
  return { receivedBy: session.userId, email: parsed.email };
}
```

Multiple comma-separated rules are also supported on the same or immediately following line:

```tsx
'use client';

/* rsc-guard-ignore RSC-001, RSC-006 */
export const debugFlag = process.env.INTERNAL_DEBUG_FLAG;
```

Suppressed findings are omitted from `findings` and counted in `report.suppressedCount` (and `runs[0].properties.suppressedCount` in SARIF output).

## Programmatic Scanner API

```ts
import {
  formatScanReportJson,
  formatScanReportMarkdown,
  formatScanReportSarif,
  scanFiles,
  scanProject,
} from '@adamblansett/next-rsc-boundary-guard';

const report = await scanProject('./app');
console.log(`Suppressed findings: ${report.suppressedCount}`);
console.log(formatScanReportMarkdown(report));
console.log(formatScanReportSarif(report));
```

## Related OSS Tools

- [`frontend-backend-diagnostic`](https://github.com/adamblansett/frontend-backend-diagnostic) — End-to-end diagnostics across frontend/backend contracts and boundary health.
- [`release-readiness-action`](https://github.com/adamblansett/release-readiness-action) — Automated GitHub Action quality, security, and release-readiness gates.

## License

MIT © 2026 Adam Blansett
