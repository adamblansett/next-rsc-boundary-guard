# `@adamblansett/next-rsc-boundary-guard`

Zero-dependency static RSC boundary scanner, runtime serialization inspector, and hardened Server Action wrapper for Next.js App Router (`next >=14`, `react >=18`).

## 60-Second Quickstart

### 1. Scan your Next.js codebase from the CLI

```bash
npx @adamblansett/next-rsc-boundary-guard scan ./src --format markdown --fail-on high
```

Or install as a dev dependency:

```bash
npm install -D @adamblansett/next-rsc-boundary-guard
npx next-rsc-guard scan ./app --format json --fail-on critical
```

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

## Programmatic Scanner API

```ts
import {
  formatScanReportJson,
  formatScanReportMarkdown,
  scanFiles,
  scanProject,
} from '@adamblansett/next-rsc-boundary-guard';

const report = await scanProject('./app');
console.log(formatScanReportMarkdown(report));
```

## Related OSS Tools

- [`frontend-backend-diagnostic`](https://github.com/adamblansett/frontend-backend-diagnostic) — End-to-end diagnostics across frontend/backend contracts and boundary health.
- [`release-readiness-action`](https://github.com/adamblansett/release-readiness-action) — Automated GitHub Action quality, security, and release-readiness gates.

## License

MIT © 2026 Adam Blansett
