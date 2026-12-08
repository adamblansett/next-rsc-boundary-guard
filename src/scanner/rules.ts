import type { RuleDefinition, RuleId } from '../types.js';

export const RSC_RULES: Readonly<Record<RuleId, RuleDefinition>> = {
  'RSC-001': {
    id: 'RSC-001',
    title: 'Non-public environment variable in Client Component',
    severity: 'critical',
    description:
      "Accessed a process.env.* key without the NEXT_PUBLIC_ prefix inside a 'use client' module, risking secret leakage or undefined runtime values.",
    remediation:
      'Move secret env reads to a Server Component or Server Action, or expose only non-sensitive config via NEXT_PUBLIC_* variables.',
  },
  'RSC-002': {
    id: 'RSC-002',
    title: 'Hardcoded secret or token in Client Component',
    severity: 'critical',
    description:
      "Detected a hardcoded credential, API key, bearer token, or PEM private key literal inside a 'use client' module that ships to browser bundles.",
    remediation:
      'Remove the hardcoded credential immediately, rotate the exposed secret, and keep sensitive API calls strictly on the server.',
  },
  'RSC-003': {
    id: 'RSC-003',
    title: 'Server-only module imported in Client Component',
    severity: 'critical',
    description:
      "Imported a server-only package or Node built-in (such as server-only, node:fs, node:crypto, pg, mysql2, prisma, or drizzle-orm) inside a 'use client' module.",
    remediation:
      'Keep database clients and Node built-ins on the server and pass serialized DTOs or call a Server Action from the Client Component.',
  },
  'RSC-004': {
    id: 'RSC-004',
    title: 'Server Action missing input validation',
    severity: 'high',
    description:
      "Exported 'use server' action accepts parameters without schema or input validation, leaving the public HTTP endpoint vulnerable to malformed payloads.",
    remediation:
      'Validate every Server Action payload using Standard Schema (Zod/Valibot) or createGuardedServerAction({ inputSchema }).',
  },
  'RSC-005': {
    id: 'RSC-005',
    title: 'Server Action missing auth/session verification',
    severity: 'critical',
    description:
      "Exported 'use server' action does not appear to verify an authenticated user or session before executing.",
    remediation:
      'Enforce session/auth verification at the top of the action or via createGuardedServerAction({ requireAuth }).',
  },
  'RSC-006': {
    id: 'RSC-006',
    title: 'Server Action missing rate-limit check',
    severity: 'medium',
    description:
      "Exported 'use server' action lacks an explicit rate-limit check, exposing the endpoint to abuse or brute-force invocations.",
    remediation:
      'Apply a rate limiter (such as MemoryRateLimiter or distributed limiter) directly or via createGuardedServerAction({ rateLimiter }).',
  },
  'RSC-007': {
    id: 'RSC-007',
    title: 'Non-serializable value across RSC boundary',
    severity: 'high',
    description:
      'Passed or returned a non-serializable value (Date, BigInt, Map, Set, or function) across the React Server Component / Client Component boundary.',
    remediation:
      'Convert values to plain JSON-safe primitives/objects (e.g. ISO strings, numbers/strings, arrays) and validate outputs with assertRscSerializable.',
  },
  'RSC-008': {
    id: 'RSC-008',
    title: 'Sensitive error or stack trace returned from Server Action',
    severity: 'high',
    description:
      'Server Action returns raw error.stack, raw caught error objects, or internal error details to the client.',
    remediation:
      'Log full error details server-side and return only a safe discriminated error payload ({ ok: false, error: { code, message } }).',
  },
};

export const ALL_RULE_IDS: readonly RuleId[] = [
  'RSC-001',
  'RSC-002',
  'RSC-003',
  'RSC-004',
  'RSC-005',
  'RSC-006',
  'RSC-007',
  'RSC-008',
];
