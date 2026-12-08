import { describe, expect, it } from 'vitest';
import {
  assertRscSerializable,
  inspectRscSerialization,
  RscSerializationError,
} from '../src/index.js';
import {
  createGuardedServerAction,
  MemoryRateLimiter,
  ServerActionError,
} from '../src/server-actions/index.js';
import type { StandardSchemaV1 } from '../src/types.js';

describe('RSC runtime serialization & Server Action guard', () => {
  it('inspectRscSerialization accepts plain JSON-safe primitives, arrays, and nested objects', () => {
    const shared = { label: 'shared' };
    const report = inspectRscSerialization({
      id: '123',
      count: 42,
      active: true,
      nothing: null,
      optional: undefined,
      tags: ['a', 'b'],
      dagA: shared,
      dagB: shared,
    });

    expect(report.serializable).toBe(true);
    expect(report.issues).toEqual([]);
    expect(assertRscSerializable({ ok: true })).toEqual({ ok: true });
  });

  it('inspectRscSerialization flags Date, BigInt, Map, Set, Function, Symbol, class instances, and cycles', () => {
    class CustomModel {
      readonly value = 1;
    }
    const circular: Record<string, unknown> = { name: 'loop' };
    circular.self = circular;

    const report = inspectRscSerialization({
      date: new Date(),
      big: BigInt(99),
      map: new Map([['a', 1]]),
      set: new Set([1, 2]),
      fn: () => 'x',
      sym: Symbol('s'),
      custom: new CustomModel(),
      circular,
    });

    expect(report.serializable).toBe(false);
    const kinds = report.issues.map((i) => i.kind);
    expect(kinds).toContain('date');
    expect(kinds).toContain('bigint');
    expect(kinds).toContain('map');
    expect(kinds).toContain('set');
    expect(kinds).toContain('function');
    expect(kinds).toContain('symbol');
    expect(kinds).toContain('class-instance');
    expect(kinds).toContain('circular');
  });

  it('assertRscSerializable throws RscSerializationError with path details', () => {
    expect(() =>
      assertRscSerializable({ nested: { createdAt: new Date() } }, 'ActionOutput'),
    ).toThrowError(RscSerializationError);

    try {
      assertRscSerializable({ nested: { createdAt: new Date() } }, 'ActionOutput');
    } catch (err) {
      expect(err).toBeInstanceOf(RscSerializationError);
      const serErr = err as RscSerializationError;
      expect(serErr.message).toContain('ActionOutput');
      expect(serErr.issues[0]?.path).toBe('$.nested.createdAt');
    }
  });

  it('MemoryRateLimiter enforces sliding window and resets after windowMs', () => {
    let now = 1000;
    const limiter = new MemoryRateLimiter({
      maxRequests: 2,
      windowMs: 500,
      now: () => now,
    });

    expect(limiter.check('user-1')).toMatchObject({ allowed: true, remaining: 1 });
    now = 1200;
    expect(limiter.check('user-1')).toMatchObject({ allowed: true, remaining: 0 });
    now = 1300;
    const blocked = limiter.check('user-1');
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterMs).toBe(200);

    // Other user key is unaffected
    expect(limiter.check('user-2').allowed).toBe(true);

    // First timestamp (1000) expires at 1500
    now = 1501;
    expect(limiter.check('user-1').allowed).toBe(true);

    limiter.reset('user-1');
    expect(limiter.size()).toBe(1);
    limiter.reset();
    expect(limiter.size()).toBe(0);
  });

  it('createGuardedServerAction validates Standard Schema v1 input and executes happy path', async () => {
    const emailSchema: StandardSchemaV1<unknown, { email: string }> = {
      '~standard': {
        version: 1,
        vendor: 'test-schema',
        validate(value) {
          if (
            typeof value === 'object' &&
            value !== null &&
            typeof (value as Record<string, unknown>).email === 'string' &&
            (value as { email: string }).email.includes('@')
          ) {
            return { value: { email: (value as { email: string }).email.toLowerCase() } };
          }
          return {
            issues: [{ message: 'Must be a valid email', path: ['email'] }],
          };
        },
      },
    };

    const action = createGuardedServerAction({
      requireAuth: async () => ({ userId: 'u_1' }),
      rateLimiter: new MemoryRateLimiter({ maxRequests: 5, windowMs: 60_000 }),
      inputSchema: emailSchema,
      handler: async ({ input, auth }) => ({
        userId: auth.userId,
        savedEmail: input.email,
      }),
    });

    const invalid = await action({ email: 'not-an-email' });
    expect(invalid).toEqual({
      ok: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Must be a valid email',
        fieldErrors: { email: ['Must be a valid email'] },
      },
    });

    const valid = await action({ email: 'Ada@Example.com' });
    expect(valid).toEqual({
      ok: true,
      data: {
        userId: 'u_1',
        savedEmail: 'ada@example.com',
      },
    });
  });

  it('createGuardedServerAction blocks unauthenticated callers before rate limit or handler', async () => {
    let handlerCalled = false;
    const action = createGuardedServerAction({
      requireAuth: async () => null,
      handler: async () => {
        handlerCalled = true;
        return { ok: true };
      },
    });

    const result = await action({});
    expect(handlerCalled).toBe(false);
    expect(result).toEqual({
      ok: false,
      error: {
        code: 'UNAUTHORIZED',
        message: 'Authentication required.',
      },
    });
  });

  it('createGuardedServerAction enforces rate limit and returns RATE_LIMITED', async () => {
    let now = 0;
    const limiter = new MemoryRateLimiter({ maxRequests: 1, windowMs: 10_000, now: () => now });
    const action = createGuardedServerAction({
      requireAuth: async () => ({ userId: 'u_rate' }),
      rateLimiter: limiter,
      handler: async () => ({ count: 1 }),
    });

    expect(await action()).toEqual({ ok: true, data: { count: 1 } });
    now = 100;
    expect(await action()).toEqual({
      ok: false,
      error: {
        code: 'RATE_LIMITED',
        message: 'Rate limit exceeded. Please try again later.',
      },
    });
  });

  it('createGuardedServerAction blocks non-serializable handler output with SERIALIZATION_ERROR', async () => {
    const errors: unknown[] = [];
    const action = createGuardedServerAction({
      requireAuth: async () => ({ userId: 'u_1' }),
      handler: async () => ({
        createdAt: new Date(),
      }),
      onError: (err) => errors.push(err),
    });

    const result = await action();
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.code).toBe('SERIALIZATION_ERROR');
      expect(result.error.message).toContain('$.createdAt');
    }
    expect(errors).toHaveLength(1);
  });

  it('createGuardedServerAction redacts unexpected errors and preserves ServerActionError', async () => {
    const unexpectedAction = createGuardedServerAction({
      requireAuth: async () => ({ userId: 'u_1' }),
      handler: async () => {
        throw new Error('SECRET_DB_PASSWORD_LEAK');
      },
    });

    const unexpected = await unexpectedAction();
    expect(unexpected).toEqual({
      ok: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'An unexpected server action error occurred.',
      },
    });

    const domainAction = createGuardedServerAction({
      requireAuth: async () => ({ userId: 'u_1' }),
      handler: async () => {
        throw new ServerActionError('FORBIDDEN', 'Missing admin role');
      },
    });

    const domainResult = await domainAction();
    expect(domainResult).toEqual({
      ok: false,
      error: {
        code: 'FORBIDDEN',
        message: 'Missing admin role',
        fieldErrors: undefined,
      },
    });
  });
});
