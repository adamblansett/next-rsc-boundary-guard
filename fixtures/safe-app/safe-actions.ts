'use server';

import {
  createGuardedServerAction,
  MemoryRateLimiter,
} from '@adamblansett/next-rsc-boundary-guard/server-actions';

const limiter = new MemoryRateLimiter({ maxRequests: 10, windowMs: 60_000 });

export const updateDisplayName = createGuardedServerAction({
  requireAuth: async () => ({ userId: 'user_123' }),
  rateLimiter: limiter,
  inputSchema: (raw: unknown) => {
    if (
      typeof raw !== 'object' ||
      raw === null ||
      typeof (raw as Record<string, unknown>).name !== 'string'
    ) {
      return { ok: false, message: 'Invalid name' };
    }
    return { ok: true, data: { name: (raw as { name: string }).name.trim() } };
  },
  handler: async ({ input, auth }) => {
    return {
      userId: auth.userId,
      name: input.name,
      updatedAtIso: new Date().toISOString(),
    };
  },
});
