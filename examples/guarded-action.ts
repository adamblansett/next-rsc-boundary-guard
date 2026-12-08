'use server';

import {
  inspectRscSerialization,
  type StandardSchemaV1,
} from '@adamblansett/next-rsc-boundary-guard';
import {
  createGuardedServerAction,
  MemoryRateLimiter,
  ServerActionError,
} from '@adamblansett/next-rsc-boundary-guard/server-actions';

interface UpdateProfileInput {
  displayName: string;
  bio?: string;
}

interface UpdateProfileOutput {
  userId: string;
  displayName: string;
  bio: string;
  updatedAtIso: string;
}

interface SessionUser {
  userId: string;
  role: 'member' | 'admin';
}

// 1. In-memory sliding-window rate limiter (zero dependencies).
//    In production multi-instance deployments, swap in any RateLimiterLike adapter (e.g. Redis).
const profileRateLimiter = new MemoryRateLimiter({
  maxRequests: 20,
  windowMs: 60_000,
});

// 2. Standard Schema v1 (~standard) validator — compatible with Zod, Valibot, ArkType, or custom schemas.
const UpdateProfileSchema: StandardSchemaV1<unknown, UpdateProfileInput> = {
  '~standard': {
    version: 1,
    vendor: 'example-validator',
    validate(value) {
      if (typeof value !== 'object' || value === null) {
        return { issues: [{ message: 'Expected an object payload.' }] };
      }
      const record = value as Record<string, unknown>;
      const displayName = typeof record.displayName === 'string' ? record.displayName.trim() : '';
      if (displayName.length < 2 || displayName.length > 60) {
        return {
          issues: [
            {
              message: 'Display name must be between 2 and 60 characters.',
              path: ['displayName'],
            },
          ],
        };
      }
      const bio = typeof record.bio === 'string' ? record.bio.trim() : '';
      if (bio.length > 280) {
        return {
          issues: [{ message: 'Bio must be 280 characters or fewer.', path: ['bio'] }],
        };
      }
      return { value: { displayName, bio } };
    },
  },
};

async function getCurrentSession(): Promise<SessionUser | null> {
  // Replace with your real session lookup (e.g. cookies()/headers()/Auth.js).
  return { userId: 'usr_demo_123', role: 'member' };
}

// 3. Guarded Server Action: enforces Auth -> Rate Limit -> Input Validation -> Serialization Check.
export const updateProfileAction = createGuardedServerAction<
  UpdateProfileInput,
  UpdateProfileOutput,
  SessionUser
>({
  requireAuth: async () => getCurrentSession(),
  rateLimiter: profileRateLimiter,
  rateLimitKey: ({ auth }) => `profile:${auth.userId}`,
  inputSchema: UpdateProfileSchema,
  handler: async ({ input, auth }) => {
    if (input.displayName.toLowerCase() === 'system') {
      throw new ServerActionError('FORBIDDEN', 'Reserved display name.', {
        displayName: ['Choose a non-reserved display name.'],
      });
    }

    // Build a plain JSON-safe DTO (ISO timestamp string instead of a raw Date instance).
    const payload: UpdateProfileOutput = {
      userId: auth.userId,
      displayName: input.displayName,
      bio: input.bio ?? '',
      updatedAtIso: new Date().toISOString(),
    };

    // 4. Optional pre-return serializability inspection (createGuardedServerAction also
    //    automatically checks the returned payload and blocks non-serializable values).
    const serializationCheck = inspectRscSerialization(payload);
    if (!serializationCheck.serializable) {
      throw new ServerActionError(
        'SERIALIZATION_ERROR',
        'Response payload contains non-serializable values.',
      );
    }

    return payload;
  },
  onError: (error) => {
    console.error('[updateProfileAction] internal failure:', error);
  },
});
