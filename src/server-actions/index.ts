import { MemoryRateLimiter } from '../runtime/rate-limiter.js';
import {
  assertRscSerializable,
  inspectRscSerialization,
  RscSerializationError,
} from '../runtime/serialization.js';
import type {
  ActionErrorPayload,
  CreateGuardedServerActionOptions,
  InputValidator,
  ServerActionResult,
  StandardSchemaV1,
  StandardSchemaV1Issue,
} from '../types.js';

export {
  MemoryRateLimiter,
  assertRscSerializable,
  inspectRscSerialization,
  RscSerializationError,
};

export class ServerActionError extends Error {
  readonly code: string;
  readonly fieldErrors?: Record<string, string[]>;

  constructor(code: string, message: string, fieldErrors?: Record<string, string[]>) {
    super(message);
    this.name = 'ServerActionError';
    this.code = code;
    this.fieldErrors = fieldErrors;
  }
}

function isStandardSchema<Input, Output>(
  schema: InputValidator<Input, Output>,
): schema is StandardSchemaV1<Input, Output> {
  return (
    typeof schema === 'object' &&
    schema !== null &&
    '~standard' in schema &&
    typeof schema['~standard']?.validate === 'function'
  );
}

function formatStandardIssues(
  issues: ReadonlyArray<StandardSchemaV1Issue>,
): { message: string; fieldErrors?: Record<string, string[]> } {
  const fieldErrors: Record<string, string[]> = {};
  for (const issue of issues) {
    const pathSegments = issue.path ?? [];
    const key =
      pathSegments.length > 0
        ? pathSegments
            .map((segment) => {
              if (typeof segment === 'object' && segment !== null && 'key' in segment) {
                return String(segment.key);
              }
              return String(segment);
            })
            .join('.')
        : '_root';
    const existing = fieldErrors[key] ?? [];
    existing.push(issue.message);
    fieldErrors[key] = existing;
  }

  const firstMessage = issues[0]?.message ?? 'Input validation failed.';
  return {
    message: firstMessage,
    fieldErrors: Object.keys(fieldErrors).length > 0 ? fieldErrors : undefined,
  };
}

async function runInputValidation<TInput>(
  validator: InputValidator<unknown, TInput>,
  rawInput: unknown,
): Promise<
  | { valid: true; value: TInput }
  | { valid: false; error: ActionErrorPayload }
> {
  if (isStandardSchema(validator)) {
    const result = await validator['~standard'].validate(rawInput);
    if (result.issues && result.issues.length > 0) {
      const formatted = formatStandardIssues(result.issues);
      return {
        valid: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: formatted.message,
          fieldErrors: formatted.fieldErrors,
        },
      };
    }
    if ('value' in result) {
      return { valid: true, value: result.value };
    }
    return {
      valid: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Input validation failed.',
      },
    };
  }

  try {
    const result = await validator(rawInput);
    if (typeof result === 'object' && result !== null) {
      const record = result as Record<string, unknown>;
      if (record.ok === false || record.success === false) {
        const message =
          typeof record.message === 'string' && record.message.length > 0
            ? record.message
            : 'Input validation failed.';
        const fieldErrors =
          typeof record.fieldErrors === 'object' && record.fieldErrors !== null
            ? (record.fieldErrors as Record<string, string[]>)
            : undefined;
        return {
          valid: false,
          error: {
            code: 'VALIDATION_ERROR',
            message,
            fieldErrors,
          },
        };
      }
      if ((record.ok === true || record.success === true) && 'data' in record) {
        return { valid: true, value: record.data as TInput };
      }
    }
    return { valid: true, value: result as TInput };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Input validation failed.';
    return {
      valid: false,
      error: {
        code: 'VALIDATION_ERROR',
        message,
      },
    };
  }
}

function inferDefaultRateLimitKey(auth: unknown): string {
  if (typeof auth === 'object' && auth !== null) {
    const record = auth as Record<string, unknown>;
    const candidate = record.userId ?? record.id ?? record.sub;
    if (typeof candidate === 'string' || typeof candidate === 'number') {
      return String(candidate);
    }
  }
  return 'global';
}

export function createGuardedServerAction<
  TInput = unknown,
  TOutput = unknown,
  TAuth = unknown,
>(
  options: CreateGuardedServerActionOptions<TInput, TOutput, TAuth>,
): (rawInput?: unknown) => Promise<ServerActionResult<TOutput>> {
  return async (rawInput?: unknown): Promise<ServerActionResult<TOutput>> => {
    let authResult: TAuth = undefined as TAuth;

    if (options.requireAuth) {
      try {
        const verified = await options.requireAuth({ rawInput });
        if (verified === null || verified === undefined || verified === false) {
          return {
            ok: false,
            error: {
              code: 'UNAUTHORIZED',
              message: 'Authentication required.',
            },
          };
        }
        authResult = verified;
      } catch (err) {
        options.onError?.(err);
        return {
          ok: false,
          error: {
            code: 'UNAUTHORIZED',
            message: 'Authentication required.',
          },
        };
      }
    }

    if (options.rateLimiter) {
      try {
        const key = options.rateLimitKey
          ? await options.rateLimitKey({ rawInput, auth: authResult })
          : inferDefaultRateLimitKey(authResult);
        const limitStatus = await options.rateLimiter.check(key);
        if (!limitStatus.allowed) {
          return {
            ok: false,
            error: {
              code: 'RATE_LIMITED',
              message: 'Rate limit exceeded. Please try again later.',
            },
          };
        }
      } catch (err) {
        options.onError?.(err);
        return {
          ok: false,
          error: {
            code: 'INTERNAL_ERROR',
            message: 'Rate limiter check failed.',
          },
        };
      }
    }

    let validatedInput = rawInput as TInput;
    if (options.inputSchema) {
      const validation = await runInputValidation(options.inputSchema, rawInput);
      if (!validation.valid) {
        return {
          ok: false,
          error: validation.error,
        };
      }
      validatedInput = validation.value;
    }

    try {
      const output = await options.handler({
        input: validatedInput,
        auth: authResult,
      });

      const serializationReport = inspectRscSerialization(output);
      if (!serializationReport.serializable) {
        const summary = serializationReport.issues
          .map((issue) => `${issue.path} (${issue.kind})`)
          .join(', ');
        options.onError?.(
          new RscSerializationError(`Server Action output is not RSC-serializable: ${summary}`, serializationReport.issues),
        );
        return {
          ok: false,
          error: {
            code: 'SERIALIZATION_ERROR',
            message: `Server Action output contains non-serializable values: ${summary}`,
          },
        };
      }

      return {
        ok: true,
        data: output,
      };
    } catch (err) {
      if (err instanceof ServerActionError) {
        return {
          ok: false,
          error: {
            code: err.code,
            message: err.message,
            fieldErrors: err.fieldErrors,
          },
        };
      }
      options.onError?.(err);
      return {
        ok: false,
        error: {
          code: 'INTERNAL_ERROR',
          message: 'An unexpected server action error occurred.',
        },
      };
    }
  };
}
