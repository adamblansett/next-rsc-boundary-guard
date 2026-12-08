export type Severity = 'critical' | 'high' | 'medium';

export type RuleId =
  | 'RSC-001'
  | 'RSC-002'
  | 'RSC-003'
  | 'RSC-004'
  | 'RSC-005'
  | 'RSC-006'
  | 'RSC-007'
  | 'RSC-008';

export interface RuleDefinition {
  id: RuleId;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
}

export interface ScanFileInput {
  path: string;
  content: string;
}

export interface ScanFinding {
  ruleId: RuleId;
  title: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  message: string;
  remediation: string;
  snippet?: string;
}

export interface ScanSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byRule: Record<RuleId, number>;
}

export interface ScanReport {
  rootDir?: string;
  scannedFiles: number;
  suppressedCount: number;
  findings: ScanFinding[];
  summary: ScanSummary;
}

export interface ScanOptions {
  /** Optional list of rule IDs to enable. Defaults to all rules. */
  rules?: readonly RuleId[];
}

export interface ScanProjectOptions extends ScanOptions {
  /** Additional directory names to ignore beyond defaults. */
  ignoreDirs?: readonly string[];
  /** File extensions to scan (defaults to .ts, .tsx, .js, .jsx, .mts, .cts, .mjs, .cjs). */
  extensions?: readonly string[];
}

export type RscSerializationIssueKind =
  | 'function'
  | 'bigint'
  | 'symbol'
  | 'date'
  | 'map'
  | 'set'
  | 'regexp'
  | 'error'
  | 'promise'
  | 'class-instance'
  | 'circular';

export interface RscSerializationIssue {
  path: string;
  kind: RscSerializationIssueKind;
  message: string;
}

export interface RscSerializationReport {
  serializable: boolean;
  issues: RscSerializationIssue[];
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAt: number;
  retryAfterMs: number;
}

export interface RateLimiterLike {
  check(key: string): RateLimitResult | Promise<RateLimitResult>;
}

export interface StandardSchemaV1Issue {
  readonly message: string;
  readonly path?: ReadonlyArray<PropertyKey | { readonly key: PropertyKey }>;
}

export type StandardSchemaV1Result<Output> =
  | { readonly value: Output; readonly issues?: undefined }
  | { readonly issues: ReadonlyArray<StandardSchemaV1Issue> };

export interface StandardSchemaV1<Input = unknown, Output = Input> {
  readonly '~standard': {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (
      value: unknown,
    ) => StandardSchemaV1Result<Output> | Promise<StandardSchemaV1Result<Output>>;
  };
}

export type ValidatorFnResult<Output> =
  | { ok: true; data: Output }
  | { ok: false; message?: string; fieldErrors?: Record<string, string[]> }
  | { success: true; data: Output }
  | { success: false; message?: string; fieldErrors?: Record<string, string[]> }
  | Output;

export type InputValidator<Input = unknown, Output = Input> =
  | StandardSchemaV1<Input, Output>
  | ((rawInput: unknown) => ValidatorFnResult<Output> | Promise<ValidatorFnResult<Output>>);

export type ActionErrorCode =
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'RATE_LIMITED'
  | 'VALIDATION_ERROR'
  | 'SERIALIZATION_ERROR'
  | 'INTERNAL_ERROR'
  | 'ACTION_ERROR';

export interface ActionErrorPayload {
  code: ActionErrorCode | (string & {});
  message: string;
  fieldErrors?: Record<string, string[]>;
}

export type ServerActionResult<TData> =
  | { ok: true; data: TData }
  | { ok: false; error: ActionErrorPayload };

export interface GuardedServerActionContext<TInput, TAuth> {
  input: TInput;
  auth: TAuth;
}

export interface CreateGuardedServerActionOptions<
  TInput = unknown,
  TOutput = unknown,
  TAuth = unknown,
> {
  requireAuth?: (ctx: { rawInput: unknown }) => TAuth | null | undefined | false | Promise<TAuth | null | undefined | false>;
  rateLimiter?: RateLimiterLike;
  rateLimitKey?: (ctx: { rawInput: unknown; auth: TAuth }) => string | Promise<string>;
  inputSchema?: InputValidator<unknown, TInput>;
  handler: (ctx: GuardedServerActionContext<TInput, TAuth>) => TOutput | Promise<TOutput>;
  onError?: (error: unknown) => void;
}
