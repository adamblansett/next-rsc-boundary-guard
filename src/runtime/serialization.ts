import type { RscSerializationIssue, RscSerializationReport } from '../types.js';

export class RscSerializationError extends Error {
  readonly issues: RscSerializationIssue[];

  constructor(message: string, issues: RscSerializationIssue[]) {
    super(message);
    this.name = 'RscSerializationError';
    this.issues = issues;
  }
}

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function inspectValue(
  value: unknown,
  currentPath: string,
  ancestors: Set<object>,
  issues: RscSerializationIssue[],
): void {
  if (value === null || value === undefined) {
    return;
  }

  const valueType = typeof value;
  if (valueType === 'string' || valueType === 'number' || valueType === 'boolean') {
    return;
  }

  if (valueType === 'function') {
    issues.push({
      path: currentPath,
      kind: 'function',
      message: `Non-serializable function at ${currentPath}.`,
    });
    return;
  }

  if (valueType === 'bigint') {
    issues.push({
      path: currentPath,
      kind: 'bigint',
      message: `Non-serializable BigInt at ${currentPath}. Convert to string or number before crossing the RSC boundary.`,
    });
    return;
  }

  if (valueType === 'symbol') {
    issues.push({
      path: currentPath,
      kind: 'symbol',
      message: `Non-serializable Symbol at ${currentPath}.`,
    });
    return;
  }

  if (valueType !== 'object') {
    return;
  }

  const obj = value as object;

  if (ancestors.has(obj)) {
    issues.push({
      path: currentPath,
      kind: 'circular',
      message: `Circular object reference detected at ${currentPath}.`,
    });
    return;
  }

  if (obj instanceof Date) {
    issues.push({
      path: currentPath,
      kind: 'date',
      message: `Non-serializable Date instance at ${currentPath}. Serialize as an ISO-8601 string or epoch timestamp.`,
    });
    return;
  }

  if (obj instanceof Map) {
    issues.push({
      path: currentPath,
      kind: 'map',
      message: `Non-serializable Map instance at ${currentPath}. Convert via Object.fromEntries() or an array of tuples.`,
    });
    return;
  }

  if (obj instanceof Set) {
    issues.push({
      path: currentPath,
      kind: 'set',
      message: `Non-serializable Set instance at ${currentPath}. Convert via Array.from().`,
    });
    return;
  }

  if (obj instanceof RegExp) {
    issues.push({
      path: currentPath,
      kind: 'regexp',
      message: `Non-serializable RegExp instance at ${currentPath}.`,
    });
    return;
  }

  if (obj instanceof Error) {
    issues.push({
      path: currentPath,
      kind: 'error',
      message: `Non-serializable Error instance at ${currentPath}. Return a safe plain { code, message } DTO instead.`,
    });
    return;
  }

  if (obj instanceof Promise) {
    issues.push({
      path: currentPath,
      kind: 'promise',
      message: `Unawaited Promise at ${currentPath}. Await promises or use plain serializable values.`,
    });
    return;
  }

  ancestors.add(obj);
  try {
    if (Array.isArray(obj)) {
      for (let i = 0; i < obj.length; i += 1) {
        inspectValue(obj[i], `${currentPath}[${i}]`, ancestors, issues);
      }
      return;
    }

    if (!isPlainObject(obj)) {
      const ctorName = obj.constructor?.name ?? 'ClassInstance';
      issues.push({
        path: currentPath,
        kind: 'class-instance',
        message: `Non-serializable class instance (${ctorName}) at ${currentPath}. Convert to a plain object.`,
      });
      return;
    }

    const record = obj as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      const childPath = /^[A-Za-z_$][\w$]*$/.test(key)
        ? `${currentPath}.${key}`
        : `${currentPath}[${JSON.stringify(key)}]`;
      inspectValue(record[key], childPath, ancestors, issues);
    }
  } finally {
    ancestors.delete(obj);
  }
}

export function inspectRscSerialization(value: unknown): RscSerializationReport {
  const issues: RscSerializationIssue[] = [];
  inspectValue(value, '$', new Set<object>(), issues);
  return {
    serializable: issues.length === 0,
    issues,
  };
}

export function assertRscSerializable<T>(value: T, label = 'RSC boundary value'): T {
  const report = inspectRscSerialization(value);
  if (!report.serializable) {
    const details = report.issues.map((issue) => `${issue.path} (${issue.kind})`).join(', ');
    throw new RscSerializationError(
      `${label} is not RSC-serializable: ${details}`,
      report.issues,
    );
  }
  return value;
}
