import type { RateLimitResult, RateLimiterLike } from '../types.js';

export interface MemoryRateLimiterOptions {
  /** Maximum number of allowed requests within the sliding window. */
  maxRequests: number;
  /** Window duration in milliseconds. */
  windowMs: number;
  /** Optional clock override for deterministic tests. */
  now?: () => number;
}

/**
 * In-memory sliding-window rate limiter with zero external dependencies.
 */
export class MemoryRateLimiter implements RateLimiterLike {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly now: () => number;
  private readonly hits = new Map<string, number[]>();

  constructor(options: MemoryRateLimiterOptions) {
    if (!Number.isFinite(options.maxRequests) || options.maxRequests < 1) {
      throw new RangeError('MemoryRateLimiter requires maxRequests >= 1.');
    }
    if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
      throw new RangeError('MemoryRateLimiter requires windowMs > 0.');
    }
    this.maxRequests = Math.floor(options.maxRequests);
    this.windowMs = options.windowMs;
    this.now = options.now ?? (() => Date.now());
  }

  check(key: string): RateLimitResult {
    const currentTime = this.now();
    const cutoff = currentTime - this.windowMs;
    const existing = this.hits.get(key) ?? [];
    const active = existing.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      this.hits.set(key, active);
      const oldest = active[0] ?? currentTime;
      const resetAt = oldest + this.windowMs;
      return {
        allowed: false,
        limit: this.maxRequests,
        remaining: 0,
        resetAt,
        retryAfterMs: Math.max(0, resetAt - currentTime),
      };
    }

    active.push(currentTime);
    this.hits.set(key, active);
    const oldest = active[0] ?? currentTime;
    return {
      allowed: true,
      limit: this.maxRequests,
      remaining: Math.max(0, this.maxRequests - active.length),
      resetAt: oldest + this.windowMs,
      retryAfterMs: 0,
    };
  }

  reset(key?: string): void {
    if (key === undefined) {
      this.hits.clear();
    } else {
      this.hits.delete(key);
    }
  }

  size(): number {
    return this.hits.size;
  }
}
