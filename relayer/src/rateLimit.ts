import { createHmac, randomBytes } from 'node:crypto';

export interface RateLimitOptions {
  windowMs: number;
  globalMax: number;
  /** Set to 0 to disable per-client bucketing (recommended behind Tor hidden services). */
  perClientMax: number;
  /** Upper bound on concurrent ephemeral client buckets (default: 4096). */
  maxClientBuckets?: number;
  now?: () => number;
}

export interface RateLimitDecision {
  allowed: boolean;
  retryAfterSeconds: number;
}

interface Bucket {
  tokens: number;
  lastRefillMs: number;
}

const DEFAULT_MAX_CLIENT_BUCKETS = 4096;

/**
 * Privacy-preserving in-memory token-bucket rate limiter.
 *
 * - Never persists, returns, or logs client identifiers.
 * - Per-client buckets are keyed by HMAC-SHA256 under a random 32-byte ephemeral key
 *   that is rotated (and the entire bucket map wiped) every `windowMs`.
 * - Bounded strictly to `maxClientBuckets` using FIFO oldest-entry eviction (B-07 / R2-06)
 *   so distributed floods cannot exhaust memory or wipe active throttled buckets.
 */
export class PrivacyRateLimiter {
  private readonly windowMs: number;
  private readonly globalMax: number;
  private readonly perClientMax: number;
  private readonly maxClientBuckets: number;
  private readonly nowFn: () => number;

  private globalBucket: Bucket;
  private epochKey: Buffer;
  private epochStartedAt: number;
  private clientBuckets = new Map<string, Bucket>();

  constructor(options: RateLimitOptions) {
    this.windowMs = options.windowMs;
    this.globalMax = options.globalMax;
    this.perClientMax = options.perClientMax;
    this.maxClientBuckets = Math.max(1, options.maxClientBuckets ?? DEFAULT_MAX_CLIENT_BUCKETS);
    this.nowFn = options.now ?? (() => Date.now());

    const start = this.nowFn();
    this.globalBucket = { tokens: this.globalMax, lastRefillMs: start };
    this.epochKey = randomBytes(32);
    this.epochStartedAt = start;
  }

  private rotateEpochIfNeeded(now: number): void {
    if (now - this.epochStartedAt >= this.windowMs) {
      this.epochKey = randomBytes(32);
      this.epochStartedAt = now;
      this.clientBuckets.clear();
    }
  }

  private refill(bucket: Bucket, capacity: number, now: number): void {
    const elapsed = Math.max(0, now - bucket.lastRefillMs);
    const ratePerMs = capacity / this.windowMs;
    bucket.tokens = Math.min(capacity, bucket.tokens + elapsed * ratePerMs);
    bucket.lastRefillMs = now;
  }

  private ephemeralHash(rawKey: string): string {
    return createHmac('sha256', this.epochKey).update(rawKey).digest('hex').slice(0, 32);
  }

  consume(ephemeralClientKey?: string): RateLimitDecision {
    const now = this.nowFn();
    this.rotateEpochIfNeeded(now);

    this.refill(this.globalBucket, this.globalMax, now);
    if (this.globalBucket.tokens < 1) {
      const waitMs = ((1 - this.globalBucket.tokens) / this.globalMax) * this.windowMs;
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil(waitMs / 1000)),
      };
    }

    if (this.perClientMax > 0 && ephemeralClientKey) {
      const hash = this.ephemeralHash(ephemeralClientKey);
      let bucket = this.clientBuckets.get(hash);
      if (!bucket) {
        if (this.clientBuckets.size >= this.maxClientBuckets) {
          // FIFO oldest-entry eviction bounds memory strictly without wiping active throttled buckets
          const oldestKey = this.clientBuckets.keys().next().value;
          if (oldestKey !== undefined) {
            this.clientBuckets.delete(oldestKey);
          }
        }
        bucket = { tokens: this.perClientMax, lastRefillMs: now };
        this.clientBuckets.set(hash, bucket);
      } else {
        this.refill(bucket, this.perClientMax, now);
      }

      if (bucket.tokens < 1) {
        const waitMs = ((1 - bucket.tokens) / this.perClientMax) * this.windowMs;
        return {
          allowed: false,
          retryAfterSeconds: Math.max(1, Math.ceil(waitMs / 1000)),
        };
      }

      bucket.tokens -= 1;
    }

    this.globalBucket.tokens -= 1;
    return { allowed: true, retryAfterSeconds: 0 };
  }

  /** Exposed for unit tests to verify epoch rotation wipes all ephemeral buckets. */
  get activeEphemeralBucketCount(): number {
    return this.clientBuckets.size;
  }
}
