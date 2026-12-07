import { createHmac, randomBytes } from 'node:crypto';
import { isIPv4, isIPv6 } from 'node:net';

/**
 * Normalize a client IP for ephemeral rate-limit bucketing (OPUS-02):
 * - Strips optional IPv6 brackets (`[...]`) and zone IDs (`%eth0`).
 * - Expands IPv6 `::` shorthands and converts IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
 *   to canonical dotted IPv4 so IPv4 and IPv4-mapped clients share a single bucket.
 * - Buckets pure IPv6 addresses by their `/64` prefix (first 4 16-bit groups) so
 *   rotating `/128` interface identifiers cannot evade per-client rate limits.
 * - Passes through non-IP synthetic keys unchanged (for unit tests).
 */
export function normalizeClientIpForBucket(raw: string): string {
  let candidate = raw.trim();
  if (!candidate) return candidate;

  // Strip optional RFC 3986 brackets (with optional trailing :port)
  if (candidate.startsWith('[')) {
    const closeIdx = candidate.indexOf(']');
    if (closeIdx > 1) {
      candidate = candidate.slice(1, closeIdx);
    }
  }

  // Strip IPv6 scope/zone identifier (e.g. `fe80::1%eth0`)
  const zoneIdx = candidate.indexOf('%');
  if (zoneIdx >= 0) {
    candidate = candidate.slice(0, zoneIdx);
  }

  const lower = candidate.toLowerCase();
  if (isIPv4(lower)) {
    return lower;
  }

  if (!isIPv6(lower)) {
    return candidate;
  }

  // Expand embedded IPv4 tail if present (e.g. `::ffff:192.0.2.128` -> `::ffff:c000:0280`)
  let v6 = lower;
  const lastColon = v6.lastIndexOf(':');
  if (lastColon >= 0) {
    const tail = v6.slice(lastColon + 1);
    if (tail.includes('.') && isIPv4(tail)) {
      const octets = tail.split('.').map((o) => Number(o));
      const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
      const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
      v6 = `${v6.slice(0, lastColon + 1)}${hi}:${lo}`;
    }
  }

  // Expand `::` shorthand into 8 full 16-bit groups
  let rawGroups: string[];
  if (v6.includes('::')) {
    const [leftRaw, rightRaw] = v6.split('::');
    const left = leftRaw ? leftRaw.split(':') : [];
    const right = rightRaw ? rightRaw.split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 0) return lower;
    rawGroups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    rawGroups = v6.split(':');
  }

  if (rawGroups.length !== 8) {
    return lower;
  }

  const groups = rawGroups.map((g) => parseInt(g, 16).toString(16).padStart(4, '0'));

  // Convert IPv4-mapped IPv6 (`0000:0000:0000:0000:0000:ffff:XXXX:YYYY`) to canonical IPv4
  if (
    groups[0] === '0000' &&
    groups[1] === '0000' &&
    groups[2] === '0000' &&
    groups[3] === '0000' &&
    groups[4] === '0000' &&
    groups[5] === 'ffff'
  ) {
    const hi = parseInt(groups[6]!, 16);
    const lo = parseInt(groups[7]!, 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }

  // Pure IPv6: bucket by /64 prefix (first 4 16-bit groups)
  return `${groups[0]}:${groups[1]}:${groups[2]}:${groups[3]}::/64`;
}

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
    const normalized = normalizeClientIpForBucket(rawKey);
    return createHmac('sha256', this.epochKey).update(normalized).digest('hex').slice(0, 32);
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
