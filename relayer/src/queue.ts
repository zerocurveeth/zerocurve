const DEFAULT_NONCE_STALE_MS = 60_000;
const MAX_PENDING_TX_ENTRIES = 256;
const DEFAULT_MAX_GUARD_ENTRIES = 4096;

export interface NonceQueueOptions {
  nonceStaleMs?: number;
  now?: () => number;
}

export interface PendingTxRecord {
  nonce: number;
  txHash?: string;
  maxFeePerGas?: bigint;
  submittedAt: number;
}

/**
 * Strict FIFO async serialization queue + monotonic local nonce tracker with
 * safe mempool-drop reconciliation (B-02 / R2-05) and graceful shutdown draining (B-07).
 * Ensures concurrent withdrawal submissions never collide on EVM account nonces
 * and never permanently deadlock if a transaction is evicted from the mempool.
 */
export class NonceQueue {
  private tail: Promise<void> = Promise.resolve();
  private localNextNonce: number | null = null;
  private lastCommitAt = 0;
  private readonly nonceStaleMs: number;
  private readonly nowFn: () => number;
  private readonly pendingTxs = new Map<number, PendingTxRecord>();

  constructor(options?: NonceQueueOptions) {
    this.nonceStaleMs = Math.max(1_000, options?.nonceStaleMs ?? DEFAULT_NONCE_STALE_MS);
    this.nowFn = options?.now ?? (() => Date.now());
  }

  async runExclusive<T>(task: () => Promise<T>): Promise<T> {
    const previous = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((resolve) => {
      release = resolve;
    });

    await previous;
    try {
      return await task();
    } finally {
      release();
    }
  }

  /** Wait until all currently queued exclusive tasks have finished (for graceful shutdown). */
  async drain(): Promise<void> {
    await this.tail;
  }

  private pruneConfirmed(rpcLatestNonce?: number): void {
    if (rpcLatestNonce === undefined) return;
    for (const nonce of this.pendingTxs.keys()) {
      if (nonce < rpcLatestNonce) {
        this.pendingTxs.delete(nonce);
      }
    }
  }

  resolveNextNonce(rpcPendingNonce: number, rpcLatestNonce?: number): number {
    this.pruneConfirmed(rpcLatestNonce);
    const floor = Math.max(rpcPendingNonce, rpcLatestNonce ?? 0);

    if (this.localNextNonce === null || floor >= this.localNextNonce) {
      this.localNextNonce = floor;
      return floor;
    }

    // rpcPendingNonce < localNextNonce:
    // If the upstream mempool no longer reports our previously broadcast tx past `nonceStaleMs`,
    // the tx was evicted/dropped; resync to `floor` so future withdrawals do not jam behind a gap.
    const now = this.nowFn();
    if (this.pendingTxs.size === 0 || now - this.lastCommitAt >= this.nonceStaleMs) {
      for (const nonce of this.pendingTxs.keys()) {
        if (nonce >= floor) {
          this.pendingTxs.delete(nonce);
        }
      }
      this.localNextNonce = floor;
      return floor;
    }

    return this.localNextNonce;
  }

  commitNonce(
    usedNonce: number,
    meta?: { txHash?: string; maxFeePerGas?: bigint },
  ): void {
    const now = this.nowFn();
    this.localNextNonce = usedNonce + 1;
    this.lastCommitAt = now;

    if (this.pendingTxs.size >= MAX_PENDING_TX_ENTRIES) {
      const oldestNonce = this.pendingTxs.keys().next().value;
      if (oldestNonce !== undefined) {
        this.pendingTxs.delete(oldestNonce);
      }
    }
    this.pendingTxs.set(usedNonce, {
      nonce: usedNonce,
      txHash: meta?.txHash,
      maxFeePerGas: meta?.maxFeePerGas,
      submittedAt: now,
    });
  }

  /**
   * Reconcile nonce state after a broadcast error WITHOUT blindly clearing prior committed nonces
   * (prevents nonce collisions against load-balanced RPC backends, R2-05).
   */
  reconcileAfterBroadcastError(rpcPendingNonce: number, rpcLatestNonce?: number): void {
    this.pruneConfirmed(rpcLatestNonce);
    const floor = Math.max(rpcPendingNonce, rpcLatestNonce ?? 0);

    if (this.localNextNonce === null || floor >= this.localNextNonce) {
      this.localNextNonce = floor;
      return;
    }

    const now = this.nowFn();
    if (this.pendingTxs.size === 0 || now - this.lastCommitAt >= this.nonceStaleMs) {
      this.localNextNonce = floor;
    }
  }

  markConfirmed(nonce: number): void {
    this.pendingTxs.delete(nonce);
  }

  /**
   * Called when an in-flight tx fails to confirm within `txConfirmTimeoutMs`.
   * Reclaims the dropped nonce if the RPC mempool no longer sees it pending.
   */
  markTimedOut(nonce: number, rpcPendingNonce: number, rpcLatestNonce?: number): void {
    this.pendingTxs.delete(nonce);
    this.pruneConfirmed(rpcLatestNonce);
    const floor = Math.max(rpcPendingNonce, rpcLatestNonce ?? 0);
    if (floor <= nonce) {
      this.localNextNonce = floor;
    }
  }

  resetNonce(): void {
    this.localNextNonce = null;
    this.lastCommitAt = 0;
    this.pendingTxs.clear();
  }

  get trackedPendingCount(): number {
    return this.pendingTxs.size;
  }
}

export type NullifierGuardState = 'in_flight' | 'confirmed' | 'quarantined';

export type NullifierAcquireResult =
  | { ok: true }
  | {
      ok: false;
      reason:
        | 'nullifier_in_flight'
        | 'nullifier_quarantined'
        | 'nullifier_spent'
        | 'guard_capacity';
    };

interface GuardEntry {
  state: NullifierGuardState;
  expiresAt: number;
}

/**
 * Ephemeral in-memory nullifier guard tracking in-flight broadcasts, confirmed spends,
 * and quarantined failed/reverted nullifiers (R2-01, R2-05, B-07).
 *
 * - Never persisted to disk and never logged.
 * - Strictly bounded in memory without `.clear()` wipes: expired entries are pruned first,
 *   then oldest settled/quarantined entries are FIFO-evicted; if all slots are actively in-flight,
 *   new acquisitions fail closed instead of dropping active in-flight locks.
 */
export class EphemeralNullifierGuard {
  private readonly entries = new Map<string, GuardEntry>();
  private readonly nowFn: () => number;
  private readonly maxEntries: number;

  constructor(
    nowOrOptions: (() => number) | { now?: () => number; maxEntries?: number } = () => Date.now(),
  ) {
    if (typeof nowOrOptions === 'function') {
      this.nowFn = nowOrOptions;
      this.maxEntries = DEFAULT_MAX_GUARD_ENTRIES;
    } else {
      this.nowFn = nowOrOptions.now ?? (() => Date.now());
      this.maxEntries = Math.max(1, nowOrOptions.maxEntries ?? DEFAULT_MAX_GUARD_ENTRIES);
    }
  }

  private keyFor(poolAddress: string, nullifierHash: string): string {
    return `${poolAddress.toLowerCase()}:${nullifierHash.toLowerCase()}`;
  }

  private pruneExpired(now: number): void {
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= now) {
        this.entries.delete(key);
      }
    }
  }

  private ensureCapacityForInsert(keyToInsert: string, now: number): boolean {
    if (this.entries.has(keyToInsert) || this.entries.size < this.maxEntries) {
      return true;
    }
    this.pruneExpired(now);
    if (this.entries.size < this.maxEntries) {
      return true;
    }
    // Evict the oldest non-in-flight entry (FIFO insertion order) so active in-flight locks are never wiped
    for (const [key, entry] of this.entries) {
      if (entry.state !== 'in_flight') {
        this.entries.delete(key);
        return true;
      }
    }
    return false;
  }

  tryAcquire(
    poolAddress: string,
    nullifierHash: string,
    ttlMs = 600_000,
  ): NullifierAcquireResult {
    const now = this.nowFn();
    this.pruneExpired(now);
    const key = this.keyFor(poolAddress, nullifierHash);
    const existing = this.entries.get(key);
    if (existing !== undefined && existing.expiresAt > now) {
      if (existing.state === 'confirmed') {
        return { ok: false, reason: 'nullifier_spent' };
      }
      if (existing.state === 'quarantined') {
        return { ok: false, reason: 'nullifier_quarantined' };
      }
      return { ok: false, reason: 'nullifier_in_flight' };
    }

    if (!this.ensureCapacityForInsert(key, now)) {
      return { ok: false, reason: 'guard_capacity' };
    }

    this.entries.set(key, { state: 'in_flight', expiresAt: now + ttlMs });
    return { ok: true };
  }

  markInFlight(poolAddress: string, nullifierHash: string, ttlMs = 600_000): void {
    const now = this.nowFn();
    const key = this.keyFor(poolAddress, nullifierHash);
    if (!this.ensureCapacityForInsert(key, now)) return;
    this.entries.delete(key);
    this.entries.set(key, { state: 'in_flight', expiresAt: now + ttlMs });
  }

  markConfirmed(poolAddress: string, nullifierHash: string, ttlMs = 3_600_000): void {
    const now = this.nowFn();
    const key = this.keyFor(poolAddress, nullifierHash);
    if (!this.ensureCapacityForInsert(key, now)) return;
    this.entries.delete(key);
    this.entries.set(key, { state: 'confirmed', expiresAt: now + ttlMs });
  }

  quarantine(poolAddress: string, nullifierHash: string, ttlMs = 3_600_000): void {
    const now = this.nowFn();
    const key = this.keyFor(poolAddress, nullifierHash);
    if (!this.ensureCapacityForInsert(key, now)) return;
    this.entries.delete(key);
    this.entries.set(key, { state: 'quarantined', expiresAt: now + ttlMs });
  }

  release(poolAddress: string, nullifierHash: string): void {
    const key = this.keyFor(poolAddress, nullifierHash);
    const existing = this.entries.get(key);
    // Only release active pre-broadcast in_flight locks; never clear confirmed or quarantined entries
    if (existing?.state === 'in_flight') {
      this.entries.delete(key);
    }
  }

  get activeEntryCount(): number {
    this.pruneExpired(this.nowFn());
    return this.entries.size;
  }
}
