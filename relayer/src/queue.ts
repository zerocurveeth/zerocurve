import { createHmac, randomBytes } from 'node:crypto';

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

export interface LastBroadcastRecord {
  nonce: number;
  txHash: string;
}

export type TxPresenceChecker = (
  txHash: `0x${string}`,
) => Promise<{ found: boolean; nonce?: number; blockNumber?: bigint | null }>;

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
  private lastBroadcast: LastBroadcastRecord | null = null;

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

  private nextFreeNonce(start: number): number {
    let next = start;
    while (this.pendingTxs.has(next)) {
      next += 1;
    }
    return next;
  }

  resolveNextNonce(rpcPendingNonce: number, rpcLatestNonce?: number): number {
    this.pruneConfirmed(rpcLatestNonce);
    const floor = Math.max(rpcPendingNonce, rpcLatestNonce ?? 0);

    if (this.localNextNonce === null || floor >= this.localNextNonce) {
      const next = this.nextFreeNonce(floor);
      this.localNextNonce = next;
      return next;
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
    // G4-06: Advance monotonically and skip any higher nonces still tracked as pending (post-gap recovery)
    this.localNextNonce = this.nextFreeNonce(Math.max(this.localNextNonce ?? 0, usedNonce + 1));
    this.lastCommitAt = now;
    if (meta?.txHash && (!this.lastBroadcast || usedNonce >= this.lastBroadcast.nonce)) {
      this.lastBroadcast = { nonce: usedNonce, txHash: meta.txHash };
    }
  }

  /**
   * OPUS-09: Inspect tracked pending transactions at or above `floor` (including `lastBroadcast`)
   * via `eth_getTransactionByHash` before rolling back a stale nonce. Returns the highest nonce
   * whose broadcast tx is still present in the node's mempool/chain (or indeterminate on RPC error),
   * or `null` if all tracked txs >= `floor` are confirmed absent.
   */
  private async findHighestAlivePendingNonce(
    floor: number,
    checkTx: TxPresenceChecker,
  ): Promise<number | null> {
    const byNonce = new Map<number, string>();
    for (const rec of this.pendingTxs.values()) {
      if (rec.nonce >= floor && rec.txHash) {
        byNonce.set(rec.nonce, rec.txHash);
      }
    }
    if (this.lastBroadcast && this.lastBroadcast.nonce >= floor) {
      byNonce.set(this.lastBroadcast.nonce, this.lastBroadcast.txHash);
    }

    const candidates = Array.from(byNonce.entries()).sort((a, b) => b[0] - a[0]);
    for (const [nonce, txHash] of candidates) {
      try {
        const res = await checkTx(txHash as `0x${string}`);
        if (res.found && (res.nonce === undefined || res.nonce === nonce)) {
          return nonce;
        }
      } catch {
        // Fail closed on RPC error: never blindly roll back onto a nonce whose tx state is unknown
        return nonce;
      }
    }
    return null;
  }

  /**
   * OPUS-09: Safe async nonce resolution that checks `eth_getTransactionByHash` on tracked
   * broadcast tx(s) before reclaiming a stale nonce, preventing blind rollback collisions when
   * an upstream RPC lags on `eth_getTransactionCount('pending')`.
   */
  async resolveNextNonceSafe(
    rpcPendingNonce: number,
    rpcLatestNonce: number | undefined,
    checkTx: TxPresenceChecker,
  ): Promise<number> {
    this.pruneConfirmed(rpcLatestNonce);
    const floor = Math.max(rpcPendingNonce, rpcLatestNonce ?? 0);

    if (this.localNextNonce === null || floor >= this.localNextNonce) {
      const next = this.nextFreeNonce(floor);
      this.localNextNonce = next;
      return next;
    }

    const now = this.nowFn();
    if (this.pendingTxs.size === 0 || now - this.lastCommitAt >= this.nonceStaleMs) {
      const highestAlive = await this.findHighestAlivePendingNonce(floor, checkTx);
      if (highestAlive !== null) {
        for (const nonce of this.pendingTxs.keys()) {
          if (nonce > highestAlive) {
            this.pendingTxs.delete(nonce);
          }
        }
        const safeNext = Math.max(floor, highestAlive + 1);
        this.localNextNonce = safeNext;
        this.lastCommitAt = now;
        return safeNext;
      }

      for (const nonce of this.pendingTxs.keys()) {
        if (nonce >= floor) {
          this.pendingTxs.delete(nonce);
        }
      }
      if (this.lastBroadcast && this.lastBroadcast.nonce >= floor) {
        this.lastBroadcast = null;
      }
      this.localNextNonce = floor;
      return floor;
    }

    return this.localNextNonce;
  }

  /**
   * OPUS-09: Safe async reconciliation after a broadcast error that verifies whether tracked
   * prior broadcasts are still in the mempool/chain before rolling back `localNextNonce`.
   */
  async reconcileAfterBroadcastErrorSafe(
    rpcPendingNonce: number,
    rpcLatestNonce: number | undefined,
    checkTx: TxPresenceChecker,
  ): Promise<void> {
    this.pruneConfirmed(rpcLatestNonce);
    const floor = Math.max(rpcPendingNonce, rpcLatestNonce ?? 0);

    if (this.localNextNonce === null || floor >= this.localNextNonce) {
      this.localNextNonce = floor;
      return;
    }

    const now = this.nowFn();
    if (this.pendingTxs.size === 0 || now - this.lastCommitAt >= this.nonceStaleMs) {
      const highestAlive = await this.findHighestAlivePendingNonce(floor, checkTx);
      if (highestAlive !== null) {
        this.localNextNonce = Math.max(floor, highestAlive + 1);
        this.lastCommitAt = now;
        return;
      }
      this.localNextNonce = floor;
    }
  }

  /**
   * OPUS-09: Safe async timeout reconciliation that checks `eth_getTransactionByHash(txHash)`
   * before reclaiming `nonce`, avoiding nonce reuse if the tx is still present in mempool/chain.
   */
  async markTimedOutSafe(
    nonce: number,
    txHash: `0x${string}`,
    rpcPendingNonce: number,
    rpcLatestNonce: number | undefined,
    checkTx: TxPresenceChecker,
  ): Promise<void> {
    this.pruneConfirmed(rpcLatestNonce);
    const floor = Math.max(rpcPendingNonce, rpcLatestNonce ?? 0);
    if (floor <= nonce) {
      try {
        const res = await checkTx(txHash);
        if (res.found && (res.nonce === undefined || res.nonce === nonce)) {
          this.localNextNonce = Math.max(this.localNextNonce ?? 0, nonce + 1);
          this.lastCommitAt = this.nowFn();
          return;
        }
      } catch {
        // Fail closed on RPC error: preserve monotonic nonce
        this.localNextNonce = Math.max(this.localNextNonce ?? 0, nonce + 1);
        this.lastCommitAt = this.nowFn();
        return;
      }
    }
    this.markTimedOut(nonce, rpcPendingNonce, rpcLatestNonce);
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
      this.localNextNonce = this.nextFreeNonce(floor);
    }
  }

  resetNonce(): void {
    this.localNextNonce = null;
    this.lastCommitAt = 0;
    this.pendingTxs.clear();
    this.lastBroadcast = null;
  }

  getLastBroadcast(): LastBroadcastRecord | null {
    return this.lastBroadcast ? { ...this.lastBroadcast } : null;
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

/**
 * OPUS-01: Ephemeral, FIFO-bounded, zero-PII-logging per-recipient quarantine guard.
 *
 * - Keyed strictly by HMAC-SHA256(lowercase recipient) under a per-boot random 32-byte key
 *   so raw recipient addresses are NEVER held in memory, persisted, or logged.
 * - Strictly bounded to `maxEntries` (default: 4,096) with expired-first then FIFO eviction.
 */
export class EphemeralRecipientGuard {
  private readonly hmacKey: Buffer;
  private readonly entries = new Map<string, number>();
  private readonly nowFn: () => number;
  private readonly maxEntries: number;

  constructor(
    nowOrOptions: (() => number) | { now?: () => number; maxEntries?: number } = () => Date.now(),
  ) {
    this.hmacKey = randomBytes(32);
    if (typeof nowOrOptions === 'function') {
      this.nowFn = nowOrOptions;
      this.maxEntries = DEFAULT_MAX_GUARD_ENTRIES;
    } else {
      this.nowFn = nowOrOptions.now ?? (() => Date.now());
      this.maxEntries = Math.max(1, nowOrOptions.maxEntries ?? DEFAULT_MAX_GUARD_ENTRIES);
    }
  }

  private hmacFor(recipient: string): string {
    return createHmac('sha256', this.hmacKey)
      .update(recipient.trim().toLowerCase())
      .digest('hex');
  }

  private pruneExpired(now: number): void {
    for (const [key, expiresAt] of this.entries) {
      if (expiresAt <= now) {
        this.entries.delete(key);
      }
    }
  }

  isQuarantined(recipient: string): boolean {
    const now = this.nowFn();
    const key = this.hmacFor(recipient);
    const expiresAt = this.entries.get(key);
    if (expiresAt === undefined) return false;
    if (expiresAt <= now) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  quarantine(recipient: string, ttlMs = 3_600_000): void {
    const now = this.nowFn();
    const key = this.hmacFor(recipient);
    if (!this.entries.has(key) && this.entries.size >= this.maxEntries) {
      this.pruneExpired(now);
      if (this.entries.size >= this.maxEntries) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey !== undefined) {
          this.entries.delete(oldestKey);
        }
      }
    }
    this.entries.delete(key);
    this.entries.set(key, now + ttlMs);
  }

  get activeEntryCount(): number {
    this.pruneExpired(this.nowFn());
    return this.entries.size;
  }
}
