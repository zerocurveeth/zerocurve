/**
 * Strict FIFO async serialization queue + monotonic local nonce tracker.
 * Ensures concurrent withdrawal submissions never collide on EVM account nonces.
 */
export class NonceQueue {
  private tail: Promise<void> = Promise.resolve();
  private localNextNonce: number | null = null;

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

  resolveNextNonce(rpcPendingNonce: number): number {
    if (this.localNextNonce === null || rpcPendingNonce > this.localNextNonce) {
      return rpcPendingNonce;
    }
    return this.localNextNonce;
  }

  commitNonce(usedNonce: number): void {
    this.localNextNonce = usedNonce + 1;
  }

  resetNonce(): void {
    this.localNextNonce = null;
  }
}

const MAX_GUARD_ENTRIES = 4096;

/**
 * Ephemeral in-memory nullifier guard preventing concurrent or pre-block replay
 * before a freshly broadcast withdrawal is mined.
 * Never persisted to disk and never logged.
 */
export class EphemeralNullifierGuard {
  private readonly entries = new Map<string, number>();
  private readonly nowFn: () => number;

  constructor(nowFn: () => number = () => Date.now()) {
    this.nowFn = nowFn;
  }

  private prune(now: number): void {
    for (const [key, expiresAt] of this.entries) {
      if (expiresAt <= now) {
        this.entries.delete(key);
      }
    }
    if (this.entries.size >= MAX_GUARD_ENTRIES) {
      this.entries.clear();
    }
  }

  tryAcquire(poolAddress: string, nullifierHash: string, ttlMs = 120_000): boolean {
    const now = this.nowFn();
    this.prune(now);
    const key = `${poolAddress.toLowerCase()}:${nullifierHash.toLowerCase()}`;
    const existing = this.entries.get(key);
    if (existing !== undefined && existing > now) {
      return false;
    }
    this.entries.set(key, now + ttlMs);
    return true;
  }

  release(poolAddress: string, nullifierHash: string): void {
    const key = `${poolAddress.toLowerCase()}:${nullifierHash.toLowerCase()}`;
    this.entries.delete(key);
  }
}
