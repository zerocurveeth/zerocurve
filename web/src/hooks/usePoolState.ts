import { useCallback, useEffect, useRef, useState } from 'react';
import { decodeEventLog, formatEther, type Address, type Hex, type PublicClient } from 'viem';
import { STARK_POOL_ABI, STARK_VERIFIER_ABI } from '../abi/starkPool';
import { DENOMINATIONS, DENOMINATION_MAP, type DenominationKey } from '../config/denominations';
import {
  isConfiguredPoolAddress,
  isLocalOrigin,
  isLocalRpcUrl,
  type NetworkDeployment,
} from '../config/deployments';
import {
  computeBciks20ProvenSecurityBits,
  computeConjecturedSecurityBits,
  isCanonicalDigestHex,
} from '../crypto/poseidon2';

export interface DepositLogEntry {
  commitment: Hex;
  leafIndex: number;
  timestamp: bigint;
  blockNumber: bigint;
  txHash: Hex;
}

export interface VerifierOnChainInfo {
  address: Address;
  logTraceLen: number;
  logBlowup: number;
  friNumRounds: number;
  friNumQueries: number;
  friPowBits: number;
  effectiveDigestBytes: number;
  expectedProofLen: number;
  conjecturedSecurityBits: number;
  johnsonQuerySecurityBits: number;
  bciks20ProvenSecurityBits: number;
}

export interface WithdrawalLogEntry {
  to: Address;
  txHash: Hex;
}

export interface PoolOnChainState {
  status: 'unconfigured' | 'local-rpc-paused' | 'loading' | 'ready' | 'not-deployed' | 'error';
  poolAddress: Address | null;
  denominationWei: bigint | null;
  verifierAddress: Address | null;
  levels: number | null;
  nextIndex: number;
  lastRoot: Hex | null;
  deposits: DepositLogEntry[];
  /**
   * Lowercase hex nullifier hashes collected in bulk from public `Withdrawal` events
   * so spent status is checked 100% locally with ZERO per-note RPC queries (Audit PRIV-WEB-01).
   */
  spentNullifiers: ReadonlySet<string>;
  /**
   * On-chain verified `Withdrawal` event details keyed by lowercase `nullifierHash`
   * (Audit R3-03: lets relayer mode verify recipient & canonical txHash with 0 direct receipt RPC calls).
   */
  withdrawalByNullifier: ReadonlyMap<string, WithdrawalLogEntry>;
  withdrawalCount: number;
  /**
   * Locally accumulated net pull-payment credits keyed by lowercase recipient address
   * (sum of `WithdrawalCredited` minus sum of `PendingWithdrawalClaimed`, clamped >= 0n)
   * so `PendingWithdrawalBanner` makes ZERO per-address `pendingWithdrawals` RPC calls (Audit G4V2-01).
   */
  pendingByRecipient: Readonly<Record<string, bigint>>;
  /**
   * Lowercase transaction hashes that emitted `WithdrawalCredited` so settlement checks can
   * distinguish pull-payment credits from direct ETH payouts (Audit OPUSV2-02).
   */
  creditedTxHashes: ReadonlySet<string>;
  verifierInfo: VerifierOnChainInfo | null;
  error: string | null;
  lastSyncedAt: number | null;
  refresh: () => Promise<Record<DenominationKey, PoolSnapshot> | null>;
}

export interface AllPoolsState {
  pools: Record<DenominationKey, PoolOnChainState>;
  refreshAll: () => Promise<Record<DenominationKey, PoolSnapshot> | null>;
  isAnyLoading: boolean;
}

const LOG_CHUNK_SIZE = 40_000n;
const FALLBACK_LOG_CHUNK_SIZE = 10_000n;
const SMALL_FALLBACK_LOG_CHUNK_SIZE = 2_000n;
const SAFE_TIP_LAG = 12n;
const MAX_DEPOSIT_LOGS = 1_048_576; // 2^20 depth cap (Audit B-03)
const EMPTY_SET: ReadonlySet<string> = new Set<string>();
const EMPTY_WITHDRAWAL_MAP: ReadonlyMap<string, WithdrawalLogEntry> = new Map();
const EMPTY_PENDING_RECORD: Readonly<Record<string, bigint>> = {};

interface BulkPoolLogs {
  deposits: DepositLogEntry[];
  spentNullifiers: Set<string>;
  withdrawalByNullifier: Map<string, WithdrawalLogEntry>;
  withdrawalCount: number;
  pendingByRecipient: Record<string, bigint>;
  creditedTxHashes: Set<string>;
}

function getErrorText(err: unknown): string {
  if (!err || typeof err !== 'object') return String(err ?? '');
  const parts: string[] = [];
  const e = err as {
    message?: unknown;
    shortMessage?: unknown;
    details?: unknown;
    code?: unknown;
    cause?: unknown;
  };
  if (e.code !== undefined) parts.push(String(e.code));
  if (typeof e.shortMessage === 'string') parts.push(e.shortMessage);
  if (typeof e.message === 'string') parts.push(e.message);
  if (typeof e.details === 'string') parts.push(e.details);
  if (e.cause && e.cause !== err) parts.push(getErrorText(e.cause));
  return parts.join(' ').toLowerCase();
}

function isBlockRangeLimitError(err: unknown): boolean {
  const msg = getErrorText(err);
  return (
    msg.includes('-32602') ||
    msg.includes('-32005') ||
    msg.includes('block range') ||
    msg.includes('invalid parameters') ||
    msg.includes('too many blocks') ||
    msg.includes('query returned more than') ||
    msg.includes('exceeds max') ||
    msg.includes('range is too large') ||
    msg.includes('max block')
  );
}

/**
 * Bulk-fetch all `Deposit` and `Withdrawal` logs for `poolAddress` in a single
 * unfiltered `eth_getLogs` call per chunk without any commitment or nullifier topic
 * filters (Audit PRIV-WEB-01 / PRIV-WEB-04), decoding events locally via `decodeEventLog`.
 *
 * Uses `toBlock: 'latest'` on the single/final chunk and chunks historical ranges only up
 * to `safeTip = latestBlock - 12n` so load-balanced RPC backends never reject with
 * `-32602: block range extends beyond current head block`.
 */
export async function fetchPoolLogsChunked(
  client: PublicClient,
  poolAddress: Address,
  fromBlock: bigint,
  latestBlock: bigint,
): Promise<BulkPoolLogs> {
  const start = fromBlock > latestBlock ? 0n : fromBlock;

  const scanWithChunkSize = async (chunkSize: bigint): Promise<BulkPoolLogs> => {
    const deposits: DepositLogEntry[] = [];
    const spentNullifiers = new Set<string>();
    const withdrawalByNullifier = new Map<string, WithdrawalLogEntry>();
    const creditedTotals = new Map<string, bigint>();
    const claimedTotals = new Map<string, bigint>();
    const creditedTxHashes = new Set<string>();
    const seenLogs = new Set<string>();
    let withdrawalCount = 0;

    const processChunk = async (chunkStart: bigint, chunkEnd: bigint | 'latest') => {
      const rawLogs = await client.getLogs({
        address: poolAddress,
        fromBlock: chunkStart,
        toBlock: chunkEnd,
      });

      for (const log of rawLogs) {
        if (log.removed || !log.topics || log.topics.length === 0) continue;
        if (log.blockNumber === null || !log.transactionHash) continue;

        const [topic0, ...restTopics] = log.topics;
        if (!topic0) continue;

        const logKey = `${log.transactionHash}:${log.logIndex ?? ''}`;
        if (seenLogs.has(logKey)) continue;
        seenLogs.add(logKey);

        let decoded;
        try {
          decoded = decodeEventLog({
            abi: STARK_POOL_ABI,
            data: log.data,
            topics: [topic0, ...restTopics],
          });
        } catch {
          // Ignore unknown events cleanly
          continue;
        }

        if (decoded.eventName === 'Deposit') {
          const { commitment, leafIndex, timestamp } = decoded.args;
          if (!commitment || leafIndex === undefined || timestamp === undefined) continue;
          if (deposits.length >= MAX_DEPOSIT_LOGS) {
            throw new Error(`RPC returned more than ${MAX_DEPOSIT_LOGS} Deposit logs; aborting sync.`);
          }
          deposits.push({
            commitment,
            leafIndex: Number(leafIndex),
            timestamp,
            blockNumber: log.blockNumber,
            txHash: log.transactionHash,
          });
        } else if (decoded.eventName === 'Withdrawal') {
          const { to, nullifierHash } = decoded.args;
          if (!nullifierHash) continue;
          const lowerNf = nullifierHash.toLowerCase();
          spentNullifiers.add(lowerNf);
          if (to) {
            withdrawalByNullifier.set(lowerNf, { to, txHash: log.transactionHash });
          }
          withdrawalCount += 1;
        } else if (decoded.eventName === 'WithdrawalCredited') {
          const { recipient, amount } = decoded.args;
          if (!recipient || amount === undefined) continue;
          const lowerRecipient = recipient.toLowerCase();
          creditedTotals.set(lowerRecipient, (creditedTotals.get(lowerRecipient) ?? 0n) + amount);
          creditedTxHashes.add(log.transactionHash.toLowerCase());
        } else if (decoded.eventName === 'PendingWithdrawalClaimed') {
          const { recipient, amount } = decoded.args;
          if (!recipient || amount === undefined) continue;
          const lowerRecipient = recipient.toLowerCase();
          claimedTotals.set(lowerRecipient, (claimedTotals.get(lowerRecipient) ?? 0n) + amount);
        }
      }
    };

    const singleChunkLimit = chunkSize === LOG_CHUNK_SIZE ? chunkSize : chunkSize - 32n;

    if (latestBlock - start <= singleChunkLimit) {
      await processChunk(start, 'latest');
    } else {
      const safeTip = latestBlock > SAFE_TIP_LAG ? latestBlock - SAFE_TIP_LAG : latestBlock;
      let cursor = start;
      while (cursor <= safeTip) {
        const remainingToLatest = latestBlock - cursor;
        if (remainingToLatest + 32n <= chunkSize) {
          break;
        }
        const candidateEnd = cursor + chunkSize - 1n;
        const end = candidateEnd > safeTip ? safeTip : candidateEnd;
        await processChunk(cursor, end);
        cursor = end + 1n;
      }
      await processChunk(cursor, 'latest');
    }

    const pendingByRecipient: Record<string, bigint> = {};
    for (const [addr, credited] of creditedTotals.entries()) {
      const claimed = claimedTotals.get(addr) ?? 0n;
      const net = credited > claimed ? credited - claimed : 0n;
      if (net > 0n) {
        pendingByRecipient[addr] = net;
      }
    }

    deposits.sort((a, b) => a.leafIndex - b.leafIndex);
    return {
      deposits,
      spentNullifiers,
      withdrawalByNullifier,
      withdrawalCount,
      pendingByRecipient,
      creditedTxHashes,
    };
  };

  try {
    return await scanWithChunkSize(LOG_CHUNK_SIZE);
  } catch (err) {
    if (isBlockRangeLimitError(err)) {
      try {
        return await scanWithChunkSize(FALLBACK_LOG_CHUNK_SIZE);
      } catch (err2) {
        if (isBlockRangeLimitError(err2)) {
          return await scanWithChunkSize(SMALL_FALLBACK_LOG_CHUNK_SIZE);
        }
        throw err2;
      }
    }
    // Single transient RPC retry
    await new Promise((resolve) => setTimeout(resolve, 250));
    return await scanWithChunkSize(LOG_CHUNK_SIZE);
  }
}

export type PoolSnapshot = Omit<PoolOnChainState, 'refresh'>;

function makeEmptySnapshot(
  poolAddress: Address | null,
  fallbackVerifier: Address | null,
  status: PoolOnChainState['status'] = 'unconfigured',
  error: string | null = null,
): PoolSnapshot {
  return {
    status,
    poolAddress,
    denominationWei: null,
    verifierAddress: fallbackVerifier,
    levels: null,
    nextIndex: 0,
    lastRoot: null,
    deposits: [],
    spentNullifiers: EMPTY_SET,
    withdrawalByNullifier: EMPTY_WITHDRAWAL_MAP,
    withdrawalCount: 0,
    pendingByRecipient: EMPTY_PENDING_RECORD,
    creditedTxHashes: EMPTY_SET,
    verifierInfo: null,
    error,
    lastSyncedAt: null,
  };
}

async function fetchSinglePoolSnapshot(
  publicClient: PublicClient,
  expectedDenominationKey: DenominationKey,
  poolAddressRaw: Address | '',
  fallbackVerifierRaw: Address | '',
  deployBlock: bigint,
  latestBlock: bigint | null,
): Promise<PoolSnapshot> {
  const validPoolAddress = isConfiguredPoolAddress(poolAddressRaw) ? poolAddressRaw : null;
  const fallbackVerifier = isConfiguredPoolAddress(fallbackVerifierRaw)
    ? fallbackVerifierRaw
    : null;

  if (!validPoolAddress) {
    return makeEmptySnapshot(null, fallbackVerifier, 'unconfigured', null);
  }

  try {
    const code = await publicClient.getCode({ address: validPoolAddress });
    if (!code || code === '0x') {
      return makeEmptySnapshot(
        validPoolAddress,
        fallbackVerifier,
        'not-deployed',
        `No StarkPool contract bytecode found at ${validPoolAddress}. Deploy contracts or update the address in Settings.`,
      );
    }

    const tipBlock = latestBlock ?? (await publicClient.getBlockNumber());

    const [denom, verifAddr, treeLevels, idx, root, logs] = await Promise.all([
      publicClient.readContract({
        address: validPoolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'DENOMINATION',
      }),
      publicClient.readContract({
        address: validPoolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'VERIFIER',
      }),
      publicClient.readContract({
        address: validPoolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'LEVELS',
      }),
      publicClient.readContract({
        address: validPoolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'nextIndex',
      }),
      publicClient.readContract({
        address: validPoolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'getLastRoot',
      }),
      fetchPoolLogsChunked(publicClient, validPoolAddress, deployBlock, tipBlock),
    ]);

    const levelsNum = Number(treeLevels);
    if (!Number.isSafeInteger(levelsNum) || levelsNum < 1 || levelsNum > 30) {
      throw new Error(`RPC returned invalid Merkle tree depth (${levelsNum}).`);
    }

    // Audit UI-08: Detect misconfigured pool address pointing to a different denomination
    const expectedDenomWei = DENOMINATION_MAP[expectedDenominationKey].wei;
    if (denom !== expectedDenomWei) {
      throw new Error(
        `Configured ${expectedDenominationKey} ETH pool address has on-chain denomination ${formatEther(denom)} ETH. Check Config.`,
      );
    }

    // Audit B-03: Strictly validate fetched Deposit logs against on-chain nextIndex,
    // contiguity (0..N-1), and canonical KoalaBear field limbs before trusting pool state.
    const maxLeaves = Math.min(MAX_DEPOSIT_LOGS, 1 << levelsNum);
    const expectedCount = Number(idx);
    if (!Number.isSafeInteger(expectedCount) || expectedCount < 0 || expectedCount > maxLeaves) {
      throw new Error(`RPC returned out-of-range pool nextIndex (${expectedCount}).`);
    }
    if (logs.deposits.length !== expectedCount) {
      throw new Error(
        `Incomplete Deposit log sync (${logs.deposits.length} logs vs on-chain nextIndex ${expectedCount}). Check deployBlock or switch RPC.`,
      );
    }
    for (let i = 0; i < logs.deposits.length; i++) {
      const entry = logs.deposits[i];
      if (!Number.isSafeInteger(entry.leafIndex) || entry.leafIndex !== i) {
        throw new Error(
          `Non-contiguous Deposit leafIndex from RPC at position ${i} (got ${entry.leafIndex}).`,
        );
      }
      if (!isCanonicalDigestHex(entry.commitment)) {
        throw new Error(`RPC returned non-canonical KoalaBear commitment at leaf #${i}.`);
      }
    }

    let verifierInfo: VerifierOnChainInfo | null = null;
    try {
      const [
        logTraceLen,
        logBlowup,
        friNumRounds,
        friNumQueries,
        friPowBits,
        effectiveDigestBytes,
        expectedProofLen,
      ] = await Promise.all([
        publicClient.readContract({
          address: verifAddr,
          abi: STARK_VERIFIER_ABI,
          functionName: 'LOG_TRACE_LEN',
        }),
        publicClient.readContract({
          address: verifAddr,
          abi: STARK_VERIFIER_ABI,
          functionName: 'LOG_BLOWUP',
        }),
        publicClient.readContract({
          address: verifAddr,
          abi: STARK_VERIFIER_ABI,
          functionName: 'FRI_NUM_ROUNDS',
        }),
        publicClient.readContract({
          address: verifAddr,
          abi: STARK_VERIFIER_ABI,
          functionName: 'FRI_NUM_QUERIES',
        }),
        publicClient.readContract({
          address: verifAddr,
          abi: STARK_VERIFIER_ABI,
          functionName: 'FRI_POW_BITS',
        }),
        publicClient.readContract({
          address: verifAddr,
          abi: STARK_VERIFIER_ABI,
          functionName: 'EFFECTIVE_DIGEST_BYTES',
        }),
        publicClient.readContract({
          address: verifAddr,
          abi: STARK_VERIFIER_ABI,
          functionName: 'EXPECTED_PROOF_LEN',
        }),
      ]);

      const blowupNum = Number(logBlowup);
      const roundsNum = Number(friNumRounds);
      const queriesNum = Number(friNumQueries);
      const powNum = Number(friPowBits);

      verifierInfo = {
        address: verifAddr,
        logTraceLen: Number(logTraceLen),
        logBlowup: blowupNum,
        friNumRounds: roundsNum,
        friNumQueries: queriesNum,
        friPowBits: powNum,
        effectiveDigestBytes: Number(effectiveDigestBytes),
        expectedProofLen: Number(expectedProofLen),
        conjecturedSecurityBits: computeConjecturedSecurityBits(
          blowupNum,
          roundsNum,
          queriesNum,
          powNum,
        ),
        johnsonQuerySecurityBits: queriesNum * blowupNum * 0.5 + powNum,
        bciks20ProvenSecurityBits: computeBciks20ProvenSecurityBits(
          blowupNum,
          roundsNum,
          queriesNum,
          powNum,
          Number(logTraceLen),
        ),
      };
    } catch {
      verifierInfo = null;
    }

    return {
      status: 'ready',
      poolAddress: validPoolAddress,
      denominationWei: denom,
      verifierAddress: verifAddr,
      levels: Number(treeLevels),
      nextIndex: Number(idx),
      lastRoot: root,
      deposits: logs.deposits,
      spentNullifiers: logs.spentNullifiers,
      withdrawalByNullifier: logs.withdrawalByNullifier,
      withdrawalCount: logs.withdrawalCount,
      pendingByRecipient: logs.pendingByRecipient,
      creditedTxHashes: logs.creditedTxHashes,
      verifierInfo,
      error: null,
      lastSyncedAt: Date.now(),
    };
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const error =
      rawMsg.includes('Failed to fetch') || rawMsg.includes('ECONNREFUSED')
        ? 'Unable to reach RPC endpoint. If using Local Anvil, start `anvil` on http://127.0.0.1:8545 or set a custom RPC URL in Settings.'
        : rawMsg.slice(0, 260);
    return makeEmptySnapshot(validPoolAddress, fallbackVerifier, 'error', error);
  }
}

function buildIdleSnapshots(
  pools: Record<DenominationKey, Address | ''>,
  fallbackVerifierRaw: Address | '',
  configuredStatus: 'unconfigured' | 'local-rpc-paused',
): Record<DenominationKey, PoolSnapshot> {
  const fallbackVerif = isConfiguredPoolAddress(fallbackVerifierRaw) ? fallbackVerifierRaw : null;
  const make = (addrRaw: Address | '') => {
    const valid = isConfiguredPoolAddress(addrRaw) ? addrRaw : null;
    return makeEmptySnapshot(valid, fallbackVerif, valid ? configuredStatus : 'unconfigured', null);
  };
  return {
    '0.01': make(pools['0.01']),
    '0.1': make(pools['0.1']),
    '1': make(pools['1']),
    '10': make(pools['10']),
    '100': make(pools['100']),
  };
}

/**
 * Uniformly sync ALL configured denomination pools (`0.01`, `0.1`, `1`, `10`, `100` ETH) in parallel
 * on load and refresh so pasting a note or switching pools NEVER triggers a targeted
 * single-pool `eth_getLogs` request that reveals the user's denomination (Audit PRIV-WEB-04),
 * and so all nullifier spent checks happen 100% locally against synced `Withdrawal` logs
 * with ZERO single-nullifier RPC queries (Audit PRIV-WEB-01).
 *
 * Local Network Access protection: from any non-local origin (e.g. `https://app.zerocurve.org`),
 * NEVER auto-fetch a localhost / 127.0.0.1 / private-LAN RPC on page load or network switch;
 * require an explicit click ("Sync") instead. Also skip unconfigured / zero-address pools cleanly.
 */
export function useAllPoolsState(
  publicClient: PublicClient,
  deployment: NetworkDeployment,
): AllPoolsState {
  const requiresManualLocalSync = !isLocalOrigin() && isLocalRpcUrl(deployment.defaultRpcUrl);

  const [snapshots, setSnapshots] = useState<Record<DenominationKey, PoolSnapshot>>(() =>
    buildIdleSnapshots(
      deployment.pools,
      deployment.verifierAddress,
      requiresManualLocalSync ? 'local-rpc-paused' : 'unconfigured',
    ),
  );

  const syncSeqRef = useRef(0);

  const pool001 = deployment.pools['0.01'];
  const pool01 = deployment.pools['0.1'];
  const pool1 = deployment.pools['1'];
  const pool10 = deployment.pools['10'];
  const pool100 = deployment.pools['100'];
  const fallbackVerifRaw = deployment.verifierAddress;
  const deployBlock = deployment.deployBlock;

  const refreshAll = useCallback(async (): Promise<Record<DenominationKey, PoolSnapshot> | null> => {
    const seq = ++syncSeqRef.current;
    const poolMap: Record<DenominationKey, Address | ''> = {
      '0.01': pool001,
      '0.1': pool01,
      '1': pool1,
      '10': pool10,
      '100': pool100,
    };

    const hasAnyConfigured = DENOMINATIONS.some((d) => isConfiguredPoolAddress(poolMap[d.key]));
    const fallbackVerif = isConfiguredPoolAddress(fallbackVerifRaw) ? fallbackVerifRaw : null;

    if (!hasAnyConfigured) {
      const idle = buildIdleSnapshots(poolMap, fallbackVerifRaw, 'unconfigured');
      if (syncSeqRef.current === seq) {
        setSnapshots(idle);
      }
      return idle;
    }

    setSnapshots((prev) => ({
      '0.01': isConfiguredPoolAddress(pool001)
        ? { ...prev['0.01'], poolAddress: pool001, status: 'loading', error: null }
        : makeEmptySnapshot(null, fallbackVerif),
      '0.1': isConfiguredPoolAddress(pool01)
        ? { ...prev['0.1'], poolAddress: pool01, status: 'loading', error: null }
        : makeEmptySnapshot(null, fallbackVerif),
      '1': isConfiguredPoolAddress(pool1)
        ? { ...prev['1'], poolAddress: pool1, status: 'loading', error: null }
        : makeEmptySnapshot(null, fallbackVerif),
      '10': isConfiguredPoolAddress(pool10)
        ? { ...prev['10'], poolAddress: pool10, status: 'loading', error: null }
        : makeEmptySnapshot(null, fallbackVerif),
      '100': isConfiguredPoolAddress(pool100)
        ? { ...prev['100'], poolAddress: pool100, status: 'loading', error: null }
        : makeEmptySnapshot(null, fallbackVerif),
    }));

    let latestBlock: bigint | null = null;
    try {
      latestBlock = await publicClient.getBlockNumber();
    } catch {
      latestBlock = null;
    }

    const [s001, s01, s1, s10, s100] = await Promise.all([
      fetchSinglePoolSnapshot(publicClient, '0.01', pool001, fallbackVerifRaw, deployBlock, latestBlock),
      fetchSinglePoolSnapshot(publicClient, '0.1', pool01, fallbackVerifRaw, deployBlock, latestBlock),
      fetchSinglePoolSnapshot(publicClient, '1', pool1, fallbackVerifRaw, deployBlock, latestBlock),
      fetchSinglePoolSnapshot(publicClient, '10', pool10, fallbackVerifRaw, deployBlock, latestBlock),
      fetchSinglePoolSnapshot(publicClient, '100', pool100, fallbackVerifRaw, deployBlock, latestBlock),
    ]);

    const nextSnapshots: Record<DenominationKey, PoolSnapshot> = {
      '0.01': s001,
      '0.1': s01,
      '1': s1,
      '10': s10,
      '100': s100,
    };

    // Audit B-12: Drop stale responses if user switched networks or triggered a newer sync
    if (syncSeqRef.current !== seq) {
      return null;
    }

    setSnapshots(nextSnapshots);
    return nextSnapshots;
  }, [publicClient, pool001, pool01, pool1, pool10, pool100, fallbackVerifRaw, deployBlock]);

  useEffect(() => {
    const poolMap: Record<DenominationKey, Address | ''> = {
      '0.01': pool001,
      '0.1': pool01,
      '1': pool1,
      '10': pool10,
      '100': pool100,
    };

    if (requiresManualLocalSync) {
      syncSeqRef.current += 1;
      setSnapshots(buildIdleSnapshots(poolMap, fallbackVerifRaw, 'local-rpc-paused'));
      return;
    }

    const hasAnyConfigured = DENOMINATIONS.some((d) => isConfiguredPoolAddress(poolMap[d.key]));
    if (!hasAnyConfigured) {
      syncSeqRef.current += 1;
      setSnapshots(buildIdleSnapshots(poolMap, fallbackVerifRaw, 'unconfigured'));
      return;
    }

    void refreshAll();
  }, [requiresManualLocalSync, pool001, pool01, pool1, pool10, pool100, fallbackVerifRaw, refreshAll]);

  const pools: Record<DenominationKey, PoolOnChainState> = {
    '0.01': { ...snapshots['0.01'], refresh: refreshAll },
    '0.1': { ...snapshots['0.1'], refresh: refreshAll },
    '1': { ...snapshots['1'], refresh: refreshAll },
    '10': { ...snapshots['10'], refresh: refreshAll },
    '100': { ...snapshots['100'], refresh: refreshAll },
  };

  const isAnyLoading =
    snapshots['0.01'].status === 'loading' ||
    snapshots['0.1'].status === 'loading' ||
    snapshots['1'].status === 'loading' ||
    snapshots['10'].status === 'loading' ||
    snapshots['100'].status === 'loading';

  return {
    pools,
    refreshAll,
    isAnyLoading,
  };
}
