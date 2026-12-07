import { useCallback, useEffect, useState } from 'react';
import type { Address, Hex, PublicClient } from 'viem';
import {
  DEPOSIT_EVENT_ABI,
  STARK_POOL_ABI,
  STARK_VERIFIER_ABI,
  WITHDRAWAL_EVENT_ABI,
} from '../abi/starkPool';
import { DENOMINATIONS, type DenominationKey } from '../config/denominations';
import {
  isConfiguredPoolAddress,
  isLocalOrigin,
  isLocalRpcUrl,
  type NetworkDeployment,
} from '../config/deployments';
import { computeConjecturedSecurityBits } from '../crypto/poseidon2';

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
  withdrawalCount: number;
  verifierInfo: VerifierOnChainInfo | null;
  error: string | null;
  lastSyncedAt: number | null;
  refresh: () => Promise<void>;
}

export interface AllPoolsState {
  pools: Record<DenominationKey, PoolOnChainState>;
  refreshAll: () => Promise<void>;
  isAnyLoading: boolean;
}

const LOG_CHUNK_SIZE = 45_000n;
const EMPTY_SET: ReadonlySet<string> = new Set<string>();

interface BulkPoolLogs {
  deposits: DepositLogEntry[];
  spentNullifiers: Set<string>;
  withdrawalCount: number;
}

/**
 * Bulk-fetch all `Deposit` and `Withdrawal` logs for `poolAddress` without any
 * commitment or nullifier topic filters (Audit PRIV-WEB-01).
 */
async function fetchPoolLogsChunked(
  client: PublicClient,
  poolAddress: Address,
  fromBlock: bigint,
  latestBlock: bigint,
): Promise<BulkPoolLogs> {
  const start = fromBlock > latestBlock ? 0n : fromBlock;

  const deposits: DepositLogEntry[] = [];
  const spentNullifiers = new Set<string>();
  let withdrawalCount = 0;

  const processChunk = async (chunkStart: bigint, chunkEnd: bigint) => {
    const [depLogs, wdLogs] = await Promise.all([
      client.getLogs({
        address: poolAddress,
        event: DEPOSIT_EVENT_ABI,
        fromBlock: chunkStart,
        toBlock: chunkEnd,
      }),
      client.getLogs({
        address: poolAddress,
        event: WITHDRAWAL_EVENT_ABI,
        fromBlock: chunkStart,
        toBlock: chunkEnd,
      }),
    ]);

    for (const log of depLogs) {
      if (
        !log.args.commitment ||
        log.args.leafIndex === undefined ||
        log.args.timestamp === undefined
      ) {
        continue;
      }
      deposits.push({
        commitment: log.args.commitment,
        leafIndex: Number(log.args.leafIndex),
        timestamp: log.args.timestamp,
        blockNumber: log.blockNumber,
        txHash: log.transactionHash,
      });
    }

    for (const log of wdLogs) {
      if (!log.args.nullifierHash) continue;
      spentNullifiers.add(log.args.nullifierHash.toLowerCase());
      withdrawalCount += 1;
    }
  };

  if (latestBlock - start <= LOG_CHUNK_SIZE) {
    await processChunk(start, latestBlock);
  } else {
    for (let cursor = start; cursor <= latestBlock; cursor += LOG_CHUNK_SIZE + 1n) {
      const end = cursor + LOG_CHUNK_SIZE > latestBlock ? latestBlock : cursor + LOG_CHUNK_SIZE;
      await processChunk(cursor, end);
    }
  }

  deposits.sort((a, b) => a.leafIndex - b.leafIndex);
  return { deposits, spentNullifiers, withdrawalCount };
}

type PoolSnapshot = Omit<PoolOnChainState, 'refresh'>;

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
    withdrawalCount: 0,
    verifierInfo: null,
    error,
    lastSyncedAt: null,
  };
}

async function fetchSinglePoolSnapshot(
  publicClient: PublicClient,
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
      withdrawalCount: logs.withdrawalCount,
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
  };
}

/**
 * Uniformly sync ALL configured denomination pools (`0.01`, `0.1`, `1`, `10` ETH) in parallel
 * on load and refresh so pasting a note or switching pools NEVER triggers a targeted
 * single-pool `eth_getLogs` request that reveals the user's denomination (Audit PRIV-WEB-04),
 * and so all nullifier spent checks happen 100% locally against synced `Withdrawal` logs
 * with ZERO single-nullifier RPC queries (Audit PRIV-WEB-01).
 *
 * Local Network Access protection: from any non-local origin (e.g. `https://alpha.zerocurve.cash`),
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

  const pool001 = deployment.pools['0.01'];
  const pool01 = deployment.pools['0.1'];
  const pool1 = deployment.pools['1'];
  const pool10 = deployment.pools['10'];
  const fallbackVerifRaw = deployment.verifierAddress;
  const deployBlock = deployment.deployBlock;

  const refreshAll = useCallback(async () => {
    const poolMap: Record<DenominationKey, Address | ''> = {
      '0.01': pool001,
      '0.1': pool01,
      '1': pool1,
      '10': pool10,
    };

    const hasAnyConfigured = DENOMINATIONS.some((d) => isConfiguredPoolAddress(poolMap[d.key]));
    const fallbackVerif = isConfiguredPoolAddress(fallbackVerifRaw) ? fallbackVerifRaw : null;

    if (!hasAnyConfigured) {
      setSnapshots(buildIdleSnapshots(poolMap, fallbackVerifRaw, 'unconfigured'));
      return;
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
    }));

    let latestBlock: bigint | null = null;
    try {
      latestBlock = await publicClient.getBlockNumber();
    } catch {
      latestBlock = null;
    }

    const [s001, s01, s1, s10] = await Promise.all([
      fetchSinglePoolSnapshot(publicClient, pool001, fallbackVerifRaw, deployBlock, latestBlock),
      fetchSinglePoolSnapshot(publicClient, pool01, fallbackVerifRaw, deployBlock, latestBlock),
      fetchSinglePoolSnapshot(publicClient, pool1, fallbackVerifRaw, deployBlock, latestBlock),
      fetchSinglePoolSnapshot(publicClient, pool10, fallbackVerifRaw, deployBlock, latestBlock),
    ]);

    setSnapshots({
      '0.01': s001,
      '0.1': s01,
      '1': s1,
      '10': s10,
    });
  }, [publicClient, pool001, pool01, pool1, pool10, fallbackVerifRaw, deployBlock]);

  useEffect(() => {
    const poolMap: Record<DenominationKey, Address | ''> = {
      '0.01': pool001,
      '0.1': pool01,
      '1': pool1,
      '10': pool10,
    };

    if (requiresManualLocalSync) {
      setSnapshots(buildIdleSnapshots(poolMap, fallbackVerifRaw, 'local-rpc-paused'));
      return;
    }

    const hasAnyConfigured = DENOMINATIONS.some((d) => isConfiguredPoolAddress(poolMap[d.key]));
    if (!hasAnyConfigured) {
      setSnapshots(buildIdleSnapshots(poolMap, fallbackVerifRaw, 'unconfigured'));
      return;
    }

    void refreshAll();
  }, [requiresManualLocalSync, pool001, pool01, pool1, pool10, fallbackVerifRaw, refreshAll]);

  const pools: Record<DenominationKey, PoolOnChainState> = {
    '0.01': { ...snapshots['0.01'], refresh: refreshAll },
    '0.1': { ...snapshots['0.1'], refresh: refreshAll },
    '1': { ...snapshots['1'], refresh: refreshAll },
    '10': { ...snapshots['10'], refresh: refreshAll },
  };

  const isAnyLoading =
    snapshots['0.01'].status === 'loading' ||
    snapshots['0.1'].status === 'loading' ||
    snapshots['1'].status === 'loading' ||
    snapshots['10'].status === 'loading';

  return {
    pools,
    refreshAll,
    isAnyLoading,
  };
}
