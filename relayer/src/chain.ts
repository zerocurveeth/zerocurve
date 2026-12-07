import {
  BaseError,
  ContractFunctionRevertedError,
  TransactionNotFoundError,
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  getAddress,
  http,
  type Address,
  type Chain,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  DEFAULT_ROOT_HISTORY_SIZE,
  STARK_POOL_ABI,
  STARK_VERIFIER_ABI,
  VENDORED_WASM_VERIFIER_PROFILE,
} from './abi.js';
import { assertMainnetRevertProtection, type RelayerConfig } from './config.js';
import type { PoolMetadata, ValidatedRelayRequest } from './validation.js';

export interface GasPriceSnapshot {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

/**
 * Enforce a minimum EIP-1559 priority-fee floor so large (~124.5 KiB / ~11.2M gas) withdrawal
 * transactions do not stall in low-tip mempools (e.g. Sepolia returning `2 wei`).
 */
export function applyPriorityFeeFloor(
  rpcMaxFee: bigint,
  rpcPriorityFee: bigint,
  minPriorityFeeWei: bigint,
): GasPriceSnapshot {
  const floor = minPriorityFeeWei > 0n ? minPriorityFeeWei : 0n;
  const maxPriorityFeePerGas = rpcPriorityFee >= floor ? rpcPriorityFee : floor;
  const minMaxFee = maxPriorityFeePerGas * 2n;
  let maxFeePerGas = rpcMaxFee >= minMaxFee ? rpcMaxFee : minMaxFee;
  if (maxFeePerGas < maxPriorityFeePerGas) {
    maxFeePerGas = maxPriorityFeePerGas;
  }
  return { maxFeePerGas, maxPriorityFeePerGas };
}

export interface SimulationResult {
  ok: true;
}

export interface SimulationFailure {
  ok: false;
  reason: string;
  error: string;
}

export interface BroadcastParams {
  nonce: number;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export interface RootFreshnessResult {
  known: boolean;
  fresh: boolean;
}

export interface TxReceiptOutcome {
  status: 'success' | 'reverted';
  blockNumber?: bigint;
}

export interface PendingTxLookup {
  found: boolean;
  nonce?: number;
  blockNumber?: bigint | null;
}

export interface RelayerChainClient {
  readonly relayerAddress: Address;
  readonly chainId: number;
  readonly allowedPools: ReadonlyMap<string, PoolMetadata>;
  init(): Promise<void>;
  getGasPrices(): Promise<GasPriceSnapshot>;
  getRelayerBalance(): Promise<bigint>;
  getLastRoot(poolAddress: Address): Promise<Hex>;
  getAddressCode(address: Address): Promise<Hex>;
  isNullifierSpent(poolAddress: Address, nullifierHash: Hex): Promise<boolean>;
  checkRootFreshness(
    poolAddress: Address,
    root: Hex,
    minFreshnessMargin: number,
  ): Promise<RootFreshnessResult>;
  simulateWithdraw(req: ValidatedRelayRequest): Promise<SimulationResult | SimulationFailure>;
  estimateWithdrawGas(req: ValidatedRelayRequest): Promise<bigint>;
  getPendingNonce(): Promise<number>;
  getLatestNonce(): Promise<number>;
  getTransactionByHash(txHash: Hex): Promise<PendingTxLookup>;
  broadcastWithdraw(req: ValidatedRelayRequest, params: BroadcastParams): Promise<Hex>;
  waitForReceipt(txHash: Hex, timeoutMs: number): Promise<TxReceiptOutcome | null>;
}

const KNOWN_REVERT_ERRORS: Record<string, { reason: string; message: string }> = {
  InvalidProof: {
    reason: 'invalid_proof_onchain',
    message: 'Simulation failed: invalid STARK proof',
  },
  NullifierAlreadySpent: {
    reason: 'nullifier_spent',
    message: 'Simulation failed: nullifier already spent',
  },
  UnknownMerkleRoot: {
    reason: 'unknown_root',
    message: 'Simulation failed: unknown Merkle root',
  },
  FeeExceedsDenomination: {
    reason: 'fee_exceeds_denomination',
    message: 'Simulation failed: fee exceeds pool denomination',
  },
  ZeroRecipient: {
    reason: 'invalid_recipient',
    message: 'Simulation failed: recipient cannot be zero',
  },
  ZeroRelayerWithNonZeroFee: {
    reason: 'wrong_relayer',
    message: 'Simulation failed: relayer cannot be zero with non-zero fee',
  },
  RecipientTransferFailed: {
    reason: 'recipient_transfer_failed',
    message: 'Simulation failed: recipient ETH transfer reverted',
  },
  RelayerTransferFailed: {
    reason: 'relayer_transfer_failed',
    message: 'Simulation failed: relayer ETH transfer reverted',
  },
};

function classifySimulationError(err: unknown): SimulationFailure {
  if (err instanceof BaseError) {
    const revertErr = err.walk((e) => e instanceof ContractFunctionRevertedError);
    if (revertErr instanceof ContractFunctionRevertedError) {
      const name = revertErr.data?.errorName;
      if (name && KNOWN_REVERT_ERRORS[name]) {
        const mapped = KNOWN_REVERT_ERRORS[name];
        return { ok: false, reason: mapped.reason, error: mapped.message };
      }
    }
  }
  return {
    ok: false,
    reason: 'simulation_reverted',
    error: 'Simulation failed: withdrawal transaction would revert',
  };
}

export function createViemChainClient(config: RelayerConfig): RelayerChainClient {
  const account = privateKeyToAccount(config.privateKey);
  const publicTransport = http(config.rpcUrl, {
    timeout: config.rpcTimeoutMs,
    retryCount: 1,
  });
  const broadcastRpcUrl = config.privateRpcUrl ?? config.rpcUrl;
  const walletTransport = config.privateRpcUrl
    ? http(config.privateRpcUrl, {
        timeout: config.rpcTimeoutMs,
        retryCount: 1,
      })
    : publicTransport;

  const basePublicClient = createPublicClient({ transport: publicTransport });

  let resolvedChainId = config.expectedChainId ?? 0;
  let customChain: Chain = defineChain({
    id: resolvedChainId || 1,
    name: 'ZeroCurve EVM',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [broadcastRpcUrl] } },
  });
  let walletClient = createWalletClient({
    account,
    chain: customChain,
    transport: walletTransport,
  });
  const allowedPools = new Map<string, PoolMetadata>();

  const client: RelayerChainClient = {
    get relayerAddress() {
      return account.address;
    },
    get chainId() {
      return resolvedChainId;
    },
    get allowedPools() {
      return allowedPools;
    },

    async init(): Promise<void> {
      const rpcChainId = await basePublicClient.getChainId();
      if (config.expectedChainId !== null && rpcChainId !== config.expectedChainId) {
        throw new Error(
          `RPC chainId (${rpcChainId}) does not match configured CHAIN_ID (${config.expectedChainId})`,
        );
      }
      // OPUS2-03: Double-enforce Mainnet revert-protected builder guard against actual on-chain chainId
      assertMainnetRevertProtection(
        rpcChainId,
        config.privateRpcUrl,
        config.allowPublicMempoolMainnet,
      );
      resolvedChainId = rpcChainId;
      customChain = defineChain({
        id: resolvedChainId,
        name: `EVM-${resolvedChainId}`,
        nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
        rpcUrls: { default: { http: [broadcastRpcUrl] } },
      });
      walletClient = createWalletClient({
        account,
        chain: customChain,
        transport: walletTransport,
      });

      allowedPools.clear();
      for (const poolAddress of config.allowedPools) {
        const bytecode = await basePublicClient.getCode({ address: poolAddress });
        if (!bytecode || bytecode === '0x') {
          throw new Error(`Configured ALLOWED_POOLS entry has no contract code: ${poolAddress}`);
        }

        const [denominationWei, rawVerifier] = await Promise.all([
          basePublicClient.readContract({
            address: poolAddress,
            abi: STARK_POOL_ABI,
            functionName: 'DENOMINATION',
          }),
          basePublicClient.readContract({
            address: poolAddress,
            abi: STARK_POOL_ABI,
            functionName: 'VERIFIER',
          }),
        ]);

        const verifierAddress = getAddress(rawVerifier);
        let expectedProofBytes: number | null = null;
        try {
          const len = await basePublicClient.readContract({
            address: verifierAddress,
            abi: STARK_VERIFIER_ABI,
            functionName: 'EXPECTED_PROOF_LEN',
          });
          if (len > 0n && len <= BigInt(Number.MAX_SAFE_INTEGER)) {
            expectedProofBytes = Number(len);
          }
        } catch {
          expectedProofBytes = null;
        }

        // G4V2-03 / OPUSV2-07: Fail fast at startup if any allowlisted pool's on-chain StarkVerifier
        // config diverges from the vendored WASM verifier's hardcoded profile (10/5/7/33/20/32/3/6, 124,124 B).
        if (config.localProofVerify) {
          const expected = VENDORED_WASM_VERIFIER_PROFILE;
          if (expectedProofBytes !== Number(expected.EXPECTED_PROOF_LEN)) {
            throw new Error(
              `On-chain StarkVerifier ${verifierAddress} for pool ${poolAddress} has EXPECTED_PROOF_LEN=${expectedProofBytes ?? 'unavailable'} (expected ${expected.EXPECTED_PROOF_LEN.toString()} for vendored WASM verifier); disable LOCAL_PROOF_VERIFY or update the vendored WASM verifier`,
            );
          }

          let onChainConfig: readonly [
            bigint,
            bigint,
            bigint,
            bigint,
            bigint,
            bigint,
            bigint,
            bigint,
          ];
          try {
            onChainConfig = await Promise.all([
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'LOG_TRACE_LEN',
              }),
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'LOG_BLOWUP',
              }),
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'FRI_NUM_ROUNDS',
              }),
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'FRI_NUM_QUERIES',
              }),
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'FRI_POW_BITS',
              }),
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'EFFECTIVE_DIGEST_BYTES',
              }),
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'DOMAIN_SHIFT',
              }),
              basePublicClient.readContract({
                address: verifierAddress,
                abi: STARK_VERIFIER_ABI,
                functionName: 'EXT_DEGREE',
              }),
            ]);
          } catch (err) {
            const detail = err instanceof Error ? err.message : String(err);
            throw new Error(
              `Failed to read on-chain StarkVerifier config for pool ${poolAddress} (verifier ${verifierAddress}) while LOCAL_PROOF_VERIFY=true: ${detail}`,
            );
          }

          const [
            logTraceLen,
            logBlowup,
            friNumRounds,
            friNumQueries,
            friPowBits,
            effectiveDigestBytes,
            domainShift,
            extDegree,
          ] = onChainConfig;

          const checks: Array<[string, bigint, bigint]> = [
            ['LOG_TRACE_LEN', logTraceLen, expected.LOG_TRACE_LEN],
            ['LOG_BLOWUP', logBlowup, expected.LOG_BLOWUP],
            ['FRI_NUM_ROUNDS', friNumRounds, expected.FRI_NUM_ROUNDS],
            ['FRI_NUM_QUERIES', friNumQueries, expected.FRI_NUM_QUERIES],
            ['FRI_POW_BITS', friPowBits, expected.FRI_POW_BITS],
            ['EFFECTIVE_DIGEST_BYTES', effectiveDigestBytes, expected.EFFECTIVE_DIGEST_BYTES],
            ['DOMAIN_SHIFT', domainShift, expected.DOMAIN_SHIFT],
            ['EXT_DEGREE', extDegree, expected.EXT_DEGREE],
          ];
          const mismatches = checks
            .filter(([, actual, exp]) => actual !== exp)
            .map(([name, actual, exp]) => `${name}=${actual.toString()} (expected ${exp.toString()})`);

          if (mismatches.length > 0) {
            throw new Error(
              `On-chain StarkVerifier ${verifierAddress} for pool ${poolAddress} does not match vendored WASM verifier profile (10/5/7/33/20/32/3/6, EXPECTED_PROOF_LEN=${expected.EXPECTED_PROOF_LEN.toString()}): ${mismatches.join(', ')}. Set LOCAL_PROOF_VERIFY=false or update the vendored WASM verifier.`,
            );
          }
        }

        let rootHistorySize = DEFAULT_ROOT_HISTORY_SIZE;
        try {
          const hist = await basePublicClient.readContract({
            address: poolAddress,
            abi: STARK_POOL_ABI,
            functionName: 'ROOT_HISTORY_SIZE',
          });
          if (hist > 0 && hist <= 1024) {
            rootHistorySize = Number(hist);
          }
        } catch {
          rootHistorySize = DEFAULT_ROOT_HISTORY_SIZE;
        }

        allowedPools.set(poolAddress.toLowerCase(), {
          address: poolAddress,
          denominationWei,
          verifierAddress,
          expectedProofBytes,
          rootHistorySize,
        });
      }
    },

    async getGasPrices(): Promise<GasPriceSnapshot> {
      try {
        const fees = await basePublicClient.estimateFeesPerGas();
        if (fees.maxFeePerGas !== undefined) {
          const rpcPriorityFee = fees.maxPriorityFeePerGas ?? 1_000_000_000n;
          return applyPriorityFeeFloor(
            fees.maxFeePerGas,
            rpcPriorityFee,
            config.minPriorityFeeWei,
          );
        }
      } catch {
        // Fall back to legacy gasPrice when EIP-1559 fee history is unavailable
      }
      const gasPrice = await basePublicClient.getGasPrice();
      return applyPriorityFeeFloor(gasPrice, gasPrice, config.minPriorityFeeWei);
    },

    async getRelayerBalance(): Promise<bigint> {
      return basePublicClient.getBalance({ address: account.address });
    },

    async getLastRoot(poolAddress: Address): Promise<Hex> {
      return basePublicClient.readContract({
        address: poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'getLastRoot',
      });
    },

    async getAddressCode(address: Address): Promise<Hex> {
      const code = await basePublicClient.getCode({ address });
      return code && code !== '0x' ? code : '0x';
    },

    async isNullifierSpent(poolAddress: Address, nullifierHash: Hex): Promise<boolean> {
      return basePublicClient.readContract({
        address: poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'isSpent',
        args: [nullifierHash],
      });
    },

    async checkRootFreshness(
      poolAddress: Address,
      root: Hex,
      minFreshnessMargin: number,
    ): Promise<RootFreshnessResult> {
      const known = await basePublicClient.readContract({
        address: poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'isKnownRoot',
        args: [root],
      });
      if (!known) {
        return { known: false, fresh: false };
      }
      if (minFreshnessMargin <= 0) {
        return { known: true, fresh: true };
      }

      const poolMeta = allowedPools.get(poolAddress.toLowerCase());
      const historySize = poolMeta?.rootHistorySize ?? DEFAULT_ROOT_HISTORY_SIZE;
      const slotsToCheck = Math.min(minFreshnessMargin, Math.max(0, historySize - 1));
      if (slotsToCheck === 0) {
        return { known: true, fresh: true };
      }

      const currentIdx = Number(
        await basePublicClient.readContract({
          address: poolAddress,
          abi: STARK_POOL_ABI,
          functionName: 'currentRootIndex',
        }),
      );

      // The oldest `slotsToCheck` slots that will be evicted next are
      // `(currentIdx + 1) % historySize` .. `(currentIdx + slotsToCheck) % historySize`.
      const slotIndices: number[] = [];
      for (let k = 1; k <= slotsToCheck; k++) {
        slotIndices.push((currentIdx + k) % historySize);
      }

      const expiringRoots = await Promise.all(
        slotIndices.map((slot) =>
          basePublicClient.readContract({
            address: poolAddress,
            abi: STARK_POOL_ABI,
            functionName: 'roots',
            args: [BigInt(slot)],
          }),
        ),
      );

      const targetLower = root.toLowerCase();
      const isNearExpiry = expiringRoots.some((r) => r.toLowerCase() === targetLower);
      return { known: true, fresh: !isNearExpiry };
    },

    async simulateWithdraw(
      req: ValidatedRelayRequest,
    ): Promise<SimulationResult | SimulationFailure> {
      try {
        await basePublicClient.simulateContract({
          address: req.poolAddress,
          abi: STARK_POOL_ABI,
          functionName: 'withdraw',
          args: [
            req.proof,
            req.root,
            req.nullifierHash,
            req.recipient,
            req.relayer,
            req.feeWei,
          ],
          account,
          gas: config.maxWithdrawGas,
        });
        return { ok: true };
      } catch (err) {
        return classifySimulationError(err);
      }
    },

    async estimateWithdrawGas(req: ValidatedRelayRequest): Promise<bigint> {
      return basePublicClient.estimateContractGas({
        address: req.poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'withdraw',
        args: [
          req.proof,
          req.root,
          req.nullifierHash,
          req.recipient,
          req.relayer,
          req.feeWei,
        ],
        account,
      });
    },

    async getPendingNonce(): Promise<number> {
      return basePublicClient.getTransactionCount({
        address: account.address,
        blockTag: 'pending',
      });
    },

    async getLatestNonce(): Promise<number> {
      return basePublicClient.getTransactionCount({
        address: account.address,
        blockTag: 'latest',
      });
    },

    async getTransactionByHash(txHash: Hex): Promise<PendingTxLookup> {
      try {
        const tx = await basePublicClient.getTransaction({ hash: txHash });
        return {
          found: true,
          nonce: tx.nonce,
          blockNumber: tx.blockNumber,
        };
      } catch (err) {
        if (
          err instanceof BaseError &&
          err.walk(
            (e) =>
              e instanceof TransactionNotFoundError ||
              (e instanceof Error && e.name === 'TransactionNotFoundError'),
          )
        ) {
          return { found: false };
        }
        throw err;
      }
    },

    async broadcastWithdraw(
      req: ValidatedRelayRequest,
      params: BroadcastParams,
    ): Promise<Hex> {
      // Sign EIP-1559 locally and submit directly via eth_sendRawTransaction on `walletClient`
      // (PRIVATE_RPC_URL when configured) so strict revert-protected builders never receive
      // unsupported `eth_fillTransaction` probes.
      const data = encodeFunctionData({
        abi: STARK_POOL_ABI,
        functionName: 'withdraw',
        args: [
          req.proof,
          req.root,
          req.nullifierHash,
          req.recipient,
          req.relayer,
          req.feeWei,
        ],
      });
      const serializedTransaction = await account.signTransaction({
        type: 'eip1559',
        chainId: customChain.id,
        to: req.poolAddress,
        data,
        nonce: params.nonce,
        gas: params.gas,
        maxFeePerGas: params.maxFeePerGas,
        maxPriorityFeePerGas: params.maxPriorityFeePerGas,
      });
      return walletClient.sendRawTransaction({ serializedTransaction });
    },

    async waitForReceipt(txHash: Hex, timeoutMs: number): Promise<TxReceiptOutcome | null> {
      try {
        const receipt = await basePublicClient.waitForTransactionReceipt({
          hash: txHash,
          timeout: timeoutMs,
          pollingInterval: Math.min(2_000, Math.max(250, Math.floor(timeoutMs / 4))),
        });
        return {
          status: receipt.status === 'success' ? 'success' : 'reverted',
          blockNumber: receipt.blockNumber,
        };
      } catch {
        return null;
      }
    },
  };

  return client;
}
