import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  createWalletClient,
  defineChain,
  getAddress,
  http,
  type Address,
  type Chain,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { STARK_POOL_ABI, STARK_VERIFIER_ABI } from './abi.js';
import type { RelayerConfig } from './config.js';
import type { PoolMetadata, ValidatedRelayRequest } from './validation.js';

export interface GasPriceSnapshot {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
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

export interface RelayerChainClient {
  readonly relayerAddress: Address;
  readonly chainId: number;
  readonly allowedPools: ReadonlyMap<string, PoolMetadata>;
  init(): Promise<void>;
  getGasPrices(): Promise<GasPriceSnapshot>;
  getRelayerBalance(): Promise<bigint>;
  isNullifierSpent(poolAddress: Address, nullifierHash: Hex): Promise<boolean>;
  simulateWithdraw(req: ValidatedRelayRequest): Promise<SimulationResult | SimulationFailure>;
  estimateWithdrawGas(req: ValidatedRelayRequest): Promise<bigint>;
  getPendingNonce(): Promise<number>;
  broadcastWithdraw(req: ValidatedRelayRequest, params: BroadcastParams): Promise<Hex>;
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
  const transport = http(config.rpcUrl, {
    timeout: 30_000,
    retryCount: 1,
  });

  const basePublicClient = createPublicClient({ transport });

  let resolvedChainId = config.expectedChainId ?? 0;
  let customChain: Chain = defineChain({
    id: resolvedChainId || 1,
    name: 'ZeroCurve EVM',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [config.rpcUrl] } },
  });
  let walletClient = createWalletClient({
    account,
    chain: customChain,
    transport,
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
      resolvedChainId = rpcChainId;
      customChain = defineChain({
        id: resolvedChainId,
        name: `EVM-${resolvedChainId}`,
        nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
        rpcUrls: { default: { http: [config.rpcUrl] } },
      });
      walletClient = createWalletClient({
        account,
        chain: customChain,
        transport,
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

        allowedPools.set(poolAddress.toLowerCase(), {
          address: poolAddress,
          denominationWei,
          verifierAddress,
          expectedProofBytes,
        });
      }
    },

    async getGasPrices(): Promise<GasPriceSnapshot> {
      try {
        const fees = await basePublicClient.estimateFeesPerGas();
        if (fees.maxFeePerGas !== undefined) {
          const maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? 1_000_000_000n;
          const maxFeePerGas =
            fees.maxFeePerGas >= maxPriorityFeePerGas
              ? fees.maxFeePerGas
              : maxPriorityFeePerGas;
          return { maxFeePerGas, maxPriorityFeePerGas };
        }
      } catch {
        // Fall back to legacy gasPrice when EIP-1559 fee history is unavailable
      }
      const gasPrice = await basePublicClient.getGasPrice();
      return {
        maxFeePerGas: gasPrice,
        maxPriorityFeePerGas: gasPrice,
      };
    },

    async getRelayerBalance(): Promise<bigint> {
      return basePublicClient.getBalance({ address: account.address });
    },

    async isNullifierSpent(poolAddress: Address, nullifierHash: Hex): Promise<boolean> {
      return basePublicClient.readContract({
        address: poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'isSpent',
        args: [nullifierHash],
      });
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

    async broadcastWithdraw(
      req: ValidatedRelayRequest,
      params: BroadcastParams,
    ): Promise<Hex> {
      return walletClient.writeContract({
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
        chain: customChain,
        nonce: params.nonce,
        gas: params.gas,
        maxFeePerGas: params.maxFeePerGas,
        maxPriorityFeePerGas: params.maxPriorityFeePerGas,
      });
    },
  };

  return client;
}
