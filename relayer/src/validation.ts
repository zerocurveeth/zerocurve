import { encodeFunctionData, getAddress, isAddress, type Address, type Hex } from 'viem';
import {
  ALLOWED_PROOF_BYTES,
  DEFAULT_PROOF_BYTES,
  EIP1559_TX_ENVELOPE_BYTES,
  MAX_L1_P2P_TX_BYTES,
  PROTOCOL_VERSION,
  STARK_POOL_ABI,
  WITHDRAW_SIGNATURE,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from './abi.js';

export interface PoolMetadata {
  address: Address;
  denominationWei: bigint;
  verifierAddress: Address;
  expectedProofBytes: number | null;
  rootHistorySize?: number;
}

export interface ValidationContext {
  chainId: number;
  relayerAddress: Address;
  allowedPools: ReadonlyMap<string, PoolMetadata>;
}

export interface ValidatedRelayRequest {
  chainId: number;
  pool: PoolMetadata;
  poolAddress: Address;
  proof: Hex;
  proofBytes: number;
  estimatedRlpTxBytes: number;
  root: Hex;
  nullifierHash: Hex;
  recipient: Address;
  relayer: Address;
  feeWei: bigint;
}

export type ValidationRejectionReason =
  | 'invalid_schema'
  | 'unsupported_version'
  | 'chain_mismatch'
  | 'pool_not_allowed'
  | 'invalid_recipient'
  | 'wrong_relayer'
  | 'invalid_proof'
  | 'tx_exceeds_p2p_limit'
  | 'invalid_bytes32'
  | 'invalid_fee'
  | 'fee_exceeds_denomination'
  | 'calldata_mismatch';

export type ValidationResult =
  | { ok: true; data: ValidatedRelayRequest }
  | {
      ok: false;
      statusCode: 400;
      reason: ValidationRejectionReason;
      error: string;
    };

const MAX_UINT256 = (1n << 256n) - 1n;
const BYTES32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_BODY_RE = /^0x[0-9a-fA-F]+$/;
const DECIMAL_UINT_RE = /^\d+$/;

function isEvenHex(value: unknown): value is Hex {
  return (
    typeof value === 'string' &&
    value.length >= 4 &&
    (value.length & 1) === 0 &&
    HEX_BODY_RE.test(value)
  );
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function reject(
  reason: ValidationRejectionReason,
  error: string,
): Extract<ValidationResult, { ok: false }> {
  return { ok: false, statusCode: 400, reason, error };
}

/**
 * Strictly validate an incoming ZeroCurve `WithdrawalCalldataPayload` JSON body
 * matching `web/src/crypto/withdrawalPayload.ts` byte-for-byte.
 */
export function validateRelayPayload(
  rawBody: unknown,
  ctx: ValidationContext,
): ValidationResult {
  if (!isPlainObject(rawBody)) {
    return reject('invalid_schema', 'Request body must be a JSON object');
  }

  if (rawBody.version !== undefined) {
    if (rawBody.version !== PROTOCOL_VERSION) {
      return reject(
        'unsupported_version',
        `Unsupported payload version; expected ${PROTOCOL_VERSION}`,
      );
    }
  }

  if (rawBody.function !== undefined) {
    if (rawBody.function !== WITHDRAW_SIGNATURE) {
      return reject(
        'invalid_schema',
        `Unsupported function signature; expected ${WITHDRAW_SIGNATURE}`,
      );
    }
  }

  if (typeof rawBody.chainId !== 'number' || !Number.isSafeInteger(rawBody.chainId)) {
    return reject('invalid_schema', 'Missing or invalid integer chainId');
  }
  if (rawBody.chainId !== ctx.chainId) {
    return reject(
      'chain_mismatch',
      `Chain ID mismatch: relayer serves chain ${ctx.chainId}, got ${rawBody.chainId}`,
    );
  }

  if (typeof rawBody.poolAddress !== 'string' || !isAddress(rawBody.poolAddress)) {
    return reject('invalid_schema', 'Missing or invalid poolAddress');
  }
  const poolAddress = getAddress(rawBody.poolAddress);

  if (rawBody.to !== undefined) {
    if (typeof rawBody.to !== 'string' || !isAddress(rawBody.to)) {
      return reject('invalid_schema', 'Invalid `to` address');
    }
    if (getAddress(rawBody.to) !== poolAddress) {
      return reject('invalid_schema', '`to` address must match `poolAddress`');
    }
  }

  const pool = ctx.allowedPools.get(poolAddress.toLowerCase());
  if (!pool) {
    return reject('pool_not_allowed', 'Pool address is not in this relayer allowlist');
  }

  if (!isPlainObject(rawBody.args)) {
    return reject('invalid_schema', 'Missing `args` object');
  }
  const args = rawBody.args;

  if (typeof args.root !== 'string' || !BYTES32_HEX_RE.test(args.root)) {
    return reject('invalid_bytes32', 'Invalid 32-byte hex `args.root`');
  }
  if (args.root.toLowerCase() === ZERO_BYTES32) {
    return reject('invalid_bytes32', '`args.root` cannot be zero');
  }

  if (typeof args.nullifierHash !== 'string' || !BYTES32_HEX_RE.test(args.nullifierHash)) {
    return reject('invalid_bytes32', 'Invalid 32-byte hex `args.nullifierHash`');
  }
  if (args.nullifierHash.toLowerCase() === ZERO_BYTES32) {
    return reject('invalid_bytes32', '`args.nullifierHash` cannot be zero');
  }

  if (typeof args.recipient !== 'string' || !isAddress(args.recipient)) {
    return reject('invalid_recipient', 'Invalid `args.recipient` address');
  }
  const recipient = getAddress(args.recipient);
  if (recipient === ZERO_ADDRESS) {
    return reject('invalid_recipient', '`args.recipient` cannot be the zero address');
  }

  if (typeof args.relayer !== 'string' || !isAddress(args.relayer)) {
    return reject('wrong_relayer', 'Invalid `args.relayer` address');
  }
  const relayer = getAddress(args.relayer);
  if (relayer.toLowerCase() !== ctx.relayerAddress.toLowerCase()) {
    return reject(
      'wrong_relayer',
      `Relayer address mismatch: proof must bind relayer ${ctx.relayerAddress}`,
    );
  }

  if (typeof args.fee !== 'string' || !DECIMAL_UINT_RE.test(args.fee)) {
    return reject('invalid_fee', '`args.fee` must be a non-negative integer string in wei');
  }
  const feeWei = BigInt(args.fee);
  if (feeWei > MAX_UINT256) {
    return reject('invalid_fee', '`args.fee` exceeds uint256 range');
  }
  if (feeWei > pool.denominationWei) {
    return reject('fee_exceeds_denomination', '`args.fee` exceeds pool denomination');
  }

  if (!isEvenHex(args.proof)) {
    return reject('invalid_proof', 'Invalid hex string for `args.proof`');
  }
  const proofBytes = (args.proof.length - 2) / 2;
  if (pool.expectedProofBytes !== null) {
    if (proofBytes !== pool.expectedProofBytes) {
      return reject(
        'invalid_proof',
        `Proof length (${proofBytes} B) does not match pool verifier (${pool.expectedProofBytes} B)`,
      );
    }
  } else if (!ALLOWED_PROOF_BYTES.has(proofBytes)) {
    return reject(
      'invalid_proof',
      `Unsupported STARK proof length (${proofBytes} bytes; expected ${DEFAULT_PROOF_BYTES} for 5/7/33/20)`,
    );
  }

  const proof = args.proof as Hex;
  const root = args.root as Hex;
  const nullifierHash = args.nullifierHash as Hex;

  const expectedCalldata = encodeFunctionData({
    abi: STARK_POOL_ABI,
    functionName: 'withdraw',
    args: [proof, root, nullifierHash, recipient, relayer, feeWei],
  });

  const calldataBytes = (expectedCalldata.length - 2) / 2;
  const estimatedRlpTxBytes = calldataBytes + EIP1559_TX_ENVELOPE_BYTES;
  if (estimatedRlpTxBytes > MAX_L1_P2P_TX_BYTES) {
    return reject(
      'tx_exceeds_p2p_limit',
      `Estimated withdrawal transaction size (${estimatedRlpTxBytes} B) exceeds Ethereum L1 128 KiB (${MAX_L1_P2P_TX_BYTES} B) P2P mempool limit`,
    );
  }

  if (rawBody.calldata !== undefined) {
    if (!isEvenHex(rawBody.calldata)) {
      return reject('calldata_mismatch', 'Invalid hex string for `calldata`');
    }
    if (
      rawBody.calldata !== expectedCalldata &&
      rawBody.calldata.toLowerCase() !== expectedCalldata.toLowerCase()
    ) {
      return reject(
        'calldata_mismatch',
        'Provided `calldata` does not match ABI-encoded `args`',
      );
    }
  }

  return {
    ok: true,
    data: {
      chainId: rawBody.chainId,
      pool,
      poolAddress,
      proof,
      proofBytes,
      estimatedRlpTxBytes,
      root,
      nullifierHash,
      recipient,
      relayer,
      feeWei,
    },
  };
}
