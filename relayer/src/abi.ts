export const RELAYER_VERSION = 'zerocurve-relayer-v0.2';
export const PROTOCOL_VERSION = 'zerocurve-withdraw-v0.1';
export const WITHDRAW_SIGNATURE =
  'withdraw(bytes,bytes32,bytes32,address,address,uint256)';

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000' as const;
export const ZERO_BYTES32 =
  '0x0000000000000000000000000000000000000000000000000000000000000000' as const;

/** Default ZeroCurve v0.2 Ext6 STARK proof byte length (`5/7/33/20`, rate 1/32). */
export const DEFAULT_PROOF_BYTES = 124_124;

/** Default ZeroCurve v0.2 Merkle ring-buffer size (`IncrementalMerkleTree.ROOT_HISTORY_SIZE`). */
export const DEFAULT_ROOT_HISTORY_SIZE = 100;

/** Ethereum EIP-7825 per-transaction gas cap (2^24 = 16,777,216 gas). */
export const EIP7825_MAX_TX_GAS = 16_777_216n;

/**
 * Hard Ethereum L1 P2P mempool transaction size cap (128 KiB = 131,072 bytes).
 * Any withdrawal whose ABI-encoded calldata + EIP-1559 RLP envelope exceeds this cap
 * is rejected locally before RPC simulation or broadcast.
 */
export const MAX_L1_P2P_TX_BYTES = 131_072;

/** Conservative upper bound for signed EIP-1559 RLP transaction envelope overhead (non-calldata bytes). */
export const EIP1559_TX_ENVELOPE_BYTES = 160;

/** Exact serialized STARK proof byte lengths allowed when pool verifier length is unspecified (`5/7/33/20`). */
export const ALLOWED_PROOF_BYTES = new Set<number>([DEFAULT_PROOF_BYTES]);

/**
 * Hardcoded ZeroCurve v0.2 Ext6 (`5/7/33/20`) verifier profile compiled into the vendored
 * `prover-wasm` Node WASM verifier. Verified against on-chain `StarkVerifier` immutables at
 * startup whenever `LOCAL_PROOF_VERIFY=true` (`G4V2-03` / `OPUSV2-07`).
 */
export const VENDORED_WASM_VERIFIER_PROFILE = {
  LOG_TRACE_LEN: 10n,
  LOG_BLOWUP: 5n,
  FRI_NUM_ROUNDS: 7n,
  FRI_NUM_QUERIES: 33n,
  FRI_POW_BITS: 20n,
  EFFECTIVE_DIGEST_BYTES: 32n,
  DOMAIN_SHIFT: 3n,
  EXT_DEGREE: 6n,
  EXPECTED_PROOF_LEN: BigInt(DEFAULT_PROOF_BYTES),
} as const;

export const STARK_POOL_ABI = [
  {
    type: 'function',
    name: 'DENOMINATION',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'VERIFIER',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
  },
  {
    type: 'function',
    name: 'LEVELS',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint32' }],
  },
  {
    type: 'function',
    name: 'ROOT_HISTORY_SIZE',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint32' }],
  },
  {
    type: 'function',
    name: 'currentRootIndex',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint32' }],
  },
  {
    type: 'function',
    name: 'getLastRoot',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'bytes32' }],
  },
  {
    type: 'function',
    name: 'roots',
    stateMutability: 'view',
    inputs: [{ name: '', type: 'uint256' }],
    outputs: [{ name: '', type: 'bytes32' }],
  },
  {
    type: 'function',
    name: 'isKnownRoot',
    stateMutability: 'view',
    inputs: [{ name: '_root', type: 'bytes32' }],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'isSpent',
    stateMutability: 'view',
    inputs: [{ name: 'nullifierHash', type: 'bytes32' }],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'nullifierHashes',
    stateMutability: 'view',
    inputs: [{ name: '', type: 'bytes32' }],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'RECIPIENT_TRANSFER_GAS_LIMIT',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'pendingWithdrawals',
    stateMutability: 'view',
    inputs: [{ name: '', type: 'address' }],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'claimPendingWithdrawal',
    stateMutability: 'nonpayable',
    inputs: [],
    outputs: [],
  },
  {
    type: 'function',
    name: 'withdraw',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'proof', type: 'bytes' },
      { name: 'root', type: 'bytes32' },
      { name: 'nullifierHash', type: 'bytes32' },
      { name: 'recipient', type: 'address' },
      { name: 'relayer', type: 'address' },
      { name: 'fee', type: 'uint256' },
    ],
    outputs: [],
  },
  { type: 'error', name: 'ZeroRecipient', inputs: [] },
  {
    type: 'error',
    name: 'FeeExceedsDenomination',
    inputs: [
      { name: 'fee', type: 'uint256' },
      { name: 'denomination', type: 'uint256' },
    ],
  },
  { type: 'error', name: 'ZeroRelayerWithNonZeroFee', inputs: [] },
  {
    type: 'error',
    name: 'NullifierAlreadySpent',
    inputs: [{ name: 'nullifierHash', type: 'bytes32' }],
  },
  {
    type: 'error',
    name: 'UnknownMerkleRoot',
    inputs: [{ name: 'root', type: 'bytes32' }],
  },
  { type: 'error', name: 'InvalidProof', inputs: [] },
  { type: 'error', name: 'RecipientTransferFailed', inputs: [] },
  { type: 'error', name: 'RelayerTransferFailed', inputs: [] },
  { type: 'error', name: 'NothingToClaim', inputs: [] },
  { type: 'error', name: 'ReentrancyDetected', inputs: [] },
  { type: 'error', name: 'DirectEthNotAccepted', inputs: [] },
] as const;

export const STARK_VERIFIER_ABI = [
  {
    type: 'function',
    name: 'EXPECTED_PROOF_LEN',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'LOG_TRACE_LEN',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'LOG_BLOWUP',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'FRI_NUM_ROUNDS',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'FRI_NUM_QUERIES',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'FRI_POW_BITS',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'EFFECTIVE_DIGEST_BYTES',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'DOMAIN_SHIFT',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'EXT_DEGREE',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
] as const;
