/* tslint:disable */
/* eslint-disable */

export interface GeneratedNote {
    note: string;
    secretHex: string;
    nullifierHex: string;
    commitmentHex: string;
}

export interface ParsedNote {
    denomination: string;
    secretHex: string;
    nullifierHex: string;
    commitmentHex: string;
}

export interface WithdrawProofResult {
    proofHex: string;
    rootHex: string;
    nullifierHashHex: string;
    proofBytes: number;
    proveMs: number;
    securityBits: number;
    johnsonSecurityBits: number;
    bciks20SecurityBits: number;
    profile: string;
}



/**
 * Build the Depth-20 Davies-Meyer Poseidon2-KoalaBear16 incremental Merkle root
 * matching `IncrementalMerkleTree.sol` (including `ZERO_VALUE`).
 */
export function build_merkle_root(commitments_hex: string[]): string;

/**
 * Compute the domain-separated Davies-Meyer Poseidon2-KoalaBear16 nullifier hash
 * bound to `(chain_id, pool_address)`.
 */
export function compute_nullifier_hash(nullifier_hex: string, chain_id: bigint, pool_address: string): string;

/**
 * Generate a fresh private ZeroCurve deposit note using browser CSPRNG (`crypto.getRandomValues`).
 *
 * Uses the Wave 2A domain-separated 2-permutation Poseidon2 sponge (`IV_COMMIT`).
 * Format: `zerocurve-eth-<denomination>-0x<secretHex>-0x<nullifierHex>`
 * Returns `{ note, secretHex, nullifierHex, commitmentHex }`.
 */
export function generate_note(denomination_label: string): GeneratedNote;

/**
 * Automatically install `console_error_panic_hook` when the WASM module initializes.
 */
export function init_panic_hook(): void;

/**
 * Validate and parse a ZeroCurve note string, enforcing canonical KoalaBear limbs (`< 2130706433`).
 *
 * Computes commitment via the Wave 2A domain-separated 2-permutation Poseidon2 sponge (`IV_COMMIT`).
 * Returns `{ denomination, secretHex, nullifierHex, commitmentHex }`.
 */
export function parse_note(note: string): ParsedNote;

/**
 * Generate a curve-free KoalaBear/Ext4 ZK-STARK withdrawal proof (27-col AIR, 3-layer ZK blinding).
 *
 * Supports:
 * - `security_bits = 100 | 105`: `alpha_default` (`Deploy.s.sol` default: `5/7/34/20`, 120,756 B)
 * - `security_bits = 95 | 115`: `alpha_rate8` (`3/8/50/20`, 160,916 B)
 *
 * Returns `{ proofHex, rootHex, nullifierHashHex, proofBytes, proveMs, securityBits, johnsonSecurityBits, bciks20SecurityBits, profile }`.
 */
export function prove_withdraw(note: string, commitments_hex: string[], leaf_index: number, recipient: string, relayer: string, fee_wei: string, chain_id: bigint, pool_address: string, security_bits: number): WithdrawProofResult;

/**
 * Generate a withdrawal proof selecting the hardened Wave 2A profile by name
 * (`"alpha_default"` for `5/7/34/20` or `"alpha_rate8"` for `3/8/50/20`).
 */
export function prove_withdraw_profile(note: string, commitments_hex: string[], leaf_index: number, recipient: string, relayer: string, fee_wei: string, chain_id: bigint, pool_address: string, profile: string): WithdrawProofResult;

/**
 * Verify a serialized ZeroCurve ZK-STARK withdrawal proof locally against the 7 public inputs.
 */
export function verify_proof(proof_hex: string, root_hex: string, nullifier_hash_hex: string, recipient: string, relayer: string, fee_wei: string, chain_id: bigint, pool_address: string, security_bits: number): boolean;

/**
 * Verify a raw `124,124 B` ZeroCurve v0.2 (`5/7/33/20`, Ext6) binary proof directly from
 * a `Uint8Array` against `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)`.
 * Designed for sub-2ms local pre-verification in the Node.js relayer before `eth_call` (R3-04).
 */
export function verify_proof_bytes(proof_bytes: Uint8Array | number[], root_hex: string, nullifier_hash_hex: string, recipient: string, relayer: string, fee_wei: string, chain_id: bigint, pool_address: string): boolean;

/**
 * Verify a serialized ZeroCurve ZK-STARK withdrawal proof by profile name
 * (`"alpha_default"` or `"alpha_rate8"`).
 */
export function verify_proof_profile(proof_hex: string, root_hex: string, nullifier_hash_hex: string, recipient: string, relayer: string, fee_wei: string, chain_id: bigint, pool_address: string, profile: string): boolean;
