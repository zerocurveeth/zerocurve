import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Address, Hex } from 'viem';
import { DEFAULT_PROOF_BYTES, ZERO_BYTES32 } from './abi.js';

export interface LocalProofVerifyInput {
  proof: Hex;
  root: Hex;
  nullifierHash: Hex;
  recipient: Address;
  relayer: Address;
  feeWei: bigint;
  chainId: number;
  poolAddress: Address;
}

export type LocalProofVerifier = (input: LocalProofVerifyInput) => boolean;

interface ProverWasmNodeModule {
  verify_proof_bytes(
    proofBytes: Uint8Array,
    rootHex: string,
    nullifierHashHex: string,
    recipient: string,
    relayer: string,
    feeWei: string,
    chainId: bigint,
    poolAddress: string,
  ): boolean;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const requireFromHere = createRequire(import.meta.url);

let cachedWasmModule: ProverWasmNodeModule | null = null;

/**
 * Resolve the self-contained Node WASM verifier bundle (`relayer/vendor/prover-wasm-node`),
 * falling back to the monorepo `prover-wasm/pkg-node` directory in local development.
 */
export function resolveWasmModulePath(): string {
  const candidates = [
    path.resolve(__dirname, '..', 'vendor', 'prover-wasm-node', 'prover_wasm.js'),
    path.resolve(__dirname, '..', '..', 'vendor', 'prover-wasm-node', 'prover_wasm.js'),
    path.resolve(__dirname, '..', '..', 'prover-wasm', 'pkg-node', 'prover_wasm.js'),
    path.resolve(__dirname, '..', '..', '..', 'prover-wasm', 'pkg-node', 'prover_wasm.js'),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  throw new Error(
    `Unable to locate prover-wasm Node module (checked: ${candidates.join(', ')})`,
  );
}

function loadWasmModuleOnce(): ProverWasmNodeModule {
  if (cachedWasmModule !== null) {
    return cachedWasmModule;
  }

  const modulePath = resolveWasmModulePath();
  const loaded = requireFromHere(modulePath) as Partial<ProverWasmNodeModule>;
  if (typeof loaded.verify_proof_bytes !== 'function') {
    throw new Error(`Loaded prover-wasm module at ${modulePath} does not export verify_proof_bytes`);
  }

  // One-time startup warmup so V8 compiles the WASM verify entry path eagerly:
  // typical/malformed/bad-PoW junk proofs reject in < 1 ms, and PoW-passing invalid proofs in ~5-6 ms worst-case.
  try {
    loaded.verify_proof_bytes(
      new Uint8Array(DEFAULT_PROOF_BYTES),
      ZERO_BYTES32,
      ZERO_BYTES32,
      '0x0000000000000000000000000000000000000001',
      '0x0000000000000000000000000000000000000002',
      '0',
      1n,
      '0x0000000000000000000000000000000000000003',
    );
  } catch {
    // Expected false/rejection on zeroed warmup buffer
  }

  cachedWasmModule = loaded as ProverWasmNodeModule;
  return cachedWasmModule;
}

/**
 * Create a synchronous local STARK proof verifier backed by `prover-wasm/pkg-node`'s
 * `verify_proof_bytes(...)` (ZeroCurve v0.2 Ext6 `5/7/33/20`, 124,124 B, R3-04 / G4-01).
 * Rejects typical/malformed/bad-PoW junk proofs in `< 1 ms` and PoW-passing invalid proofs
 * in `~5–6 ms` worst-case.
 */
export function createWasmLocalVerifier(): LocalProofVerifier {
  const wasm = loadWasmModuleOnce();

  return (input: LocalProofVerifyInput): boolean => {
    try {
      const proofBytes = Buffer.from(input.proof.slice(2), 'hex');
      return (
        wasm.verify_proof_bytes(
          proofBytes,
          input.root,
          input.nullifierHash,
          input.recipient,
          input.relayer,
          input.feeWei.toString(),
          BigInt(input.chainId),
          input.poolAddress,
        ) === true
      );
    } catch {
      return false;
    }
  };
}
