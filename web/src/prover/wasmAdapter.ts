import {
  WASM_BUNDLED,
  WASM_ENTRY_PATH,
  wasmModule,
} from 'virtual:zerocurve-prover-wasm';
import type { Address, Hex } from 'viem';
import type { DenominationKey, SecurityProfile } from '../config/denominations';

export interface WasmGeneratedNote {
  note: string;
  secretHex: Hex;
  nullifierHex: Hex;
  commitmentHex: Hex;
  nullifierHashHex?: Hex;
}

export interface WasmProveRequest {
  note: string;
  commitments: Hex[];
  leafIndex: number;
  recipient: Address;
  relayer: Address;
  feeWei: string;
  chainId: number;
  poolAddress: Address;
  profile: SecurityProfile;
}

export interface WasmProveResult {
  proofHex: Hex;
  proofBytesLength: number;
  root: Hex;
  nullifierHash: Hex;
  provingTimeMs: number;
  securityBits: number;
  johnsonSecurityBits: number;
  bciks20SecurityBits: number;
  profile: string;
  locallyVerified: boolean;
}

export interface WasmStatus {
  bundled: boolean;
  initialized: boolean;
  entryPath: string | null;
  availableExports: string[];
  error: string | null;
}

interface RawProofOutput {
  proofHex: string;
  rootHex: string;
  nullifierHashHex: string;
  proofBytes: number;
  proveMs: number;
  securityBits: number;
  johnsonSecurityBits?: number;
  bciks20SecurityBits?: number;
  profile?: string;
}

interface ProverWasmBindings {
  default?: () => Promise<unknown>;
  generate_note?: (denominationLabel: string) => {
    note: string;
    secretHex: string;
    nullifierHex: string;
    commitmentHex: string;
  };
  parse_note?: (note: string) => {
    denomination: string;
    secretHex: string;
    nullifierHex: string;
    commitmentHex: string;
  };
  compute_nullifier_hash?: (
    nullifierHex: string,
    chainId: bigint,
    poolAddress: string,
  ) => string;
  build_merkle_root?: (commitmentsHex: string[]) => string;
  prove_withdraw?: (
    note: string,
    commitmentsHex: string[],
    leafIndex: number,
    recipient: string,
    relayer: string,
    feeWei: string,
    chainId: bigint,
    poolAddress: string,
    securityBits: number,
  ) => RawProofOutput;
  prove_withdraw_profile?: (
    note: string,
    commitmentsHex: string[],
    leafIndex: number,
    recipient: string,
    relayer: string,
    feeWei: string,
    chainId: bigint,
    poolAddress: string,
    profile: string,
  ) => RawProofOutput;
  verify_proof?: (
    proofHex: string,
    rootHex: string,
    nullifierHashHex: string,
    recipient: string,
    relayer: string,
    feeWei: string,
    chainId: bigint,
    poolAddress: string,
    securityBits: number,
  ) => boolean;
  verify_proof_profile?: (
    proofHex: string,
    rootHex: string,
    nullifierHashHex: string,
    recipient: string,
    relayer: string,
    feeWei: string,
    chainId: bigint,
    poolAddress: string,
    profile: string,
  ) => boolean;
}

let initPromise: Promise<void> | null = null;
let initialized = false;
let initError: string | null = null;

function getBindings(): ProverWasmBindings | null {
  return wasmModule as ProverWasmBindings | null;
}

export function getWasmStatus(): WasmStatus {
  const mod = wasmModule;
  const availableExports = mod
    ? Object.keys(mod).filter((k) => typeof mod[k] === 'function')
    : [];
  return {
    bundled: WASM_BUNDLED,
    initialized,
    entryPath: WASM_ENTRY_PATH,
    availableExports,
    error: initError,
  };
}

export async function ensureWasmInitialized(): Promise<boolean> {
  const bindings = getBindings();
  if (!WASM_BUNDLED || !bindings) {
    return false;
  }
  if (initialized) {
    return true;
  }
  if (!initPromise) {
    initPromise = (async () => {
      try {
        if (typeof bindings.default === 'function') {
          await bindings.default();
        }
        initialized = true;
        initError = null;
      } catch (err) {
        initError = err instanceof Error ? err.message : String(err);
        initialized = false;
        throw err;
      }
    })();
  }
  await initPromise;
  return initialized;
}

/**
 * Generate a fresh private ZeroCurve deposit note through `prover-wasm/pkg`
 * (`generate_note` + `compute_nullifier_hash`).
 */
export async function tryGenerateNoteViaWasm(
  denomination: DenominationKey,
  chainId: number,
  poolAddress: Address | null,
): Promise<WasmGeneratedNote | null> {
  const ready = await ensureWasmInitialized();
  const bindings = getBindings();
  if (!ready || !bindings?.generate_note) return null;

  const generated = bindings.generate_note(denomination);
  let nullifierHashHex: Hex | undefined;
  if (poolAddress && bindings.compute_nullifier_hash) {
    nullifierHashHex = bindings.compute_nullifier_hash(
      generated.nullifierHex,
      BigInt(chainId),
      poolAddress,
    ) as Hex;
  }

  return {
    note: generated.note,
    secretHex: generated.secretHex as Hex,
    nullifierHex: generated.nullifierHex as Hex,
    commitmentHex: generated.commitmentHex as Hex,
    nullifierHashHex,
  };
}

/**
 * Execute full ZeroCurve v0.2 KoalaBear/Ext6 ZK-STARK withdrawal proof generation inside
 * `prover-wasm/pkg`, followed by local verification via `verify_proof_profile` / `verify_proof`.
 */
export async function proveWithdrawalViaWasm(req: WasmProveRequest): Promise<WasmProveResult> {
  const ready = await ensureWasmInitialized();
  const bindings = getBindings();
  if (!ready || (!bindings?.prove_withdraw_profile && !bindings?.prove_withdraw)) {
    throw new Error(
      'WASM STARK prover module (../prover-wasm/pkg) is not built yet. Build prover-wasm with wasm-pack and re-run `npm run build` in web/.',
    );
  }

  const out = bindings.prove_withdraw_profile
    ? bindings.prove_withdraw_profile(
        req.note,
        req.commitments,
        req.leafIndex,
        req.recipient,
        req.relayer,
        req.feeWei,
        BigInt(req.chainId),
        req.poolAddress,
        req.profile.id,
      )
    : bindings.prove_withdraw!(
        req.note,
        req.commitments,
        req.leafIndex,
        req.recipient,
        req.relayer,
        req.feeWei,
        BigInt(req.chainId),
        req.poolAddress,
        req.profile.wasmSecurityBitsArg,
      );

  let locallyVerified = false;
  if (bindings.verify_proof_profile) {
    locallyVerified = bindings.verify_proof_profile(
      out.proofHex,
      out.rootHex,
      out.nullifierHashHex,
      req.recipient,
      req.relayer,
      req.feeWei,
      BigInt(req.chainId),
      req.poolAddress,
      req.profile.id,
    );
    if (!locallyVerified) {
      throw new Error('Local STARK self-verification failed on generated proof.');
    }
  } else if (bindings.verify_proof) {
    locallyVerified = bindings.verify_proof(
      out.proofHex,
      out.rootHex,
      out.nullifierHashHex,
      req.recipient,
      req.relayer,
      req.feeWei,
      BigInt(req.chainId),
      req.poolAddress,
      req.profile.wasmSecurityBitsArg,
    );
    if (!locallyVerified) {
      throw new Error('Local STARK self-verification failed on generated proof.');
    }
  }

  return {
    proofHex: out.proofHex as Hex,
    proofBytesLength: out.proofBytes,
    root: out.rootHex as Hex,
    nullifierHash: out.nullifierHashHex as Hex,
    provingTimeMs: Math.round(out.proveMs),
    securityBits: out.securityBits,
    johnsonSecurityBits: out.johnsonSecurityBits ?? req.profile.johnsonQueryBits,
    bciks20SecurityBits: out.bciks20SecurityBits ?? req.profile.bciks20ProvenBits,
    profile: out.profile ?? req.profile.id,
    locallyVerified,
  };
}
