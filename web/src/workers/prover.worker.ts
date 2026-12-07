/// <reference lib="webworker" />

import type { Address, Hex } from 'viem';
import type { SecurityProfile } from '../config/denominations';
import { buildMerklePath } from '../crypto/poseidon2';
import {
  ensureWasmInitialized,
  getWasmStatus,
  proveWithdrawalViaWasm,
  type WasmProveResult,
  type WasmStatus,
} from '../prover/wasmAdapter';

export interface WorkerProvePayload {
  id: string;
  note: string;
  leafIndex: number;
  commitments: Hex[];
  expectedRoot: Hex | null;
  recipient: Address;
  relayer: Address;
  feeWei: string;
  chainId: number;
  poolAddress: Address;
  profile: SecurityProfile;
}

export type WorkerRequest =
  | { type: 'STATUS'; id: string }
  | { type: 'PROVE'; payload: WorkerProvePayload };

export type WorkerResponse =
  | { type: 'STATUS_RESULT'; id: string; status: WasmStatus }
  | {
      type: 'PROGRESS';
      id: string;
      stage: 'merkle' | 'wasm-init' | 'proving' | 'done';
      message: string;
      elapsedMs?: number;
    }
  | { type: 'PROVE_SUCCESS'; id: string; result: WasmProveResult }
  | { type: 'PROVE_ERROR'; id: string; error: string };

const ctx: DedicatedWorkerGlobalScope = self as unknown as DedicatedWorkerGlobalScope;

ctx.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const msg = event.data;

  if (msg.type === 'STATUS') {
    try {
      await ensureWasmInitialized();
    } catch {
      // Status carries initError
    }
    const resp: WorkerResponse = {
      type: 'STATUS_RESULT',
      id: msg.id,
      status: getWasmStatus(),
    };
    ctx.postMessage(resp);
    return;
  }

  if (msg.type === 'PROVE') {
    const p = msg.payload;
    const totalStart = performance.now();

    try {
      ctx.postMessage({
        type: 'PROGRESS',
        id: p.id,
        stage: 'merkle',
        message: 'Building depth-20 Poseidon2-KoalaBear16 Merkle path...',
      } satisfies WorkerResponse);

      const merkle = buildMerklePath(p.commitments, p.leafIndex);

      // Audit B-03: Pre-prove Merkle root integrity gate.
      // Refuse to prove if locally reconstructed Poseidon2 root mismatches on-chain getLastRoot()
      // (prevents wasting proving time or leaking withdrawal metadata against a hostile/truncated RPC).
      if (
        p.expectedRoot &&
        merkle.root.toLowerCase() !== p.expectedRoot.toLowerCase()
      ) {
        throw new Error(
          `RPC integrity check failed: locally reconstructed Merkle root (${merkle.root.slice(0, 14)}…) does not match on-chain root (${p.expectedRoot.slice(0, 14)}…). Click Sync or switch RPC before proving.`,
        );
      }

      ctx.postMessage({
        type: 'PROGRESS',
        id: p.id,
        stage: 'wasm-init',
        message: 'Initializing KoalaBear/Ext4 WASM STARK prover...',
      } satisfies WorkerResponse);

      const ready = await ensureWasmInitialized();
      if (!ready) {
        throw new Error(
          'WASM STARK prover package (../prover-wasm/pkg) is not compiled into this static bundle yet. Build `prover-wasm` with wasm-pack and re-run `npm run build` inside `web/`.',
        );
      }

      ctx.postMessage({
        type: 'PROGRESS',
        id: p.id,
        stage: 'proving',
        message: `Generating 3-layer blinded KoalaBear STARK proof (${p.profile.shortLabel}, 288 trace rows + 5 Q chunks + FRI mask M, ${p.profile.friQueries} queries + ${p.profile.friPowBits}-bit PoW)...`,
      } satisfies WorkerResponse);

      const result = await proveWithdrawalViaWasm({
        note: p.note,
        commitments: p.commitments,
        leafIndex: p.leafIndex,
        recipient: p.recipient,
        relayer: p.relayer,
        feeWei: p.feeWei,
        chainId: p.chainId,
        poolAddress: p.poolAddress,
        profile: p.profile,
      });

      const totalMs = Math.round(performance.now() - totalStart);
      const kb = (result.proofBytesLength / 1024).toFixed(1);

      ctx.postMessage({
        type: 'PROGRESS',
        id: p.id,
        stage: 'done',
        message: `Done in ${result.provingTimeMs || totalMs} ms, ${kb} KB (${result.proofBytesLength.toLocaleString()} B)${
          result.locallyVerified ? ' · Verified locally' : ''
        }`,
        elapsedMs: result.provingTimeMs || totalMs,
      } satisfies WorkerResponse);

      ctx.postMessage({
        type: 'PROVE_SUCCESS',
        id: p.id,
        result,
      } satisfies WorkerResponse);
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : String(err);
      ctx.postMessage({
        type: 'PROVE_ERROR',
        id: p.id,
        error: errorMessage,
      } satisfies WorkerResponse);
    }
  }
};
