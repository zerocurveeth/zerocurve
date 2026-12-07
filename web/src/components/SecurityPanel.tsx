import { ChevronRight } from 'lucide-react';
import { classifyRpcPrivacy, type NetworkDeployment } from '../config/deployments';
import type { PoolOnChainState } from '../hooks/usePoolState';
import type { WasmStatus } from '../prover/wasmAdapter';

interface SecurityPanelProps {
  deployment: NetworkDeployment;
  poolState: PoolOnChainState;
  wasmStatus: WasmStatus | null;
}

export function SecurityPanel({
  deployment,
  poolState,
  wasmStatus,
}: SecurityPanelProps) {
  const rpcTier = classifyRpcPrivacy(deployment.defaultRpcUrl);
  const rpcLabel =
    rpcTier === 'local'
      ? 'Local node'
      : rpcTier === 'tor'
        ? 'Tor .onion'
        : rpcTier === 'public-third-party'
          ? 'Public RPC (self-host recommended)'
          : 'Custom RPC';

  return (
    <details className="group w-full rounded-[3px] border border-[#1e242a] bg-[#0f1215]">
      <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-2.5 font-mono text-[11px] text-[#8b96a3] select-none hover:text-[#e6ebf0]">
        <span className="inline-flex items-center gap-1.5">
          <ChevronRight className="h-3.5 w-3.5 text-[#5c6670] transition-transform group-open:rotate-90" />
          <span>Verify &amp; Cryptography</span>
        </span>
        <span className="text-[10px] text-[#5c6670]">
          {wasmStatus?.bundled ? 'WASM ready' : 'WASM pending'} · KoalaBear STARK
        </span>
      </summary>

      <div className="space-y-3 border-t border-[#1e242a] px-4 py-3.5 font-mono text-[11px] text-[#8b96a3]">
        <dl className="space-y-1.5">
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">Proof system</dt>
            <dd className="text-right text-[#d1d8e0]">KoalaBear Ext4 · Poseidon2-16 · 3-Layer ZK FRI</dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">Profiles</dt>
            <dd className="text-right text-[#d1d8e0]">5/7/34/20 (105b Johnson, &lt;128 KiB L1) · 3/8/50/20 (95b)</dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">Contracts</dt>
            <dd className="text-right text-[#d1d8e0]">StarkVerifier 18.7 KB · immutable · zero admin keys</dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">Curves / Setup</dt>
            <dd className="text-right text-[#34d399]">Zero BN254 · Zero trusted setup</dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">Network</dt>
            <dd className="text-right text-[#d1d8e0]">
              {deployment.shortName} ({deployment.chainId}) · {rpcLabel}
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">Merkle tree</dt>
            <dd className="text-right text-[#d1d8e0]">
              Depth {poolState.levels ?? 20} Davies-Meyer Poseidon2
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">Nullifier check</dt>
            <dd className="text-right text-[#d1d8e0]">
              Local ({poolState.withdrawalCount} Withdrawal log
              {poolState.withdrawalCount === 1 ? '' : 's'} · 0 per-note RPC)
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[#5c6670]">WASM Worker</dt>
            <dd className={wasmStatus?.bundled ? 'text-right text-[#34d399]' : 'text-right text-[#c99b4f]'}>
              {wasmStatus?.bundled ? 'Bundled (off-main-thread)' : 'Pending prover-wasm/pkg'}
            </dd>
          </div>

          {poolState.verifierInfo && (
            <>
              <div className="my-2 border-t border-[#1e242a]" />
              <div className="flex justify-between gap-3">
                <dt className="text-[#5c6670]">On-chain FRI</dt>
                <dd className="text-right text-[#d1d8e0]">
                  {poolState.verifierInfo.logBlowup}/{poolState.verifierInfo.friNumRounds}/
                  {poolState.verifierInfo.friNumQueries}/{poolState.verifierInfo.friPowBits} ·{' '}
                  {poolState.verifierInfo.expectedProofLen.toLocaleString()} B
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-[#5c6670]">Soundness</dt>
                <dd className="text-right text-[#34d399]">
                  {poolState.verifierInfo.johnsonQuerySecurityBits.toFixed(0)}b Johnson ·{' '}
                  {poolState.verifierInfo.conjecturedSecurityBits}b conj.
                </dd>
              </div>
            </>
          )}

          {poolState.poolAddress && (
            <div className="flex justify-between gap-3">
              <dt className="shrink-0 text-[#5c6670]">Pool</dt>
              <dd className="truncate text-right text-[#8b96a3]" title={poolState.poolAddress}>
                {poolState.poolAddress}
              </dd>
            </div>
          )}
          {poolState.verifierAddress && (
            <div className="flex justify-between gap-3">
              <dt className="shrink-0 text-[#5c6670]">Verifier</dt>
              <dd className="truncate text-right text-[#8b96a3]" title={poolState.verifierAddress}>
                {poolState.verifierAddress}
              </dd>
            </div>
          )}
        </dl>

        <div className="border-t border-[#1e242a] pt-2.5 text-[10px] leading-relaxed text-[#64707c]">
          100% static IPFS-safe build · zero telemetry · zero external CDNs. Run locally:
          <pre className="mt-1.5 overflow-x-auto rounded-[2px] border border-[#1e242a] bg-[#090b0c] p-2 text-[10px] text-[#8b96a3]">
{`cd web && npm ci && npm run build && npm run preview`}
          </pre>
        </div>
      </div>
    </details>
  );
}
