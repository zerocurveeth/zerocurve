import { ChevronRight } from 'lucide-react';
import {
  classifyRpcPrivacy,
  getSourcifyContractUrl,
  isPublicNetworkChainId,
  type NetworkDeployment,
} from '../config/deployments';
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
    <details className="zc-card group w-full overflow-hidden rounded-[6px]">
      <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-2.5 font-mono text-[11px] text-[var(--zc-muted)] transition select-none hover:text-[var(--zc-text)]">
        <span className="inline-flex items-center gap-1.5">
          <ChevronRight className="h-3.5 w-3.5 text-[var(--zc-faint)] transition-transform group-open:rotate-90 group-open:text-[var(--zc-accent-text)]" />
          <span>Verify &amp; Cryptography</span>
        </span>
        <span className="text-[10px] text-[var(--zc-faint)]">
          {wasmStatus?.bundled ? 'WASM ready' : 'WASM pending'} · KoalaBear STARK
        </span>
      </summary>

      <div className="space-y-3 border-t border-[var(--zc-border)] px-4 py-3.5 font-mono text-[11px] text-[var(--zc-muted)]">
        <dl className="space-y-1.5 tabular-nums">
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">Proof system</dt>
            <dd className="text-right text-[var(--zc-text-secondary)]">
              KoalaBear Ext6 · Poseidon2-16 · ZK FRI
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">Profiles</dt>
            <dd className="text-right text-[var(--zc-text-secondary)]">
              5/7/33/20 (101.87b BCIKS20 · 102.5b Johnson, &lt;128 KiB L1) · 3/8/54/20
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">Contracts</dt>
            <dd className="text-right text-[var(--zc-text-secondary)]">
              StarkVerifier 21.3 KB · immutable · no admin
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">Curves / Setup</dt>
            <dd className="text-right font-medium text-[var(--zc-text)]">
              Zero BN254 · Zero trusted setup
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">Network</dt>
            <dd className="text-right text-[var(--zc-text-secondary)]">
              {deployment.shortName} ({deployment.chainId}) · {rpcLabel}
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">Merkle tree</dt>
            <dd className="text-right text-[var(--zc-text-secondary)]">
              Depth {poolState.levels ?? 20} Davies-Meyer Poseidon2
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">Nullifier check</dt>
            <dd className="text-right text-[var(--zc-text-secondary)]">
              Local ({poolState.withdrawalCount} Withdrawal log
              {poolState.withdrawalCount === 1 ? '' : 's'} · 0 per-note RPC)
            </dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-[var(--zc-faint)]">WASM Worker</dt>
            <dd
              className={
                wasmStatus?.bundled
                  ? 'text-right font-medium text-[var(--zc-text)]'
                  : 'text-right text-[var(--zc-warn-text)]'
              }
            >
              {wasmStatus?.bundled ? 'Bundled (off-main-thread)' : 'Pending prover-wasm/pkg'}
            </dd>
          </div>

          {poolState.verifierInfo && (
            <>
              <div className="my-2 border-t border-[var(--zc-border)]" />
              <div className="flex justify-between gap-3">
                <dt className="text-[var(--zc-faint)]">On-chain FRI</dt>
                <dd className="text-right text-[var(--zc-text-secondary)]">
                  {poolState.verifierInfo.logBlowup}/{poolState.verifierInfo.friNumRounds}/
                  {poolState.verifierInfo.friNumQueries}/{poolState.verifierInfo.friPowBits} ·{' '}
                  {poolState.verifierInfo.expectedProofLen.toLocaleString()} B
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-[var(--zc-faint)]">Soundness</dt>
                <dd className="text-right font-medium text-[var(--zc-text)]">
                  {poolState.verifierInfo.bciks20ProvenSecurityBits.toFixed(2)}b BCIKS20 (𝔽
                  <sub>p⁶</sub>) · {poolState.verifierInfo.johnsonQuerySecurityBits.toFixed(1)}b
                  Johnson q+PoW · {poolState.verifierInfo.conjecturedSecurityBits}b conj.
                </dd>
              </div>
            </>
          )}

          {poolState.poolAddress && (
            <div className="space-y-0.5">
              <div className="flex justify-between gap-3">
                <dt className="shrink-0 text-[var(--zc-faint)]">Pool</dt>
                <dd
                  className="truncate text-right text-[var(--zc-muted)]"
                  title={poolState.poolAddress}
                >
                  {poolState.poolAddress}
                </dd>
              </div>
              {isPublicNetworkChainId(deployment.chainId) && (
                <div className="flex justify-end gap-2 text-[10px]">
                  {getSourcifyContractUrl(deployment.chainId, poolState.poolAddress) && (
                    <a
                      href={getSourcifyContractUrl(deployment.chainId, poolState.poolAddress)!}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="text-[var(--zc-accent-text)] hover:underline"
                    >
                      Sourcify
                    </a>
                  )}
                  {deployment.explorerUrl && (
                    <>
                      <span className="text-[var(--zc-border-hover)]">·</span>
                      <a
                        href={`${deployment.explorerUrl}/address/${poolState.poolAddress}`}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="text-[var(--zc-muted)] hover:text-[var(--zc-accent-text)] hover:underline"
                      >
                        Etherscan
                      </a>
                    </>
                  )}
                </div>
              )}
            </div>
          )}
          {poolState.verifierAddress && (
            <div className="space-y-0.5">
              <div className="flex justify-between gap-3">
                <dt className="shrink-0 text-[var(--zc-faint)]">Verifier</dt>
                <dd
                  className="truncate text-right text-[var(--zc-muted)]"
                  title={poolState.verifierAddress}
                >
                  {poolState.verifierAddress}
                </dd>
              </div>
              {isPublicNetworkChainId(deployment.chainId) && (
                <div className="flex justify-end gap-2 text-[10px]">
                  {getSourcifyContractUrl(deployment.chainId, poolState.verifierAddress) && (
                    <a
                      href={getSourcifyContractUrl(deployment.chainId, poolState.verifierAddress)!}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="text-[var(--zc-accent-text)] hover:underline"
                    >
                      Sourcify
                    </a>
                  )}
                  {deployment.explorerUrl && (
                    <>
                      <span className="text-[var(--zc-border-hover)]">·</span>
                      <a
                        href={`${deployment.explorerUrl}/address/${poolState.verifierAddress}`}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="text-[var(--zc-muted)] hover:text-[var(--zc-accent-text)] hover:underline"
                      >
                        Etherscan
                      </a>
                    </>
                  )}
                </div>
              )}
            </div>
          )}
        </dl>

        <div className="border-t border-[var(--zc-border)] pt-2.5 text-[10px] leading-relaxed text-[var(--zc-faint)]">
          Static IPFS build · no telemetry · no external CDNs.
          <pre className="mt-1.5 overflow-x-auto rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-inset)] p-2 text-[10px] text-[var(--zc-muted)]">
{`cd web && npm ci && npm run build && npm run preview`}
          </pre>
        </div>
      </div>
    </details>
  );
}
