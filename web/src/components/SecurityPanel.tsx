import {
  CheckCircle2,
  Cpu,
  FileCode2,
  GlobeLock,
  HardDrive,
  KeyRound,
  Shield,
  Terminal,
} from 'lucide-react';
import type { NetworkDeployment } from '../config/deployments';
import type { PoolOnChainState } from '../hooks/usePoolState';
import type { WasmStatus } from '../prover/wasmAdapter';

interface SecurityPanelProps {
  deployment: NetworkDeployment;
  poolState: PoolOnChainState;
  wasmStatus: WasmStatus | null;
}

const IMMUTABLE_FLAGS = [
  {
    icon: KeyRound,
    title: 'Zero Admin Keys',
    detail: 'No owner, multisig, guardian, pause switch, or upgradeable proxy.',
  },
  {
    icon: Shield,
    title: 'Zero BN254 / Zero Curves',
    detail: 'No ecAdd/ecMul/ecPairing precompiles. Post-quantum hash-based soundness.',
  },
  {
    icon: Cpu,
    title: 'Hardened 3-Layer ZK STARK Verifier',
    detail:
      'On-chain Solidity DEEP-ALI + FRI verifier (18.7 KB runtime; 4/8/40/20 Alpha default: 100b Johnson / 111.6b conj., ~6.82M verifier gas).',
  },
  {
    icon: FileCode2,
    title: 'Davies-Meyer + 2-Perm Poseidon2 Sponge',
    detail:
      '27-col KoalaBear AIR with 3-layer perfect ZK (288 trace rows + 5 overlapping Q chunks + FRI mask M) and domain-separated IV_COMMIT / ZERO_VALUE.',
  },
  {
    icon: GlobeLock,
    title: 'Zero Per-Note RPC Leaks · IPFS Static',
    detail:
      'Local Withdrawal-log spent checks, uniform multi-pool sync, wallet-less relayer/export, encrypted backups, and zero external CDNs or telemetry.',
  },
];

export function SecurityPanel({
  deployment,
  poolState,
  wasmStatus,
}: SecurityPanelProps) {
  return (
    <aside className="space-y-4">
      {/* Immutable Architecture Flags */}
      <section className="zc-card rounded-2xl p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Security &amp; Verification
            </h2>
            <p className="text-[11px] text-slate-400">
              Audit-hardened Wave 2A/2B invariants
            </p>
          </div>
          <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] font-medium text-emerald-300">
            HASH-ONLY
          </span>
        </div>

        <ul className="space-y-3">
          {IMMUTABLE_FLAGS.map((flag) => {
            const Icon = flag.icon;
            return (
              <li
                key={flag.title}
                className="flex items-start gap-3 rounded-xl border border-slate-800/80 bg-[#0b0e14]/85 p-3"
              >
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10">
                  <Icon className="h-3.5 w-3.5 text-emerald-400" />
                </div>
                <div>
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                    <span>{flag.title}</span>
                    <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                  </div>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                    {flag.detail}
                  </p>
                </div>
              </li>
            );
          })}
        </ul>
      </section>

      {/* Live Verifier & Prover Runtime Inspection */}
      <section className="zc-card rounded-2xl p-5 text-xs">
        <div className="mb-3 flex items-center gap-2">
          <HardDrive className="h-4 w-4 text-cyan-400" />
          <h3 className="font-semibold text-white">Live Runtime Inspection</h3>
        </div>

        <div className="space-y-2 rounded-xl border border-slate-800 bg-[#080a0f] p-3 font-mono text-[11px]">
          <div className="flex justify-between gap-2">
            <span className="text-slate-500">Network:</span>
            <span className="text-slate-200">
              {deployment.shortName} ({deployment.chainId})
            </span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-slate-500">Tree Depth:</span>
            <span className="text-slate-200">
              {poolState.levels !== null
                ? `${poolState.levels} (2^${poolState.levels} leaves)`
                : '20 (spec)'}
            </span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-slate-500">Nullifier Check:</span>
            <span className="text-emerald-300">
              Local ({poolState.withdrawalCount} Withdrawal logs)
            </span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-slate-500">WASM Prover:</span>
            <span className={wasmStatus?.bundled ? 'text-emerald-300' : 'text-amber-300'}>
              {wasmStatus?.bundled ? 'Bundled (Local Worker)' : 'Pending prover-wasm/pkg'}
            </span>
          </div>
          {poolState.verifierInfo && (
            <>
              <div className="my-1.5 border-t border-slate-800" />
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Verifier Soundness:</span>
                <span className="text-emerald-300">
                  {poolState.verifierInfo.johnsonQuerySecurityBits.toFixed(0)}b Johnson ·{' '}
                  {poolState.verifierInfo.conjecturedSecurityBits}b conj.
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">FRI Params:</span>
                <span className="text-slate-300">
                  rho=1/{1 << poolState.verifierInfo.logBlowup}, R=
                  {poolState.verifierInfo.friNumRounds}, q={poolState.verifierInfo.friNumQueries},
                  pow={poolState.verifierInfo.friPowBits}b
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Proof Length:</span>
                <span className="text-slate-300">
                  {poolState.verifierInfo.expectedProofLen.toLocaleString()} B
                </span>
              </div>
            </>
          )}
        </div>
      </section>

      {/* Docs & Local / IPFS Self-Verification */}
      <section className="zc-card rounded-2xl p-5 text-xs">
        <div className="mb-3 flex items-center gap-2">
          <Terminal className="h-4 w-4 text-emerald-400" />
          <h3 className="font-semibold text-white">Verify &amp; Run Locally / IPFS</h3>
        </div>

        <p className="leading-relaxed text-slate-400">
          Never trust a hosted frontend blindly. Inspect the specification, threat model, and build
          this static UI locally from source or pin <code className="text-slate-200">web/dist/</code>{' '}
          to your own IPFS node:
        </p>

        <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-[#07090d] p-3 font-mono text-[10.5px] leading-relaxed text-emerald-200/90">
{`# 1. Start local Anvil & deploy suite (4/8/40/20 default)
anvil
forge script script/Deploy.s.sol:Deploy \\
  --sig "deployStandardSuite()" \\
  --rpc-url http://127.0.0.1:8545 --broadcast

# 2. Build static IPFS-ready bundle
cd web && npm ci && npm run build
ipfs add -r dist/`}
        </pre>

        <div className="mt-3.5 grid grid-cols-2 gap-2">
          <a
            href="../SPEC-ZK.md"
            target="_blank"
            rel="noreferrer"
            className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-800 bg-[#0b0e14] px-3 py-2 font-mono text-[11px] text-cyan-300 transition hover:border-cyan-500/40 hover:text-cyan-200"
          >
            <FileCode2 className="h-3.5 w-3.5" />
            <span>SPEC-ZK.md</span>
          </a>
          <a
            href="../docs/THREAT_MODEL.md"
            target="_blank"
            rel="noreferrer"
            className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-800 bg-[#0b0e14] px-3 py-2 font-mono text-[11px] text-amber-300 transition hover:border-amber-500/40 hover:text-amber-200"
          >
            <Shield className="h-3.5 w-3.5" />
            <span>THREAT_MODEL.md</span>
          </a>
        </div>
      </section>
    </aside>
  );
}
