import { useEffect, useMemo, useState } from 'react';
import { ArrowDownToLine, ArrowUpFromLine } from 'lucide-react';
import { AlphaBanner } from './components/AlphaBanner';
import { DepositTab } from './components/DepositTab';
import { Header } from './components/Header';
import { SecurityPanel } from './components/SecurityPanel';
import { SettingsDrawer } from './components/SettingsDrawer';
import { WithdrawTab } from './components/WithdrawTab';
import type { DenominationKey } from './config/denominations';
import {
  loadDeploymentOverrides,
  resolveDeployment,
  saveDeploymentOverrides,
  type DeploymentOverrides,
  type NetworkKey,
  type UserNetworkOverride,
} from './config/deployments';
import { useAllPoolsState } from './hooks/usePoolState';
import { useWallet } from './hooks/useWallet';
import { proverClient } from './prover/proverClient';
import type { WasmStatus } from './prover/wasmAdapter';

type ActiveTab = 'deposit' | 'withdraw';

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('deposit');
  const [network, setNetwork] = useState<NetworkKey>('anvil');
  const [denomination, setDenomination] = useState<DenominationKey>('1');
  const [overrides, setOverrides] = useState<DeploymentOverrides>(() =>
    loadDeploymentOverrides(),
  );
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [wasmStatus, setWasmStatus] = useState<WasmStatus | null>(null);

  const deployment = useMemo(
    () => resolveDeployment(network, overrides),
    [network, overrides],
  );

  // Audit PRIV-WEB-03: Suppress balance RPC lookups while on the Withdraw tab
  // and never passively auto-connect wallets on page load.
  const wallet = useWallet(deployment, {
    allowBalanceFetch: activeTab === 'deposit',
  });

  // Audit PRIV-WEB-01 & PRIV-WEB-04: Sync ALL configured pools (Deposit + Withdrawal logs)
  // uniformly on load so pasting a note triggers ZERO RPC requests!
  const allPoolsState = useAllPoolsState(wallet.publicClient, deployment);
  const poolState = allPoolsState.pools[denomination];

  useEffect(() => {
    let cancelled = false;
    proverClient
      .getStatus()
      .then((status) => {
        if (!cancelled) setWasmStatus(status);
      })
      .catch(() => {
        if (!cancelled) {
          setWasmStatus({
            bundled: false,
            initialized: false,
            entryPath: null,
            availableExports: [],
            error: 'Worker initialization unavailable',
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleSaveOverride = (net: NetworkKey, ov: UserNetworkOverride) => {
    const next: DeploymentOverrides = {
      ...overrides,
      [net]: ov,
    };
    setOverrides(next);
    saveDeploymentOverrides(next);
  };

  const handleResetNetwork = (net: NetworkKey) => {
    const next: DeploymentOverrides = { ...overrides };
    delete next[net];
    setOverrides(next);
    saveDeploymentOverrides(next);
  };

  return (
    <div className="zc-grid-bg flex min-h-screen flex-col text-slate-100">
      <AlphaBanner />

      <Header
        network={network}
        deployment={deployment}
        onSelectNetwork={setNetwork}
        wallet={wallet}
        onOpenSettings={() => setSettingsOpen(true)}
      />

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:py-10">
        {/* Hero Tagline */}
        <section className="mb-8 flex flex-col justify-between gap-4 border-b border-slate-800/70 pb-6 md:flex-row md:items-end">
          <div className="max-w-2xl">
            <div className="mb-2 inline-flex items-center gap-2 rounded-full border border-emerald-500/25 bg-emerald-500/8 px-3 py-1 font-mono text-[11px] text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 zc-pulse" />
              <span>KOALABEAR EXT4 · POSEIDON2-16 · 3-LAYER ZK FRI</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
              Curve-free, post-quantum Ethereum L1 privacy pools.
            </h1>
            <p className="mt-1.5 text-sm text-slate-400">
              Zero BN254. Zero pairings. Zero trusted setup. Immutable smart contracts verified
              purely by hash-based STARK proofs generated locally in your browser.
            </p>
          </div>

          <div className="flex flex-wrap gap-2 font-mono text-[11px]">
            <span className="rounded-lg border border-slate-800 bg-[#0d1117] px-3 py-1.5 text-slate-300">
              zerocurve.cash
            </span>
            <span className="rounded-lg border border-slate-800 bg-[#0d1117] px-3 py-1.5 text-slate-400">
              zerocurve.org
            </span>
          </div>
        </section>

        {/* Primary 2-Column Layout: Deposit/Withdraw Terminal + Security Panel */}
        <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
          <section className="zc-card overflow-hidden rounded-2xl lg:col-span-7">
            {/* Dead-simple 2-tab switcher */}
            <div
              className="grid grid-cols-2 border-b border-slate-800/90 bg-[#0a0d13]"
              role="tablist"
              aria-label="Pool operation"
            >
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'deposit'}
                onClick={() => setActiveTab('deposit')}
                className={`flex items-center justify-center gap-2 py-4 text-sm font-semibold transition ${
                  activeTab === 'deposit'
                    ? 'border-b-2 border-emerald-400 bg-emerald-500/8 text-emerald-300'
                    : 'text-slate-400 hover:bg-slate-900/50 hover:text-slate-200'
                }`}
              >
                <ArrowDownToLine className="h-4 w-4" />
                <span>Deposit</span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'withdraw'}
                onClick={() => setActiveTab('withdraw')}
                className={`flex items-center justify-center gap-2 py-4 text-sm font-semibold transition ${
                  activeTab === 'withdraw'
                    ? 'border-b-2 border-cyan-400 bg-cyan-500/8 text-cyan-300'
                    : 'text-slate-400 hover:bg-slate-900/50 hover:text-slate-200'
                }`}
              >
                <ArrowUpFromLine className="h-4 w-4" />
                <span>Withdraw</span>
              </button>
            </div>

            <div className="p-5 sm:p-6">
              {activeTab === 'deposit' ? (
                <DepositTab
                  deployment={deployment}
                  denomination={denomination}
                  onSelectDenomination={setDenomination}
                  poolState={poolState}
                  wallet={wallet}
                  wasmStatus={wasmStatus}
                  onOpenSettings={() => setSettingsOpen(true)}
                />
              ) : (
                <WithdrawTab
                  deployment={deployment}
                  denomination={denomination}
                  onSelectDenomination={setDenomination}
                  allPoolsState={allPoolsState}
                  wallet={wallet}
                  wasmStatus={wasmStatus}
                />
              )}
            </div>
          </section>

          <div className="lg:col-span-5">
            <SecurityPanel
              deployment={deployment}
              poolState={poolState}
              wasmStatus={wasmStatus}
            />
          </div>
        </div>
      </main>

      <footer className="border-t border-slate-800/70 bg-[#07090d]/90">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-4 py-4 font-mono text-[11px] text-slate-500">
          <span>ZeroCurve v0.1 · Curve-Free Ethereum L1 STARK Privacy Pool</span>
          <span>100% Static · IPFS-Safe · Zero Telemetry · Unaudited Alpha</span>
        </div>
      </footer>

      <SettingsDrawer
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        network={network}
        deployment={deployment}
        onSaveOverride={handleSaveOverride}
        onResetNetwork={handleResetNetwork}
      />
    </div>
  );
}

export default App;
