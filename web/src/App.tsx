import { useEffect, useMemo, useState } from 'react';
import { AlphaBanner } from './components/AlphaBanner';
import { DepositTab } from './components/DepositTab';
import { Header } from './components/Header';
import { SecurityPanel } from './components/SecurityPanel';
import { SettingsDrawer } from './components/SettingsDrawer';
import { WithdrawTab } from './components/WithdrawTab';
import type { DenominationKey } from './config/denominations';
import {
  getDefaultNetwork,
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
  const [network, setNetwork] = useState<NetworkKey>(() => getDefaultNetwork());
  const [denomination, setDenomination] = useState<DenominationKey>('0.1');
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
  // uniformly when deployed on non-local RPC so pasting a note triggers ZERO RPC requests.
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
    <div className="flex min-h-screen flex-col bg-[#090b0c] text-[#e6ebf0]">
      <AlphaBanner deployment={deployment} />

      <Header
        network={network}
        deployment={deployment}
        onSelectNetwork={setNetwork}
        wallet={wallet}
        onOpenSettings={() => setSettingsOpen(true)}
      />

      <main className="mx-auto flex w-full max-w-[460px] flex-1 flex-col justify-center px-4 py-8 sm:py-12">
        <div className="w-full space-y-3">
          {/* Primary Deposit | Withdraw Card */}
          <section className="zc-card rounded-[3px]">
            <div
              className="grid grid-cols-2 border-b border-[#1e242a]"
              role="tablist"
              aria-label="Pool operation"
            >
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'deposit'}
                onClick={() => setActiveTab('deposit')}
                className={`relative h-11 font-mono text-xs font-medium uppercase tracking-wider transition ${
                  activeTab === 'deposit'
                    ? 'text-[#34d399]'
                    : 'text-[#64707c] hover:text-[#b4bec8]'
                }`}
              >
                <span>Deposit</span>
                {activeTab === 'deposit' && (
                  <span className="absolute inset-x-0 bottom-0 h-[2px] bg-[#10b981]" />
                )}
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'withdraw'}
                onClick={() => setActiveTab('withdraw')}
                className={`relative h-11 font-mono text-xs font-medium uppercase tracking-wider transition ${
                  activeTab === 'withdraw'
                    ? 'text-[#34d399]'
                    : 'text-[#64707c] hover:text-[#b4bec8]'
                }`}
              >
                <span>Withdraw</span>
                {activeTab === 'withdraw' && (
                  <span className="absolute inset-x-0 bottom-0 h-[2px] bg-[#10b981]" />
                )}
              </button>
            </div>

            <div className="p-4 sm:p-5">
              {/* Audit UI-10: Keep both tabs mounted so switching tabs preserves unsubmitted notes/proofs */}
              <div className={activeTab === 'deposit' ? 'block' : 'hidden'}>
                <DepositTab
                  deployment={deployment}
                  denomination={denomination}
                  onSelectDenomination={setDenomination}
                  poolState={poolState}
                  wallet={wallet}
                  wasmStatus={wasmStatus}
                  onOpenSettings={() => setSettingsOpen(true)}
                />
              </div>
              <div className={activeTab === 'withdraw' ? 'block' : 'hidden'}>
                <WithdrawTab
                  deployment={deployment}
                  denomination={denomination}
                  onSelectDenomination={setDenomination}
                  allPoolsState={allPoolsState}
                  wallet={wallet}
                  wasmStatus={wasmStatus}
                />
              </div>
            </div>
          </section>

          {/* Collapsible Technical Verification Details */}
          <SecurityPanel
            deployment={deployment}
            poolState={poolState}
            wasmStatus={wasmStatus}
          />
        </div>
      </main>

      <footer className="border-t border-[#1e242a] bg-[#090b0c]">
        <div className="mx-auto flex max-w-[920px] flex-wrap items-center justify-center gap-x-3 gap-y-1.5 px-4 py-3.5 font-mono text-[11px] text-[#5c6670]">
          <a
            href="https://docs.zerocurve.org"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[#b4bec8]"
          >
            Docs
          </a>
          <span className="text-[#2a323b]">·</span>
          <a
            href="https://zerocurve.org/paper.html"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[#b4bec8]"
          >
            Paper
          </a>
          <span className="text-[#2a323b]">·</span>
          <a
            href="https://docs.zerocurve.org/audits/final-signoff.html"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[#b4bec8]"
          >
            Audits
          </a>
          <span className="text-[#2a323b]">·</span>
          <a
            href="https://github.com/zerocurve-eth/zerocurve-eth"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[#b4bec8]"
          >
            GitHub
          </a>
          <span className="text-[#2a323b]">·</span>
          <span>Zero BN254 · Curve-Free STARK</span>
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
