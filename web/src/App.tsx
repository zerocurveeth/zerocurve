import { useEffect, useMemo, useState } from 'react';
import { AlphaBanner } from './components/AlphaBanner';
import { DepositTab } from './components/DepositTab';
import { Header } from './components/Header';
import { PendingWithdrawalBanner } from './components/PendingWithdrawalBanner';
import { SecurityPanel } from './components/SecurityPanel';
import { SettingsDrawer } from './components/SettingsDrawer';
import { WithdrawTab } from './components/WithdrawTab';
import type { DenominationKey } from './config/denominations';
import {
  getDefaultNetwork,
  hasActiveCustomContracts,
  hasActiveCustomRelayer,
  hasActiveCustomRpc,
  isPathStyleIpfsGateway,
  loadDeploymentOverrides,
  pickDeployedDenomination,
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
import {
  applyTheme,
  persistTheme,
  readStoredTheme,
  resolveInitialTheme,
  type Theme,
} from './theme';

type ActiveTab = 'deposit' | 'withdraw';

export function App() {
  const [theme, setTheme] = useState<Theme>(() =>
    document.documentElement.dataset.theme === 'light'
      ? 'light'
      : document.documentElement.dataset.theme === 'dark'
        ? 'dark'
        : resolveInitialTheme(),
  );
  const [activeTab, setActiveTab] = useState<ActiveTab>('deposit');
  const [network, setNetwork] = useState<NetworkKey>(() => getDefaultNetwork());
  const [overrides, setOverrides] = useState<DeploymentOverrides>(() =>
    loadDeploymentOverrides(),
  );
  const [denomination, setDenomination] = useState<DenominationKey>(() =>
    pickDeployedDenomination(
      resolveDeployment(getDefaultNetwork(), loadDeploymentOverrides()),
      '0.1',
    ),
  );
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [wasmStatus, setWasmStatus] = useState<WasmStatus | null>(null);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    const mql = window.matchMedia?.('(prefers-color-scheme: light)');
    if (!mql) return;
    const onChange = (e: MediaQueryListEvent) => {
      if (readStoredTheme() !== null) return;
      const next: Theme = e.matches ? 'light' : 'dark';
      applyTheme(next);
      setTheme(next);
    };
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
  }, []);

  const handleToggleTheme = () => {
    const next: Theme = theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    persistTheme(next);
    setTheme(next);
  };

  const deployment = useMemo(
    () => resolveDeployment(network, overrides),
    [network, overrides],
  );

  const pathStyleIpfs = useMemo(() => isPathStyleIpfsGateway(), []);
  const customContractsActive = useMemo(
    () => hasActiveCustomContracts(network, deployment),
    [network, deployment],
  );
  const customRpcActive = useMemo(
    () => hasActiveCustomRpc(network, deployment),
    [network, deployment],
  );
  const customRelayerActive = useMemo(
    () => hasActiveCustomRelayer(network, deployment),
    [network, deployment],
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
  const pendingWithdrawalAmount =
    wallet.address && poolState.status === 'ready'
      ? (poolState.pendingByRecipient[wallet.address.toLowerCase()] ?? 0n)
      : 0n;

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

  const handleSelectNetwork = (nextNet: NetworkKey) => {
    setNetwork(nextNet);
    const nextDeployment = resolveDeployment(nextNet, overrides);
    setDenomination((current) => pickDeployedDenomination(nextDeployment, current));
  };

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
    <div className="flex min-h-screen flex-col bg-[var(--zc-canvas)] text-[var(--zc-text)]">
      <AlphaBanner deployment={deployment} />

      {pathStyleIpfs && (
        <div
          role="alert"
          className="border-b border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-3 py-1.5 text-center font-mono text-[11px] leading-snug text-[var(--zc-danger-text)] break-words"
        >
          Shared-origin IPFS path gateway detected. For origin isolation, use a subdomain gateway
          (&lt;cid&gt;.ipfs.dweb.link), ENS (alpha.zerocurve.eth.limo), or
          https://app.zerocurve.org.
        </div>
      )}

      {customContractsActive && (
        <div
          role="alert"
          className="border-b border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-3 py-1.5 text-center font-mono text-[11px] font-medium leading-snug text-[var(--zc-danger-text)] break-words"
        >
          Custom contract addresses active — verify every address before depositing (session only)
          {customRpcActive ? ' · Custom RPC active' : ''}
          {customRelayerActive ? ' · Custom relayer active' : ''}
        </div>
      )}

      {!customContractsActive && (customRpcActive || customRelayerActive) && (
        <div
          role="status"
          className="border-b border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] px-3 py-1.5 text-center font-mono text-[11px] leading-snug text-[var(--zc-warn-text)] break-words"
        >
          {[
            customRpcActive ? 'Custom RPC active' : null,
            customRelayerActive ? 'Custom relayer active' : null,
          ]
            .filter(Boolean)
            .join(' · ')}
        </div>
      )}

      <Header
        network={network}
        deployment={deployment}
        onSelectNetwork={handleSelectNetwork}
        wallet={wallet}
        onOpenSettings={() => setSettingsOpen(true)}
        theme={theme}
        onToggleTheme={handleToggleTheme}
      />

      <main className="mx-auto flex w-full max-w-[464px] flex-1 flex-col justify-center px-4 pt-8 pb-12 sm:py-12">
        <div className="w-full space-y-3">
          {/* Primary Deposit | Withdraw Card */}
          <section className="zc-card overflow-hidden rounded-[6px]">
            <div
              className="grid grid-cols-2 border-b border-[var(--zc-border)] bg-[var(--zc-subtle)]"
              role="tablist"
              aria-label="Pool operation"
            >
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'deposit'}
                onClick={() => setActiveTab('deposit')}
                className={`relative h-11 font-mono text-xs font-medium uppercase tracking-[0.08em] transition ${
                  activeTab === 'deposit'
                    ? 'bg-[var(--zc-card)] text-[var(--zc-text)]'
                    : 'text-[var(--zc-muted)] hover:text-[var(--zc-text)]'
                }`}
              >
                <span>Deposit</span>
                {activeTab === 'deposit' && (
                  <span className="absolute inset-x-0 bottom-0 h-[2px] bg-[var(--zc-accent-btn-bg)]" />
                )}
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'withdraw'}
                onClick={() => setActiveTab('withdraw')}
                className={`relative h-11 border-l border-[var(--zc-border)] font-mono text-xs font-medium uppercase tracking-[0.08em] transition ${
                  activeTab === 'withdraw'
                    ? 'bg-[var(--zc-card)] text-[var(--zc-text)]'
                    : 'text-[var(--zc-muted)] hover:text-[var(--zc-text)]'
                }`}
              >
                <span>Withdraw</span>
                {activeTab === 'withdraw' && (
                  <span className="absolute inset-x-0 bottom-0 h-[2px] bg-[var(--zc-accent-btn-bg)]" />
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
                  onOpenSettings={() => setSettingsOpen(true)}
                />
              </div>
            </div>

            <PendingWithdrawalBanner
              deployment={deployment}
              poolState={poolState}
              wallet={wallet}
              pendingAmount={pendingWithdrawalAmount}
              onRefreshPool={allPoolsState.refreshAll}
            />
          </section>

          {/* Collapsible Technical Verification Details */}
          <SecurityPanel
            deployment={deployment}
            poolState={poolState}
            wasmStatus={wasmStatus}
          />
        </div>
      </main>

      <footer className="border-t border-[var(--zc-border)] bg-[var(--zc-canvas)]">
        <div className="mx-auto flex max-w-[920px] flex-wrap items-center justify-center gap-x-3 gap-y-1.5 px-4 py-3.5 font-mono text-[11px] text-[var(--zc-faint)]">
          {!deployment.alphaLocked && (
            <>
              <span className="text-[var(--zc-muted)]">
                {deployment.shortName} {deployment.isTestnet ? 'Alpha' : 'Beta'}
              </span>
              <span className="text-[var(--zc-border-hover)]">·</span>
            </>
          )}
          <a
            href="https://docs.zerocurve.org"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[var(--zc-accent-text)]"
          >
            Docs
          </a>
          <span className="text-[var(--zc-border-hover)]">·</span>
          <a
            href="https://zerocurve.org/paper.html"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[var(--zc-accent-text)]"
          >
            Whitepaper
          </a>
          <span className="text-[var(--zc-border-hover)]">·</span>
          <a
            href="https://docs.zerocurve.org/audits/final-signoff.html"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[var(--zc-accent-text)]"
          >
            Audits
          </a>
          <span className="text-[var(--zc-border-hover)]">·</span>
          <a
            href="https://github.com/zerocurveeth/zerocurve"
            target="_blank"
            rel="noreferrer noopener"
            className="transition hover:text-[var(--zc-accent-text)]"
          >
            GitHub
          </a>
          <span className="text-[var(--zc-border-hover)]">·</span>
          <a
            href="https://x.com/zer0curve"
            target="_blank"
            rel="noopener noreferrer"
            className="transition hover:text-[var(--zc-accent-text)]"
          >
            X (@zer0curve)
          </a>
          <span className="text-[var(--zc-border-hover)]">·</span>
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
