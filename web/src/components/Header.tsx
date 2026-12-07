import { useEffect, useState } from 'react';
import { Moon, Settings, Sun, X } from 'lucide-react';
import type { NetworkDeployment, NetworkKey } from '../config/deployments';
import type { WalletState } from '../hooks/useWallet';
import type { Theme } from '../theme';

interface HeaderProps {
  network: NetworkKey;
  deployment: NetworkDeployment;
  onSelectNetwork: (net: NetworkKey) => void;
  wallet: WalletState;
  onOpenSettings: () => void;
  theme: Theme;
  onToggleTheme: () => void;
}

function truncateAddress(addr: string): string {
  return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
}

function truncateAddressCompact(addr: string): string {
  return `${addr.slice(0, 4)}…${addr.slice(-4)}`;
}

export function Header({
  network,
  deployment,
  onSelectNetwork,
  wallet,
  onOpenSettings,
  theme,
  onToggleTheme,
}: HeaderProps) {
  const [walletPickerOpen, setWalletPickerOpen] = useState(false);

  useEffect(() => {
    if (wallet.address) {
      setWalletPickerOpen(false);
    }
  }, [wallet.address]);

  const handleConnectClick = () => {
    if (wallet.discoveredProviders.length >= 2) {
      setWalletPickerOpen((v) => !v);
      return;
    }
    void wallet.connect();
  };

  return (
    <header className="relative border-b border-[var(--zc-border)] bg-[var(--zc-canvas)]">
      <div className="mx-auto flex max-w-[920px] items-center justify-between gap-1 px-2 py-2.5 min-[390px]:gap-1.5 min-[390px]:px-2.5 sm:gap-3 sm:px-4 sm:py-3">
        {/* Monochrome wordmark with Bitcoin orange accent mark */}
        <div className="flex shrink-0 items-center gap-1 font-mono min-[390px]:gap-1.5">
          <span
            className="h-1.5 w-1.5 shrink-0 rounded-[1.5px] bg-[var(--zc-accent-btn-bg)] sm:h-2 sm:w-2"
            aria-hidden="true"
          />
          <span className="text-[12.5px] font-semibold tracking-tight text-[var(--zc-text)] min-[390px]:text-[13.5px] sm:text-[15px]">
            ZeroCurve
          </span>
          <span className="hidden text-[11px] text-[var(--zc-faint)] sm:inline">v0.1</span>
        </div>

        {/* Right controls: network select, wallet, settings, theme toggle, canary (Audit UI-01: 0px overflow on >=360px) */}
        <div className="flex min-w-0 items-center gap-[3px] font-mono text-xs min-[390px]:gap-1 sm:gap-1.5">
          <label htmlFor="zc-network-select" className="sr-only">
            Network
          </label>
          <select
            id="zc-network-select"
            value={network}
            onChange={(e) => onSelectNetwork(e.target.value as NetworkKey)}
            className="zc-select h-8 w-[62px] min-w-0 cursor-pointer rounded-[4px] px-1 text-[11px] min-[390px]:w-[72px] min-[390px]:px-1.5 sm:w-auto sm:px-2.5 sm:text-xs"
          >
            <option value="sepolia">Sepolia</option>
            <option value="mainnet">Mainnet (locked)</option>
            <option value="anvil">Anvil (local)</option>
          </select>

          {wallet.address ? (
            <div className="flex shrink-0 items-center gap-1.5">
              {wallet.chainMismatch && (
                <button
                  type="button"
                  onClick={() => void wallet.switchWalletChain(deployment)}
                  className="hidden h-8 rounded-[4px] border border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] px-2 text-[11px] font-medium text-[var(--zc-warn-text)] transition hover:brightness-110 sm:inline-flex sm:items-center"
                  title={`Wallet is on chain ${wallet.walletChainId}; switch to ${deployment.name}`}
                >
                  Switch
                </button>
              )}

              <div className="flex h-8 items-center gap-1 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-1 text-[10px] text-[var(--zc-text-secondary)] tabular-nums min-[390px]:px-1.5 min-[390px]:text-[11px] sm:gap-2 sm:px-2.5">
                <span className="h-1.5 w-1.5 shrink-0 rounded-[1px] bg-[var(--zc-accent-btn-bg)]" />
                <span className="sm:hidden" title={wallet.address}>
                  {truncateAddressCompact(wallet.address)}
                </span>
                <span className="hidden sm:inline" title={wallet.address}>
                  {truncateAddress(wallet.address)}
                </span>
                {wallet.balanceFormatted !== null && (
                  <span className="hidden border-l border-[var(--zc-border)] pl-2 text-[var(--zc-muted)] sm:inline">
                    {wallet.balanceFormatted} ETH
                  </span>
                )}
                <button
                  type="button"
                  onClick={wallet.disconnect}
                  className="text-[var(--zc-faint)] transition hover:text-[var(--zc-text)]"
                  title="Disconnect wallet"
                  aria-label="Disconnect wallet"
                >
                  <X className="h-3 w-3 sm:h-3.5 sm:w-3.5" />
                </button>
              </div>
            </div>
          ) : (
            <div className="relative shrink-0">
              <button
                type="button"
                onClick={handleConnectClick}
                disabled={wallet.isConnecting}
                aria-expanded={walletPickerOpen}
                className="h-8 shrink-0 rounded-[4px] border border-[var(--zc-border-hover)] bg-[var(--zc-card)] px-2 text-[11px] font-medium text-[var(--zc-text)] transition hover:border-[var(--zc-accent)] hover:text-[var(--zc-accent-text)] disabled:opacity-50 min-[390px]:px-2.5 sm:px-3 sm:text-xs"
              >
                {wallet.isConnecting ? '…' : 'Connect'}
              </button>

              {walletPickerOpen && wallet.discoveredProviders.length >= 2 && (
                <div
                  role="menu"
                  aria-label="Select wallet provider"
                  className="absolute right-0 top-10 z-40 w-48 space-y-1 rounded-[6px] border border-[var(--zc-border-hover)] bg-[var(--zc-card)] p-1.5 shadow-[var(--zc-popover-shadow)]"
                >
                  <div className="px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]">
                    Select Wallet
                  </div>
                  {wallet.discoveredProviders.map((item) => (
                    <button
                      key={item.uuid}
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setWalletPickerOpen(false);
                        void wallet.connect(item.provider, item.name);
                      }}
                      className="flex w-full items-center justify-between rounded-[4px] border border-transparent px-2 py-1.5 text-left font-mono text-[11px] text-[var(--zc-text-secondary)] transition hover:border-[var(--zc-accent-border)] hover:bg-[var(--zc-accent-soft)] hover:text-[var(--zc-accent-text)]"
                    >
                      <span className="truncate">{item.name}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Settings */}
          <button
            type="button"
            onClick={onOpenSettings}
            className="flex h-8 w-7 shrink-0 items-center justify-center gap-1.5 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] text-xs text-[var(--zc-muted)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)] min-[390px]:w-8 sm:w-auto sm:px-2.5"
            title="RPC, Relayer & Contract Config"
            aria-label="Config"
          >
            <Settings className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Config</span>
          </button>

          {/* Theme Toggle (Sun / Moon) */}
          <button
            type="button"
            onClick={onToggleTheme}
            className="flex h-8 w-7 shrink-0 items-center justify-center rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] text-[var(--zc-muted)] transition hover:border-[var(--zc-accent-border)] hover:text-[var(--zc-accent-text)] min-[390px]:w-8"
            aria-label="Toggle light or dark theme"
            title="Switch light / dark mode"
          >
            {theme === 'dark' ? (
              <Sun className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Moon className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>

          {/* Top-right Warrant Canary */}
          <a
            href="https://zerocurve.org/canary.html"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="Warrant Canary"
            title="Warrant Canary"
            className="zc-canary-btn flex h-8 w-7 shrink-0 items-center justify-center rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] min-[390px]:w-8"
          >
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              className="block h-[18px] w-[18px]"
              aria-hidden="true"
              focusable="false"
            >
              <path
                fill="currentColor"
                fillRule="evenodd"
                d="M12.2 6.6C13.4 3.6 17.8 3.6 19 6l3 .9-3 1.4c-.6 1.1.2 4.7-2.6 6.9-1.8 1.3-4.4 1.4-6.6.9L2.2 19.2l1.2-2.4-1.4.1 5.4-4.3c2-2.4 3.6-4.4 4.8-6Zm4.3-1.2a0.75 0.75 0 1 0 0 1.5a0.75 0.75 0 1 0 0-1.5Z"
              />
              <path
                fill="none"
                stroke="currentColor"
                strokeWidth="1.25"
                strokeLinecap="square"
                d="M12.4 16l-1 4.1M14.6 15.8l.6 4.3M9.2 20.2h8.4"
              />
            </svg>
          </a>
        </div>
      </div>

      {/* Mobile chain-mismatch sub-bar (Audit UI-01: keeps 360px/390px header at 0px horizontal overflow) */}
      {wallet.address && wallet.chainMismatch && (
        <div className="flex items-center justify-between gap-2 border-t border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] px-3 py-1.5 font-mono text-[11px] text-[var(--zc-warn-text)] sm:hidden">
          <span className="truncate">
            Wallet on chain {wallet.walletChainId} · expected {deployment.shortName}
          </span>
          <button
            type="button"
            onClick={() => void wallet.switchWalletChain(deployment)}
            className="shrink-0 rounded-[3px] border border-[var(--zc-warn-border)] bg-[var(--zc-card)] px-2 py-0.5 text-[11px] font-medium text-[var(--zc-warn-text)] transition hover:brightness-110"
          >
            Switch
          </button>
        </div>
      )}

      {wallet.error && (
        <div className="border-t border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-4 py-1.5 text-center font-mono text-[11px] text-[var(--zc-danger-text)]">
          {wallet.error}
        </div>
      )}
    </header>
  );
}
