import { useEffect, useState } from 'react';
import { Settings, X } from 'lucide-react';
import type { NetworkDeployment, NetworkKey } from '../config/deployments';
import type { WalletState } from '../hooks/useWallet';

interface HeaderProps {
  network: NetworkKey;
  deployment: NetworkDeployment;
  onSelectNetwork: (net: NetworkKey) => void;
  wallet: WalletState;
  onOpenSettings: () => void;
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
    <header className="relative border-b border-[#1e242a] bg-[#090b0c]">
      <div className="mx-auto flex max-w-[920px] items-center justify-between gap-1.5 px-2.5 py-3 sm:gap-3 sm:px-4">
        {/* Monospace wordmark */}
        <div className="flex shrink-0 items-baseline gap-1.5 font-mono">
          <span className="text-[14px] font-semibold tracking-tight text-[#e6ebf0] sm:text-[15px]">
            Zero<span className="text-[#34d399]">Curve</span>
          </span>
          <span className="hidden text-[11px] text-[#5c6670] sm:inline">v0.1</span>
        </div>

        {/* Right controls: network select, wallet, settings (Audit UI-01: 0px overflow on >=360px) */}
        <div className="flex min-w-0 items-center gap-1 font-mono text-xs sm:gap-2">
          <label htmlFor="zc-network-select" className="sr-only">
            Network
          </label>
          <select
            id="zc-network-select"
            value={network}
            onChange={(e) => onSelectNetwork(e.target.value as NetworkKey)}
            className="zc-select h-8 min-w-0 max-w-[92px] cursor-pointer rounded-[3px] px-1.5 text-[11px] text-[#d1d8e0] hover:border-[#2c353e] sm:max-w-none sm:px-2.5 sm:text-xs"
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
                  className="hidden h-8 rounded-[3px] border border-[#c99b4f]/50 bg-[#1a150c] px-2 text-[11px] text-[#dfb368] transition hover:border-[#c99b4f] sm:inline-flex sm:items-center"
                  title={`Wallet is on chain ${wallet.walletChainId}; switch to ${deployment.name}`}
                >
                  Switch
                </button>
              )}

              <div className="flex h-8 items-center gap-1 rounded-[3px] border border-[#1e242a] bg-[#0f1215] px-1.5 text-[11px] text-[#d1d8e0] sm:gap-2 sm:px-2.5">
                <span className="h-1.5 w-1.5 shrink-0 rounded-[1px] bg-[#10b981]" />
                <span className="sm:hidden" title={wallet.address}>
                  {truncateAddressCompact(wallet.address)}
                </span>
                <span className="hidden sm:inline" title={wallet.address}>
                  {truncateAddress(wallet.address)}
                </span>
                {wallet.balanceFormatted !== null && (
                  <span className="hidden border-l border-[#1e242a] pl-2 text-[#8b96a3] sm:inline">
                    {wallet.balanceFormatted} ETH
                  </span>
                )}
                <button
                  type="button"
                  onClick={wallet.disconnect}
                  className="ml-0.5 text-[#5c6670] transition hover:text-[#e6ebf0]"
                  title="Disconnect wallet"
                  aria-label="Disconnect wallet"
                >
                  <X className="h-3.5 w-3.5" />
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
                className="h-8 shrink-0 rounded-[3px] border border-[#10b981]/60 bg-[#0f1215] px-2.5 text-[11px] font-medium text-[#34d399] transition hover:border-[#34d399] hover:bg-[#10b981]/10 disabled:opacity-50 sm:px-3 sm:text-xs"
              >
                {wallet.isConnecting ? '…' : 'Connect'}
              </button>

              {walletPickerOpen && wallet.discoveredProviders.length >= 2 && (
                <div
                  role="menu"
                  aria-label="Select wallet provider"
                  className="absolute right-0 top-10 z-40 w-48 space-y-1 rounded-[3px] border border-[#2c353e] bg-[#0f1215] p-1.5 shadow-lg"
                >
                  <div className="px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-[#64707c]">
                    Select Wallet (EIP-6963)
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
                      className="flex w-full items-center justify-between rounded-[2px] border border-transparent px-2 py-1.5 text-left font-mono text-[11px] text-[#d1d8e0] transition hover:border-[#10b981]/40 hover:bg-[#10b981]/10 hover:text-[#34d399]"
                    >
                      <span className="truncate">{item.name}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          <button
            type="button"
            onClick={onOpenSettings}
            className="flex h-8 shrink-0 items-center gap-1.5 rounded-[3px] border border-[#1e242a] bg-[#0f1215] px-1.5 text-xs text-[#8b96a3] transition hover:border-[#2c353e] hover:text-[#e6ebf0] sm:px-2.5"
            title="RPC, Relayer & Contract Config"
            aria-label="Config"
          >
            <Settings className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Config</span>
          </button>
        </div>
      </div>

      {/* Mobile chain-mismatch sub-bar (Audit UI-01: keeps 360px/390px header at 0px horizontal overflow) */}
      {wallet.address && wallet.chainMismatch && (
        <div className="flex items-center justify-between gap-2 border-t border-[#c99b4f]/30 bg-[#1a150c] px-3 py-1.5 font-mono text-[11px] text-[#dfb368] sm:hidden">
          <span className="truncate">
            Wallet on chain {wallet.walletChainId} · expected {deployment.shortName}
          </span>
          <button
            type="button"
            onClick={() => void wallet.switchWalletChain(deployment)}
            className="shrink-0 rounded-[2px] border border-[#c99b4f]/60 bg-[#0f1215] px-2 py-0.5 text-[11px] font-medium text-[#dfb368] transition hover:border-[#c99b4f]"
          >
            Switch
          </button>
        </div>
      )}

      {wallet.error && (
        <div className="border-t border-[#993942]/40 bg-[#170c0e] px-4 py-1.5 text-center font-mono text-[11px] text-[#e06c75]">
          {wallet.error}
        </div>
      )}
    </header>
  );
}
