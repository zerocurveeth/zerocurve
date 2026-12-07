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

export function Header({
  network,
  deployment,
  onSelectNetwork,
  wallet,
  onOpenSettings,
}: HeaderProps) {
  return (
    <header className="border-b border-[#1e242a] bg-[#090b0c]">
      <div className="mx-auto flex max-w-[920px] items-center justify-between gap-2 px-3 py-3 sm:gap-3 sm:px-4">
        {/* Monospace wordmark */}
        <div className="flex shrink-0 items-baseline gap-1.5 font-mono">
          <span className="text-[14px] font-semibold tracking-tight text-[#e6ebf0] sm:text-[15px]">
            Zero<span className="text-[#34d399]">Curve</span>
          </span>
          <span className="hidden text-[11px] text-[#5c6670] sm:inline">v0.1</span>
        </div>

        {/* Right controls: network select, wallet, settings */}
        <div className="flex min-w-0 items-center gap-1.5 font-mono text-xs sm:gap-2">
          <label htmlFor="zc-network-select" className="sr-only">
            Network
          </label>
          <select
            id="zc-network-select"
            value={network}
            onChange={(e) => onSelectNetwork(e.target.value as NetworkKey)}
            className="zc-select h-8 max-w-[120px] cursor-pointer rounded-[3px] px-2 text-[11px] text-[#d1d8e0] hover:border-[#2c353e] sm:max-w-none sm:px-2.5 sm:text-xs"
          >
            <option value="sepolia">Sepolia</option>
            <option value="mainnet">Mainnet (locked)</option>
            <option value="anvil">Anvil (local)</option>
          </select>

          {wallet.address ? (
            <div className="flex items-center gap-1.5">
              {wallet.chainMismatch && (
                <button
                  type="button"
                  onClick={() => void wallet.switchWalletChain(deployment)}
                  className="h-8 rounded-[3px] border border-[#c99b4f]/50 bg-[#1a150c] px-2 text-[11px] text-[#dfb368] transition hover:border-[#c99b4f]"
                  title={`Wallet is on chain ${wallet.walletChainId}; switch to ${deployment.name}`}
                >
                  Switch
                </button>
              )}

              <div className="flex h-8 items-center gap-1.5 rounded-[3px] border border-[#1e242a] bg-[#0f1215] px-2 text-[11px] text-[#d1d8e0] sm:gap-2 sm:px-2.5">
                <span className="h-1.5 w-1.5 rounded-[1px] bg-[#10b981]" />
                <span>{truncateAddress(wallet.address)}</span>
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
            <button
              type="button"
              onClick={() => void wallet.connect()}
              disabled={wallet.isConnecting}
              className="h-8 shrink-0 rounded-[3px] border border-[#10b981]/60 bg-[#0f1215] px-2.5 text-[11px] font-medium text-[#34d399] transition hover:border-[#34d399] hover:bg-[#10b981]/10 disabled:opacity-50 sm:px-3 sm:text-xs"
            >
              {wallet.isConnecting ? '…' : 'Connect'}
            </button>
          )}

          <button
            type="button"
            onClick={onOpenSettings}
            className="flex h-8 shrink-0 items-center gap-1.5 rounded-[3px] border border-[#1e242a] bg-[#0f1215] px-2 text-xs text-[#8b96a3] transition hover:border-[#2c353e] hover:text-[#e6ebf0] sm:px-2.5"
            title="RPC, Relayer & Contract Config"
            aria-label="Config"
          >
            <Settings className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Config</span>
          </button>
        </div>
      </div>

      {wallet.error && (
        <div className="border-t border-[#993942]/40 bg-[#170c0e] px-4 py-1.5 text-center font-mono text-[11px] text-[#e06c75]">
          {wallet.error}
        </div>
      )}
    </header>
  );
}
