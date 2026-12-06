import {
  AlertTriangle,
  Lock,
  LogOut,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Wallet,
} from 'lucide-react';
import {
  DEFAULT_DEPLOYMENTS,
  classifyRpcPrivacy,
  type NetworkDeployment,
  type NetworkKey,
} from '../config/deployments';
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
  const networkKeys: NetworkKey[] = ['anvil', 'sepolia', 'mainnet'];
  const rpcPrivacy = classifyRpcPrivacy(deployment.defaultRpcUrl);

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#090b0f]/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3.5">
        {/* Brand Identity */}
        <div className="flex items-center gap-3">
          <div className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-950/30 shadow-[0_0_24px_-6px_rgba(16,185,129,0.45)]">
            <svg
              viewBox="0 0 64 64"
              className="h-6 w-6"
              aria-hidden="true"
            >
              <path
                d="M16 18h32L16 46h32"
                fill="none"
                stroke="#10b981"
                strokeWidth="5.5"
                strokeLinecap="square"
                strokeLinejoin="miter"
              />
              <circle cx="48" cy="18" r="3.5" fill="#22d3ee" />
              <circle cx="16" cy="46" r="3.5" fill="#22d3ee" />
            </svg>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-lg font-bold tracking-tight text-white">
                Zero<span className="text-emerald-400">Curve</span>
              </span>
              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider text-emerald-300">
                STARK L1
              </span>
            </div>
            <p className="hidden text-[11px] text-slate-400 sm:block">
              Curve-free, post-quantum Ethereum L1 privacy pools · zerocurve.cash
            </p>
          </div>
        </div>

        {/* Network Switcher + RPC Privacy Badge + Wallet + Settings */}
        <div className="flex flex-wrap items-center gap-2">
          {/* RPC Privacy Disclosure Badge (Audit PRIV-WEB-06) */}
          <button
            type="button"
            onClick={onOpenSettings}
            title={`Current RPC: ${deployment.defaultRpcUrl}. Click to configure a self-hosted Ethereum node.`}
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-[11px] transition ${
              rpcPrivacy === 'local'
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15'
                : rpcPrivacy === 'tor'
                  ? 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300 hover:bg-cyan-500/15'
                  : rpcPrivacy === 'public-third-party'
                    ? 'border-amber-500/45 bg-amber-950/35 text-amber-200 hover:bg-amber-950/55'
                    : 'border-slate-700 bg-[#0e1218] text-slate-300 hover:border-slate-600'
            }`}
          >
            {rpcPrivacy === 'public-third-party' ? (
              <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-400" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
            )}
            <span>
              {rpcPrivacy === 'local' && 'Local Node'}
              {rpcPrivacy === 'tor' && 'Tor .onion RPC'}
              {rpcPrivacy === 'custom' && 'Custom RPC'}
              {rpcPrivacy === 'public-third-party' &&
                'Third-Party Public RPC — Self-Host Recommended'}
            </span>
          </button>

          {/* Network selector */}
          <div
            className="flex items-center rounded-lg border border-slate-800 bg-[#0e1218] p-0.5"
            role="group"
            aria-label="Ethereum network selector"
          >
            {networkKeys.map((key) => {
              const net = DEFAULT_DEPLOYMENTS[key];
              const active = key === network;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => onSelectNetwork(key)}
                  className={`flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition ${
                    active
                      ? key === 'mainnet'
                        ? 'bg-rose-500/20 text-rose-200 ring-1 ring-rose-500/40'
                        : 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/35'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      key === 'mainnet'
                        ? 'bg-rose-400'
                        : key === 'sepolia'
                          ? 'bg-cyan-400'
                          : 'bg-emerald-400'
                    }`}
                  />
                  <span>{net.shortName}</span>
                  <span className="hidden font-mono text-[10px] text-slate-500 md:inline">
                    {net.chainId}
                  </span>
                  {net.alphaLocked && (
                    <Lock className="h-3 w-3 text-rose-400" aria-label="Alpha locked" />
                  )}
                </button>
              );
            })}
          </div>

          {/* Wallet Controls (Explicit opt-in only — zero passive auto-connect, Audit PRIV-WEB-03) */}
          {wallet.address ? (
            <div className="flex items-center gap-1.5">
              {wallet.chainMismatch && (
                <button
                  type="button"
                  onClick={() => void wallet.switchWalletChain(deployment)}
                  className="flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-2.5 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-500/25"
                  title={`Wallet is on chain ${wallet.walletChainId}; click to switch to ${deployment.name} (${deployment.chainId})`}
                >
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                  <span>Switch to {deployment.shortName}</span>
                </button>
              )}

              <div className="flex items-center gap-2 rounded-lg border border-slate-700/80 bg-[#0e1218] px-3 py-1.5 text-xs">
                <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,0.8)]" />
                <span className="font-mono text-slate-200">
                  {truncateAddress(wallet.address)}
                </span>
                {wallet.balanceFormatted !== null && (
                  <span className="border-l border-slate-700 pl-2 font-mono text-emerald-300">
                    {wallet.balanceFormatted} ETH
                  </span>
                )}
                <button
                  type="button"
                  onClick={wallet.disconnect}
                  className="ml-1 text-slate-500 transition hover:text-slate-200"
                  title="Disconnect wallet view"
                  aria-label="Disconnect wallet"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => void wallet.connect()}
              disabled={wallet.isConnecting}
              className="flex items-center gap-2 rounded-lg border border-emerald-500/45 bg-emerald-500/15 px-3.5 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-50"
            >
              <Wallet className="h-3.5 w-3.5" />
              <span>{wallet.isConnecting ? 'Connecting...' : 'Connect Wallet'}</span>
            </button>
          )}

          {/* Settings Drawer Button */}
          <button
            type="button"
            onClick={onOpenSettings}
            className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0e1218] px-2.5 py-1.5 text-xs text-slate-300 transition hover:border-slate-700 hover:text-white"
            title="Configure RPC, Relayer & Pool Contract Addresses"
          >
            <Settings className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Contracts</span>
          </button>
        </div>
      </div>

      {wallet.error && (
        <div className="border-t border-rose-500/25 bg-rose-950/30 px-4 py-1.5 text-center text-xs text-rose-200">
          {wallet.error}
        </div>
      )}
    </header>
  );
}
