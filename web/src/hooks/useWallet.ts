import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  createPublicClient,
  createWalletClient,
  custom,
  defineChain,
  fallback,
  formatEther,
  http,
  type Address,
  type Chain,
  type PublicClient,
  type WalletClient,
} from 'viem';
import { foundry, mainnet, sepolia } from 'viem/chains';
import {
  DEFAULT_DEPLOYMENTS,
  isLocalOrigin,
  isLocalRpcUrl,
  type NetworkDeployment,
  type NetworkKey,
} from '../config/deployments';

export interface Eip1193Provider {
  request: (args: { method: string; params?: unknown[] | Record<string, unknown> }) => Promise<unknown>;
  on?: (event: string, listener: (...args: unknown[]) => void) => void;
  removeListener?: (event: string, listener: (...args: unknown[]) => void) => void;
  isMetaMask?: boolean;
  isRabby?: boolean;
}

export interface DiscoveredWalletProvider {
  uuid: string;
  name: string;
  rdns: string;
  provider: Eip1193Provider;
}

interface Eip6963AnnounceEventDetail {
  info?: {
    uuid?: string;
    name?: string;
    rdns?: string;
  };
  provider?: Eip1193Provider;
}

declare global {
  interface Window {
    ethereum?: Eip1193Provider;
  }
}

export function getViemChain(network: NetworkKey, rpcUrl: string): Chain {
  if (network === 'sepolia') {
    return {
      ...sepolia,
      rpcUrls: { default: { http: [rpcUrl] } },
    };
  }
  if (network === 'mainnet') {
    return {
      ...mainnet,
      rpcUrls: { default: { http: [rpcUrl] } },
    };
  }
  return defineChain({
    ...foundry,
    id: 31337,
    name: 'Local Anvil',
    rpcUrls: { default: { http: [rpcUrl] } },
  });
}

export interface UseWalletOptions {
  /**
   * When false (e.g. on the Withdraw tab), suppresses automatic `getBalance(address)`
   * RPC queries so connected wallet addresses are never passively exposed to the pool RPC
   * during withdrawal sessions (Audit PRIV-WEB-03).
   */
  allowBalanceFetch?: boolean;
}

export interface WalletState {
  hasInjectedWallet: boolean;
  discoveredProviders: readonly DiscoveredWalletProvider[];
  activeProviderName: string | null;
  address: Address | null;
  walletChainId: number | null;
  balanceWei: bigint | null;
  balanceFormatted: string | null;
  isConnecting: boolean;
  error: string | null;
  chainMismatch: boolean;
  publicClient: PublicClient;
  walletClient: WalletClient | null;
  /** In-memory set of lowercase addresses used to deposit in this browser session (never persisted). */
  sessionDepositorAddresses: ReadonlySet<string>;
  recordDepositorAddress: (addr: Address) => void;
  connect: (providerOverride?: Eip1193Provider, providerName?: string) => Promise<void>;
  disconnect: () => void;
  switchWalletChain: (target: NetworkDeployment) => Promise<void>;
  refreshBalance: () => Promise<void>;
}

export function useWallet(
  deployment: NetworkDeployment,
  options: UseWalletOptions = {},
): WalletState {
  const { allowBalanceFetch = true } = options;

  // Audit PRIV-WEB-03: NEVER passively auto-connect via `eth_accounts` on page load.
  // Users must explicitly click Connect Wallet per session, preventing silent depositor-EOA
  // re-exposure on the same RPC endpoint during Withdraw sessions.
  const [discoveredProviders, setDiscoveredProviders] = useState<DiscoveredWalletProvider[]>([]);
  const [activeProvider, setActiveProvider] = useState<Eip1193Provider | null>(null);
  const [activeProviderName, setActiveProviderName] = useState<string | null>(null);
  const [address, setAddress] = useState<Address | null>(null);
  const [walletChainId, setWalletChainId] = useState<number | null>(null);
  const [balanceWei, setBalanceWei] = useState<bigint | null>(null);
  const [isConnecting, setIsConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sessionDepositors, setSessionDepositors] = useState<Set<string>>(() => new Set());

  const explicitlyConnectedRef = useRef(false);

  // EIP-6963 Multi-Injected Provider Discovery (passive announcement only — ZERO eth_accounts calls!)
  useEffect(() => {
    if (typeof window === 'undefined') return;

    const onAnnounce = (event: Event) => {
      const detail = (event as CustomEvent<Eip6963AnnounceEventDetail>).detail;
      if (!detail?.provider || typeof detail.provider.request !== 'function') return;
      const uuid = (detail.info?.uuid ?? '').trim() || `eip6963-${Math.random().toString(36).slice(2)}`;
      const name = (detail.info?.name ?? 'Injected Wallet').trim().slice(0, 48);
      const rdns = (detail.info?.rdns ?? '').trim().slice(0, 96);

      setDiscoveredProviders((prev) => {
        if (prev.some((p) => p.uuid === uuid || (rdns && p.rdns === rdns))) {
          return prev;
        }
        return [...prev, { uuid, name, rdns, provider: detail.provider! }];
      });
    };

    window.addEventListener('eip6963:announceProvider', onAnnounce);
    window.dispatchEvent(new Event('eip6963:requestProvider'));

    return () => {
      window.removeEventListener('eip6963:announceProvider', onAnnounce);
    };
  }, []);

  const hasInjectedWallet =
    discoveredProviders.length > 0 || (typeof window !== 'undefined' && Boolean(window.ethereum));

  const chain = useMemo(
    () => getViemChain(deployment.key, deployment.defaultRpcUrl),
    [deployment.key, deployment.defaultRpcUrl],
  );

  const publicClient = useMemo(() => {
    const defaultDeployment = DEFAULT_DEPLOYMENTS[deployment.key];
    const isUsingDefaultRpc =
      deployment.defaultRpcUrl.trim() === defaultDeployment.defaultRpcUrl.trim();
    const fallbacks =
      isUsingDefaultRpc && deployment.fallbackRpcUrls && deployment.fallbackRpcUrls.length > 0
        ? deployment.fallbackRpcUrls
        : [];
    const primaryTransport = http(deployment.defaultRpcUrl, { timeout: 15_000, retryCount: 2 });
    const transport =
      fallbacks.length > 0
        ? fallback(
            [
              primaryTransport,
              ...fallbacks.map((url) => http(url, { timeout: 15_000, retryCount: 1 })),
            ],
            { rank: false },
          )
        : primaryTransport;
    return createPublicClient({
      chain,
      transport,
    });
  }, [chain, deployment.key, deployment.defaultRpcUrl, deployment.fallbackRpcUrls]);

  const walletClient = useMemo(() => {
    const provider = activeProvider ?? (typeof window !== 'undefined' ? window.ethereum : null);
    if (!provider || !address) return null;
    return createWalletClient({
      account: address,
      chain,
      transport: custom(provider),
    });
  }, [activeProvider, address, chain]);

  const refreshBalance = useCallback(async () => {
    if (!address || !allowBalanceFetch) {
      if (!address) setBalanceWei(null);
      return;
    }
    try {
      const bal = await publicClient.getBalance({ address });
      setBalanceWei(bal);
    } catch {
      setBalanceWei(null);
    }
  }, [address, allowBalanceFetch, publicClient]);

  useEffect(() => {
    if (!allowBalanceFetch) return;
    // Never passively probe a localhost/private-LAN RPC from a public origin.
    if (!isLocalOrigin() && isLocalRpcUrl(deployment.defaultRpcUrl)) {
      setBalanceWei(null);
      return;
    }
    void refreshBalance();
  }, [allowBalanceFetch, refreshBalance, deployment.defaultRpcUrl]);

  // Listen to wallet events ONLY on the explicitly connected provider
  useEffect(() => {
    const eth = activeProvider ?? (typeof window !== 'undefined' ? window.ethereum : null);
    if (!eth) return;

    const onAccountsChanged = (accountsRaw: unknown) => {
      if (!explicitlyConnectedRef.current) return;
      const accounts = Array.isArray(accountsRaw) ? (accountsRaw as Address[]) : [];
      const next = accounts[0] ?? null;
      setAddress(next);
      if (!next) {
        explicitlyConnectedRef.current = false;
        setActiveProvider(null);
        setActiveProviderName(null);
        setBalanceWei(null);
      }
      setError(null);
    };
    const onChainChanged = (chainIdRaw: unknown) => {
      if (!explicitlyConnectedRef.current) return;
      if (typeof chainIdRaw === 'string') {
        setWalletChainId(Number.parseInt(chainIdRaw, 16));
      }
      setError(null);
    };

    eth.on?.('accountsChanged', onAccountsChanged);
    eth.on?.('chainChanged', onChainChanged);

    return () => {
      eth.removeListener?.('accountsChanged', onAccountsChanged);
      eth.removeListener?.('chainChanged', onChainChanged);
    };
  }, [activeProvider]);

  const connect = useCallback(
    async (providerOverride?: Eip1193Provider, providerName?: string) => {
      const fallbackDiscovered =
        discoveredProviders.length === 1 ? discoveredProviders[0] : null;
      const eth =
        providerOverride ??
        fallbackDiscovered?.provider ??
        (typeof window !== 'undefined' ? window.ethereum : undefined);
      const resolvedName =
        providerName ??
        fallbackDiscovered?.name ??
        (eth?.isRabby ? 'Rabby' : eth?.isMetaMask ? 'MetaMask' : 'Injected');

      if (!eth) {
        setError('No injected EIP-1193 wallet found. Install MetaMask, Rabby, or Frame.');
        return;
      }
      setIsConnecting(true);
      setError(null);
      try {
        const accountsRaw = await eth.request({ method: 'eth_requestAccounts' });
        const chainIdRaw = await eth.request({ method: 'eth_chainId' });
        const accounts = Array.isArray(accountsRaw) ? (accountsRaw as Address[]) : [];
        const next = accounts[0] ?? null;
        explicitlyConnectedRef.current = Boolean(next);
        setActiveProvider(next ? eth : null);
        setActiveProviderName(next ? resolvedName : null);
        setAddress(next);
        if (typeof chainIdRaw === 'string') {
          setWalletChainId(Number.parseInt(chainIdRaw, 16));
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Wallet connection rejected';
        setError(msg);
      } finally {
        setIsConnecting(false);
      }
    },
    [discoveredProviders],
  );

  const disconnect = useCallback(() => {
    explicitlyConnectedRef.current = false;
    setActiveProvider(null);
    setActiveProviderName(null);
    setAddress(null);
    setBalanceWei(null);
    setError(null);
  }, []);

  const recordDepositorAddress = useCallback((addr: Address) => {
    setSessionDepositors((prev) => {
      const lower = addr.toLowerCase();
      if (prev.has(lower)) return prev;
      const next = new Set(prev);
      next.add(lower);
      return next;
    });
  }, []);

  const switchWalletChain = useCallback(
    async (target: NetworkDeployment) => {
      const eth = activeProvider ?? (typeof window !== 'undefined' ? window.ethereum : undefined);
      if (!eth) return;
      const hexChainId = `0x${target.chainId.toString(16)}`;
      try {
        await eth.request({
          method: 'wallet_switchEthereumChain',
          params: [{ chainId: hexChainId }],
        });
        setWalletChainId(target.chainId);
        setError(null);
      } catch (err: unknown) {
        const code = (err as { code?: number })?.code;
        if (code === 4902) {
          try {
            await eth.request({
              method: 'wallet_addEthereumChain',
              params: [
                {
                  chainId: hexChainId,
                  chainName: target.name,
                  nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
                  rpcUrls: [target.defaultRpcUrl],
                  ...(target.explorerUrl ? { blockExplorerUrls: [target.explorerUrl] } : {}),
                },
              ],
            });
            setWalletChainId(target.chainId);
            setError(null);
          } catch (addErr) {
            setError(addErr instanceof Error ? addErr.message : 'Failed to add network to wallet');
          }
        } else {
          setError(err instanceof Error ? err.message : 'Failed to switch wallet network');
        }
      }
    },
    [activeProvider],
  );

  const balanceFormatted = useMemo(() => {
    if (balanceWei === null) return null;
    const full = formatEther(balanceWei);
    const [whole, frac = ''] = full.split('.');
    return frac ? `${whole}.${frac.slice(0, 4)}` : whole;
  }, [balanceWei]);

  const chainMismatch =
    address !== null && walletChainId !== null && walletChainId !== deployment.chainId;

  return {
    hasInjectedWallet,
    discoveredProviders,
    activeProviderName,
    address,
    walletChainId,
    balanceWei,
    balanceFormatted,
    isConnecting,
    error,
    chainMismatch,
    publicClient,
    walletClient,
    sessionDepositorAddresses: sessionDepositors,
    recordDepositorAddress,
    connect,
    disconnect,
    switchWalletChain,
    refreshBalance,
  };
}
