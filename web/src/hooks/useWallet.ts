import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  createPublicClient,
  createWalletClient,
  custom,
  defineChain,
  formatEther,
  http,
  type Address,
  type Chain,
  type PublicClient,
  type WalletClient,
} from 'viem';
import { foundry, mainnet, sepolia } from 'viem/chains';
import {
  isLocalOrigin,
  isLocalRpcUrl,
  type NetworkDeployment,
  type NetworkKey,
} from '../config/deployments';

interface Eip1193Provider {
  request: (args: { method: string; params?: unknown[] | Record<string, unknown> }) => Promise<unknown>;
  on?: (event: string, listener: (...args: unknown[]) => void) => void;
  removeListener?: (event: string, listener: (...args: unknown[]) => void) => void;
  isMetaMask?: boolean;
  isRabby?: boolean;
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
  connect: () => Promise<void>;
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
  const [address, setAddress] = useState<Address | null>(null);
  const [walletChainId, setWalletChainId] = useState<number | null>(null);
  const [balanceWei, setBalanceWei] = useState<bigint | null>(null);
  const [isConnecting, setIsConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sessionDepositors, setSessionDepositors] = useState<Set<string>>(() => new Set());

  const explicitlyConnectedRef = useRef(false);

  const hasInjectedWallet = typeof window !== 'undefined' && Boolean(window.ethereum);

  const chain = useMemo(
    () => getViemChain(deployment.key, deployment.defaultRpcUrl),
    [deployment.key, deployment.defaultRpcUrl],
  );

  const publicClient = useMemo(
    () =>
      createPublicClient({
        chain,
        transport: http(deployment.defaultRpcUrl, { timeout: 15_000, retryCount: 1 }),
      }),
    [chain, deployment.defaultRpcUrl],
  );

  const walletClient = useMemo(() => {
    if (!hasInjectedWallet || !window.ethereum || !address) return null;
    return createWalletClient({
      account: address,
      chain,
      transport: custom(window.ethereum),
    });
  }, [hasInjectedWallet, address, chain]);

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

  // Listen to wallet events ONLY when the user has explicitly connected in this session
  useEffect(() => {
    const eth = window.ethereum;
    if (!eth) return;

    const onAccountsChanged = (accountsRaw: unknown) => {
      if (!explicitlyConnectedRef.current) return;
      const accounts = Array.isArray(accountsRaw) ? (accountsRaw as Address[]) : [];
      const next = accounts[0] ?? null;
      setAddress(next);
      if (!next) {
        explicitlyConnectedRef.current = false;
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
  }, []);

  const connect = useCallback(async () => {
    const eth = window.ethereum;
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
  }, []);

  const disconnect = useCallback(() => {
    explicitlyConnectedRef.current = false;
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

  const switchWalletChain = useCallback(async (target: NetworkDeployment) => {
    const eth = window.ethereum;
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
  }, []);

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
