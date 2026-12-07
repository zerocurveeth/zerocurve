import { useEffect, useState } from 'react';
import { formatEther, type Hex } from 'viem';
import { STARK_POOL_ABI } from '../abi/starkPool';
import {
  isLocalOrigin,
  isLocalRpcUrl,
  type NetworkDeployment,
} from '../config/deployments';
import type { PoolOnChainState } from '../hooks/usePoolState';
import type { WalletState } from '../hooks/useWallet';

interface PendingWithdrawalBannerProps {
  deployment: NetworkDeployment;
  poolState: PoolOnChainState;
  wallet: WalletState;
}

/**
 * OPUS-01 pull-payment awareness: queries `pendingWithdrawals(wallet.address)` on the
 * selected pool ONLY when a wallet is explicitly connected and the pool is synced.
 * Renders nothing when balance is 0 (zero UI clutter).
 */
export function PendingWithdrawalBanner({
  deployment,
  poolState,
  wallet,
}: PendingWithdrawalBannerProps) {
  const [pendingWei, setPendingWei] = useState<bigint>(0n);
  const [claimStage, setClaimStage] = useState<'idle' | 'signing' | 'confirming'>('idle');
  const [claimError, setClaimError] = useState<string | null>(null);
  const [claimedInfo, setClaimedInfo] = useState<{ amountEth: string; txHash: Hex } | null>(null);

  const poolAddress = poolState.poolAddress;
  const walletAddress = wallet.address;
  const poolReady = poolState.status === 'ready';
  const localRpcPaused = !isLocalOrigin() && isLocalRpcUrl(deployment.defaultRpcUrl);

  useEffect(() => {
    setPendingWei(0n);
    setClaimError(null);
    setClaimedInfo(null);
    setClaimStage('idle');
  }, [walletAddress, poolAddress, deployment.key]);

  useEffect(() => {
    if (!walletAddress || !poolAddress || !poolReady || localRpcPaused) {
      return;
    }

    let cancelled = false;
    wallet.publicClient
      .readContract({
        address: poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'pendingWithdrawals',
        args: [walletAddress],
      })
      .then((amount) => {
        if (!cancelled) {
          setPendingWei(typeof amount === 'bigint' ? amount : 0n);
        }
      })
      .catch(() => {
        // Older v0.1 pools or transient RPC failures silently fall back to 0n
        if (!cancelled) {
          setPendingWei(0n);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [
    walletAddress,
    poolAddress,
    poolReady,
    poolState.lastSyncedAt,
    localRpcPaused,
    wallet.publicClient,
    deployment.key,
  ]);

  if (pendingWei === 0n && !claimedInfo) {
    return null;
  }

  const handleClaim = async () => {
    if (!poolAddress || !wallet.walletClient || !walletAddress || pendingWei === 0n) return;
    if (deployment.alphaLocked) {
      setClaimError('Mainnet transfers are locked in this build.');
      return;
    }
    if (wallet.chainMismatch) {
      await wallet.switchWalletChain(deployment);
      return;
    }

    setClaimError(null);
    setClaimStage('signing');
    const amountEth = formatEther(pendingWei);

    try {
      const hash = await wallet.walletClient.writeContract({
        address: poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'claimPendingWithdrawal',
        account: walletAddress,
        chain: wallet.walletClient.chain,
      });

      setClaimStage('confirming');
      const receipt = await wallet.publicClient.waitForTransactionReceipt({ hash });
      if (receipt.status !== 'success') {
        throw new Error('Claim transaction reverted on-chain.');
      }

      setPendingWei(0n);
      setClaimedInfo({ amountEth, txHash: hash });
      setClaimStage('idle');
      await wallet.refreshBalance();
    } catch (err) {
      setClaimStage('idle');
      const msg = err instanceof Error ? err.message : String(err);
      setClaimError(msg.length > 200 ? `${msg.slice(0, 200)}…` : msg);
    }
  };

  return (
    <div className="border-t border-[var(--zc-border)] bg-[var(--zc-subtle)] px-4 py-3 font-mono text-[11px] sm:px-5">
      {pendingWei > 0n ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 tabular-nums">
            <div className="min-w-0">
              <span className="text-[var(--zc-muted)]">Pending withdrawal: </span>
              <strong className="font-semibold text-[var(--zc-accent-text)]">
                {formatEther(pendingWei)} ETH
              </strong>
            </div>
            <button
              type="button"
              onClick={() => void handleClaim()}
              disabled={claimStage !== 'idle' || deployment.alphaLocked}
              className="h-8 shrink-0 rounded-[4px] border border-[var(--zc-accent-border)] bg-[var(--zc-accent-soft)] px-2.5 text-[11px] font-medium text-[var(--zc-accent-text)] transition hover:bg-[var(--zc-accent-soft-hover)] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {claimStage === 'signing'
                ? 'Confirm in Wallet…'
                : claimStage === 'confirming'
                  ? 'Claiming…'
                  : wallet.chainMismatch
                    ? `Switch to ${deployment.shortName}`
                    : 'Claim pending withdrawal'}
            </button>
          </div>
          {claimError && (
            <p className="break-words text-[var(--zc-danger-text)]">{claimError}</p>
          )}
        </div>
      ) : claimedInfo ? (
        <div className="flex items-center justify-between gap-2 text-[var(--zc-accent-text)] tabular-nums">
          <span>
            Claimed {claimedInfo.amountEth} ETH ({claimedInfo.txHash.slice(0, 10)}…
            {claimedInfo.txHash.slice(-6)})
          </span>
          <button
            type="button"
            onClick={() => setClaimedInfo(null)}
            className="shrink-0 text-[var(--zc-faint)] transition hover:text-[var(--zc-text)]"
            aria-label="Dismiss claim confirmation"
          >
            ×
          </button>
        </div>
      ) : null}
    </div>
  );
}
