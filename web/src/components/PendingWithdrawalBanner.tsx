import { useEffect, useState } from 'react';
import { formatEther, type Hex } from 'viem';
import { STARK_POOL_ABI } from '../abi/starkPool';
import type { NetworkDeployment } from '../config/deployments';
import type { PoolOnChainState } from '../hooks/usePoolState';
import type { WalletState } from '../hooks/useWallet';

interface PendingWithdrawalBannerProps {
  deployment: NetworkDeployment;
  poolState: PoolOnChainState;
  wallet: WalletState;
  pendingAmount: bigint;
  onRefreshPool: () => Promise<unknown>;
}

/**
 * OPUS-01 / G4V2-01 pull-payment awareness: reads the locally accumulated pending balance
 * from bulk-synced `WithdrawalCredited` / `PendingWithdrawalClaimed` pool logs with ZERO
 * per-address `pendingWithdrawals(address)` RPC queries.
 * Renders nothing when balance is 0 (zero UI clutter).
 */
export function PendingWithdrawalBanner({
  deployment,
  poolState,
  wallet,
  pendingAmount,
  onRefreshPool,
}: PendingWithdrawalBannerProps) {
  const [claimStage, setClaimStage] = useState<'idle' | 'signing' | 'confirming'>('idle');
  const [claimError, setClaimError] = useState<string | null>(null);
  const [claimedInfo, setClaimedInfo] = useState<{ amountEth: string; txHash: Hex } | null>(null);

  const poolAddress = poolState.poolAddress;
  const walletAddress = wallet.address;

  useEffect(() => {
    setClaimError(null);
    setClaimedInfo(null);
    setClaimStage('idle');
  }, [walletAddress, poolAddress, deployment.key]);

  if (pendingAmount === 0n && !claimedInfo) {
    return null;
  }

  const handleClaim = async () => {
    if (!poolAddress || !wallet.walletClient || !walletAddress || pendingAmount === 0n) return;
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
    const amountEth = formatEther(pendingAmount);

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

      setClaimedInfo({ amountEth, txHash: hash });
      setClaimStage('idle');
      try {
        await Promise.all([wallet.refreshBalance(), onRefreshPool()]);
      } catch {
        // Post-claim refresh errors do not undo the confirmed claim
      }
    } catch (err) {
      setClaimStage('idle');
      const msg = err instanceof Error ? err.message : String(err);
      setClaimError(msg.length > 200 ? `${msg.slice(0, 200)}…` : msg);
    }
  };

  return (
    <div className="border-t border-[var(--zc-border)] bg-[var(--zc-subtle)] px-4 py-3 font-mono text-[11px] sm:px-5">
      {claimedInfo ? (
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
      ) : pendingAmount > 0n ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 tabular-nums">
            <div className="min-w-0">
              <span className="text-[var(--zc-muted)]">Pending withdrawal: </span>
              <strong className="font-semibold text-[var(--zc-accent-text)]">
                {formatEther(pendingAmount)} ETH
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
      ) : null}
    </div>
  );
}
