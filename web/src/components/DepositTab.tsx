import { useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Lock,
  RefreshCw,
} from 'lucide-react';
import { decodeEventLog, formatEther, type Hex } from 'viem';
import { STARK_POOL_ABI } from '../abi/starkPool';
import {
  DENOMINATIONS,
  DENOMINATION_MAP,
  type DenominationKey,
} from '../config/denominations';
import {
  isConfiguredPoolAddress,
  type NetworkDeployment,
} from '../config/deployments';
import {
  downloadEncryptedNoteBackup,
  downloadNoteBackupFile,
  generateLocalNote,
  type GeneratedZeroCurveNote,
} from '../crypto/note';
import { computeNullifierHash } from '../crypto/poseidon2';
import type { PoolOnChainState } from '../hooks/usePoolState';
import type { WalletState } from '../hooks/useWallet';
import { tryGenerateNoteViaWasm, type WasmStatus } from '../prover/wasmAdapter';

interface DepositTabProps {
  deployment: NetworkDeployment;
  denomination: DenominationKey;
  onSelectDenomination: (denom: DenominationKey) => void;
  poolState: PoolOnChainState;
  wallet: WalletState;
  wasmStatus: WasmStatus | null;
  onOpenSettings: () => void;
}

interface DepositReceiptState {
  txHash: Hex;
  leafIndex: number | null;
  commitment: Hex;
  blockNumber: bigint;
}

const CLIPBOARD_CLEAR_SECONDS = 60;

function shortAddr(addr: string): string {
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`;
}

export function DepositTab({
  deployment,
  denomination,
  onSelectDenomination,
  poolState,
  wallet,
  onOpenSettings,
}: DepositTabProps) {
  const [note, setNote] = useState<GeneratedZeroCurveNote | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [copied, setCopied] = useState(false);
  const [clipboardCountdown, setClipboardCountdown] = useState<number | null>(null);
  const [clipboardClearedMsg, setClipboardClearedMsg] = useState(false);
  const [clipboardClearBlocked, setClipboardClearBlocked] = useState(false);

  // Encrypted backup state (Audit PRIV-WEB-05 & UI-02)
  const [showEncryptBox, setShowEncryptBox] = useState(false);
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [isEncrypting, setIsEncrypting] = useState(false);
  const [backupError, setBackupError] = useState<string | null>(null);
  const [downloadedEncrypted, setDownloadedEncrypted] = useState(false);
  const [downloadedPlaintext, setDownloadedPlaintext] = useState(false);
  const [backupConfirmed, setBackupConfirmed] = useState(false);

  const [txStage, setTxStage] = useState<'idle' | 'signing' | 'confirming' | 'confirmed'>('idle');
  const [txError, setTxError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<DepositReceiptState | null>(null);
  const [revealExplorerLink, setRevealExplorerLink] = useState(false);
  const [txHashCopied, setTxHashCopied] = useState(false);

  const clipboardIntervalRef = useRef<number | null>(null);
  const pendingClipboardClearRef = useRef(false);
  const denomCfg = DENOMINATION_MAP[denomination];

  const stopClipboardTimer = () => {
    if (clipboardIntervalRef.current !== null) {
      window.clearInterval(clipboardIntervalRef.current);
      clipboardIntervalRef.current = null;
    }
    setClipboardCountdown(null);
  };

  const clearClipboardNow = async () => {
    stopClipboardTimer();
    try {
      await navigator.clipboard.writeText('');
      pendingClipboardClearRef.current = false;
      setClipboardClearBlocked(false);
      setClipboardClearedMsg(true);
      setTimeout(() => setClipboardClearedMsg(false), 3000);
    } catch {
      // Audit B-10: Never fail silently if tab was unfocused; retry on focus & warn user
      pendingClipboardClearRef.current = true;
      setClipboardClearBlocked(true);
    }
  };

  useEffect(() => {
    const retryPendingClear = () => {
      if (!pendingClipboardClearRef.current) return;
      if (document.visibilityState === 'visible') {
        void clearClipboardNow();
      }
    };
    window.addEventListener('focus', retryPendingClear);
    document.addEventListener('visibilitychange', retryPendingClear);
    return () => {
      window.removeEventListener('focus', retryPendingClear);
      document.removeEventListener('visibilitychange', retryPendingClear);
      stopClipboardTimer();
    };
  }, []);

  // Clear pending un-submitted note when switching network or denomination
  useEffect(() => {
    stopClipboardTimer();
    setNote(null);
    setCopied(false);
    setClipboardClearedMsg(false);
    setClipboardClearBlocked(false);
    pendingClipboardClearRef.current = false;
    setShowEncryptBox(false);
    setBackupPassphrase('');
    setConfirmPassphrase('');
    setBackupError(null);
    setDownloadedEncrypted(false);
    setDownloadedPlaintext(false);
    setBackupConfirmed(false);
    setTxStage('idle');
    setTxError(null);
    setReceipt(null);
    setRevealExplorerLink(false);
  }, [deployment.key, denomination]);

  const handleGenerateNote = async () => {
    stopClipboardTimer();
    setIsGenerating(true);
    setTxStage('idle');
    setTxError(null);
    setShowEncryptBox(false);
    setBackupPassphrase('');
    setConfirmPassphrase('');
    setBackupError(null);
    setReceipt(null);
    setRevealExplorerLink(false);
    setCopied(false);
    setClipboardClearedMsg(false);
    setClipboardClearBlocked(false);
    pendingClipboardClearRef.current = false;
    setDownloadedEncrypted(false);
    setDownloadedPlaintext(false);
    setBackupConfirmed(false);

    try {
      const wasmOut = await tryGenerateNoteViaWasm(
        denomination,
        deployment.chainId,
        poolState.poolAddress,
      );
      if (wasmOut) {
        const nullifierHash =
          wasmOut.nullifierHashHex ??
          (poolState.poolAddress
            ? computeNullifierHash(
                wasmOut.nullifierHex,
                deployment.chainId,
                poolState.poolAddress,
              )
            : null);

        setNote({
          raw: wasmOut.note,
          currency: 'eth',
          denomination,
          chainId: deployment.chainId,
          secret: wasmOut.secretHex,
          nullifier: wasmOut.nullifierHex,
          commitment: wasmOut.commitmentHex,
          nullifierHash,
          poolAddress: poolState.poolAddress,
          source: 'wasm',
        });
      } else {
        setNote(
          generateLocalNote(denomination, deployment.chainId, poolState.poolAddress),
        );
      }
    } catch {
      setNote(
        generateLocalNote(denomination, deployment.chainId, poolState.poolAddress),
      );
    } finally {
      setIsGenerating(false);
    }
  };

  const handleCopyNote = async () => {
    if (!note) return;
    setBackupError(null);
    try {
      await navigator.clipboard.writeText(note.raw);
      setCopied(true);
      setClipboardClearedMsg(false);
      setTimeout(() => setCopied(false), 2500);

      // Audit PRIV-WEB-05: 60-second automatic OS clipboard clear
      stopClipboardTimer();
      let remaining = CLIPBOARD_CLEAR_SECONDS;
      setClipboardCountdown(remaining);
      clipboardIntervalRef.current = window.setInterval(() => {
        remaining -= 1;
        if (remaining <= 0) {
          void clearClipboardNow();
        } else {
          setClipboardCountdown(remaining);
        }
      }, 1000);
    } catch {
      setTxError('Clipboard blocked by browser. Download the backup file instead.');
    }
  };

  const handleDownloadEncryptedBackup = async () => {
    if (!note) return;
    if (backupPassphrase !== confirmPassphrase) {
      setBackupError('Passphrases do not match.');
      return;
    }
    setBackupError(null);
    setIsEncrypting(true);
    try {
      await downloadEncryptedNoteBackup(note, backupPassphrase);
      setDownloadedEncrypted(true);
      setBackupPassphrase('');
      setConfirmPassphrase('');
    } catch (err) {
      setBackupError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsEncrypting(false);
    }
  };

  const handleDownloadPlaintextNote = () => {
    if (!note) return;
    downloadNoteBackupFile(note);
    setDownloadedPlaintext(true);
  };

  const handleDeposit = async () => {
    if (!note || !backupConfirmed) return;
    if (deployment.alphaLocked) {
      setTxError('Mainnet deposits are locked in this pre-audit alpha build.');
      return;
    }
    if (!poolState.poolAddress) {
      setTxError('Pool contract is not configured yet. Set addresses in Config.');
      return;
    }
    if (!wallet.walletClient || !wallet.address) {
      await wallet.connect();
      return;
    }
    if (wallet.chainMismatch) {
      await wallet.switchWalletChain(deployment);
      return;
    }

    setTxError(null);
    setTxStage('signing');

    try {
      const valueWei = poolState.denominationWei ?? denomCfg.wei;
      const depositorAddr = wallet.address;
      const hash = await wallet.walletClient.writeContract({
        address: poolState.poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'deposit',
        args: [note.commitment],
        value: valueWei,
        account: depositorAddr,
        chain: wallet.walletClient.chain,
      });

      setTxStage('confirming');

      const txReceipt = await wallet.publicClient.waitForTransactionReceipt({ hash });

      // Record depositor address in session memory so WithdrawTab flags EOA reuse (Audit PRIV-WEB-03)
      wallet.recordDepositorAddress(depositorAddr);

      let leafIndex: number | null = null;
      for (const log of txReceipt.logs) {
        if (log.address.toLowerCase() !== poolState.poolAddress.toLowerCase()) continue;
        try {
          const decoded = decodeEventLog({
            abi: STARK_POOL_ABI,
            data: log.data,
            topics: log.topics,
          });
          if (decoded.eventName === 'Deposit') {
            leafIndex = Number(decoded.args.leafIndex);
            break;
          }
        } catch {
          // Ignore non-matching logs
        }
      }

      setReceipt({
        txHash: hash,
        leafIndex,
        commitment: note.commitment,
        blockNumber: txReceipt.blockNumber,
      });
      setTxStage('confirmed');
      await Promise.all([poolState.refresh(), wallet.refreshBalance()]);
    } catch (err) {
      setTxStage('idle');
      const msg = err instanceof Error ? err.message : String(err);
      if (/CommitmentAlreadySubmitted/i.test(msg)) {
        setTxError(
          'This commitment is already recorded on-chain. Keep your backup safe until verified, or click New for a fresh note.',
        );
      } else {
        setTxError(msg.length > 240 ? `${msg.slice(0, 240)}…` : msg);
      }
    }
  };

  const anonymityCount =
    poolState.status === 'ready'
      ? Math.max(poolState.nextIndex, poolState.deposits.length)
      : null;
  const isPoolUnconfigured = !poolState.poolAddress;

  return (
    <div className="space-y-4">
      {deployment.alphaLocked && (
        <div className="rounded-[4px] border border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-3 py-2 font-mono text-[11px] text-[var(--zc-danger-text)]">
          Mainnet deposits are locked. Switch to Sepolia or local Anvil.
        </div>
      )}

      {/* Asset + Amount */}
      <div className="space-y-2">
        <div className="flex items-center justify-between font-mono text-[11px]">
          <span className="uppercase tracking-wider text-[var(--zc-muted)]">Amount</span>
          <span className="text-[var(--zc-faint)]">
            Asset: <span className="font-medium text-[var(--zc-text-secondary)]">ETH</span>
          </span>
        </div>

        <div className="grid grid-cols-5 gap-1.5" role="radiogroup" aria-label="ETH denomination">
          {DENOMINATIONS.map((item) => {
            const active = item.key === denomination;
            const configured = isConfiguredPoolAddress(deployment.pools[item.key]);
            return (
              <button
                key={item.key}
                type="button"
                role="radio"
                aria-checked={active}
                title={configured ? item.label : `${item.label} — Not deployed yet`}
                onClick={() => onSelectDenomination(item.key)}
                className={`h-10 rounded-[4px] border px-1 font-mono text-xs sm:text-sm font-medium tabular-nums transition ${
                  active
                    ? 'border-[var(--zc-accent)] bg-[var(--zc-accent-soft)] text-[var(--zc-text)] shadow-[inset_0_0_0_1px_var(--zc-accent-border)]'
                    : configured
                      ? 'border-[var(--zc-border)] bg-[var(--zc-inset)] text-[var(--zc-muted)] hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]'
                      : 'border-[var(--zc-border)] bg-[var(--zc-inset)] text-[var(--zc-faint)] opacity-65 hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-muted)]'
                }`}
              >
                {item.shortLabel}
              </button>
            );
          })}
        </div>
      </div>

      {/* Single-row pool metadata */}
      <div className="flex items-center justify-between gap-2 border-y border-[var(--zc-border)] py-2.5 font-mono text-[11px] text-[var(--zc-muted)] tabular-nums">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
          {poolState.status === 'ready' ? (
            <>
              <span>
                Anonymity set:{' '}
                <strong className="font-medium text-[var(--zc-text)]">
                  {anonymityCount !== null
                    ? `${anonymityCount.toLocaleString()} deposit${anonymityCount === 1 ? '' : 's'}`
                    : '—'}
                </strong>
              </span>
              {poolState.poolAddress && (
                <>
                  <span className="text-[var(--zc-border-hover)]">·</span>
                  <span className="text-[var(--zc-faint)]" title={poolState.poolAddress}>
                    {shortAddr(poolState.poolAddress)}
                  </span>
                </>
              )}
            </>
          ) : poolState.status === 'loading' ? (
            <span>Syncing pool logs…</span>
          ) : poolState.status === 'unconfigured' ? (
            <>
              <span>
                Anonymity set: <span className="text-[var(--zc-faint)]">—</span>
              </span>
              <span className="text-[var(--zc-border-hover)]">·</span>
              <span className="text-[var(--zc-faint)]">Not deployed</span>
            </>
          ) : poolState.status === 'local-rpc-paused' ? (
            <>
              <span>
                Anonymity set: <span className="text-[var(--zc-faint)]">—</span>
              </span>
              {poolState.poolAddress && (
                <>
                  <span className="text-[var(--zc-border-hover)]">·</span>
                  <span className="text-[var(--zc-faint)]" title={poolState.poolAddress}>
                    {shortAddr(poolState.poolAddress)}
                  </span>
                </>
              )}
            </>
          ) : (
            <>
              <span className="text-[var(--zc-warn-text)]">
                {poolState.status === 'not-deployed' ? 'Not deployed at address' : 'RPC offline'}
              </span>
              {poolState.poolAddress && (
                <>
                  <span className="text-[var(--zc-border-hover)]">·</span>
                  <span className="text-[var(--zc-faint)]">{shortAddr(poolState.poolAddress)}</span>
                </>
              )}
            </>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {(poolState.status === 'unconfigured' || poolState.status === 'not-deployed') && (
            <button
              type="button"
              onClick={onOpenSettings}
              className="text-[var(--zc-muted)] underline decoration-[var(--zc-border-hover)] underline-offset-2 transition hover:text-[var(--zc-accent-text)]"
            >
              Config
            </button>
          )}
          {poolState.poolAddress && (
            <button
              type="button"
              onClick={() => void poolState.refresh()}
              disabled={poolState.status === 'loading'}
              className="inline-flex items-center gap-1 rounded-[3px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] px-2 py-1 text-[10px] text-[var(--zc-muted)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)] disabled:opacity-50"
              title="Sync all pool Deposit & Withdrawal logs uniformly"
              aria-label="Sync pool state"
            >
              <RefreshCw
                className={`h-3 w-3 ${poolState.status === 'loading' ? 'animate-spin' : ''}`}
              />
              <span>Sync</span>
            </button>
          )}
        </div>
      </div>

      {/* Explicit note when local Anvil RPC is selected on a public HTTPS origin */}
      {poolState.status === 'local-rpc-paused' && (
        <p className="font-mono text-[11px] leading-relaxed text-[var(--zc-muted)]">
          Local Anvil RPC (<code className="text-[var(--zc-text)]">127.0.0.1:8545</code>) paused on
          public origin. Click <strong className="font-medium text-[var(--zc-text)]">Sync</strong>{' '}
          to query manually.
        </p>
      )}

      {poolState.status === 'error' && poolState.error && (
        <p className="font-mono text-[11px] text-[var(--zc-warn-text)]">{poolState.error}</p>
      )}

      {/* Primary Action / Mandatory Note Backup */}
      {!note ? (
        <div className="space-y-2.5 pt-1">
          {isPoolUnconfigured ? (
            <button
              type="button"
              disabled
              className="zc-btn-primary h-11 w-full rounded-[4px] font-mono text-xs font-semibold uppercase tracking-[0.06em]"
            >
              Not deployed yet
            </button>
          ) : !wallet.address ? (
            <>
              <button
                type="button"
                onClick={() => void wallet.connect()}
                disabled={wallet.isConnecting}
                className="zc-btn-primary h-11 w-full rounded-[4px] font-mono text-xs font-semibold uppercase tracking-[0.06em]"
              >
                {wallet.isConnecting ? 'Connecting…' : 'Connect Wallet'}
              </button>
              <div className="text-center">
                <button
                  type="button"
                  onClick={() => void handleGenerateNote()}
                  disabled={isGenerating}
                  className="font-mono text-[11px] text-[var(--zc-muted)] underline decoration-[var(--zc-border-hover)] underline-offset-2 transition hover:text-[var(--zc-accent-text)]"
                >
                  {isGenerating ? 'Generating note…' : 'Generate note offline without connecting'}
                </button>
              </div>
            </>
          ) : (
            <button
              type="button"
              onClick={() => void handleGenerateNote()}
              disabled={isGenerating || deployment.alphaLocked || isPoolUnconfigured}
              className="zc-btn-primary h-11 w-full rounded-[4px] font-mono text-xs font-semibold uppercase tracking-[0.06em] tabular-nums"
            >
              {isGenerating ? 'Generating Note…' : `Generate Note & Deposit (${denomCfg.label})`}
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-3 rounded-[5px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] p-3.5">
          <div className="flex items-center justify-between font-mono text-[11px]">
            <span className="font-medium uppercase tracking-wider text-[var(--zc-text)]">
              Backup Secret Note
            </span>
            <span className="text-[var(--zc-faint)]">Sole withdrawal key</span>
          </div>

          <div className="rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-inset)] p-2.5 font-mono text-[11px] leading-relaxed break-all text-[var(--zc-text-secondary)] select-all">
            {note.raw}
          </div>

          {/* Compact Backup Actions: Copy (60s auto-clear), Encrypted .json, Plain .txt */}
          <div className="grid grid-cols-3 gap-1.5 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => void handleCopyNote()}
              className="flex h-8 items-center justify-center gap-1.5 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-2 text-[var(--zc-text-secondary)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-[var(--zc-accent-text)]" />
                  <span className="text-[var(--zc-accent-text)]">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  <span>Copy</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => setShowEncryptBox((v) => !v)}
              className={`flex h-8 items-center justify-center gap-1.5 rounded-[4px] border px-2 transition ${
                showEncryptBox || downloadedEncrypted
                  ? 'border-[var(--zc-accent-border)] bg-[var(--zc-accent-soft)] text-[var(--zc-accent-text)]'
                  : 'border-[var(--zc-border)] bg-[var(--zc-card)] text-[var(--zc-text-secondary)] hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]'
              }`}
              title="Download AES-256-GCM encrypted backup (PBKDF2 600k)"
            >
              {downloadedEncrypted ? <Check className="h-3 w-3" /> : <Lock className="h-3 w-3" />}
              <span>{downloadedEncrypted ? 'Saved .enc' : 'Encrypt'}</span>
            </button>

            <button
              type="button"
              onClick={handleDownloadPlaintextNote}
              className="flex h-8 items-center justify-center gap-1.5 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-2 text-[var(--zc-muted)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]"
              title="Download plaintext zerocurve-note.txt"
            >
              {downloadedPlaintext ? (
                <>
                  <Check className="h-3 w-3 text-[var(--zc-warn-text)]" />
                  <span className="text-[var(--zc-warn-text)]">Saved .txt</span>
                </>
              ) : (
                <>
                  <Download className="h-3 w-3" />
                  <span>Plain .txt</span>
                </>
              )}
            </button>
          </div>

          {/* Inline AES-256-GCM encrypted backup box (Audit PRIV-WEB-05, UI-02, B-10) */}
          {showEncryptBox && (
            <div className="space-y-2 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] p-2.5">
              <div className="flex items-center justify-between font-mono text-[10px] text-[var(--zc-faint)]">
                <span>PBKDF2-SHA256 (600k) · AES-256-GCM</span>
                <span>zerocurve-backup.enc.json</span>
              </div>
              <input
                type="password"
                value={backupPassphrase}
                onChange={(e) => {
                  setBackupPassphrase(e.target.value);
                  setBackupError(null);
                }}
                placeholder="Passphrase (min 8 chars)"
                autoComplete="off"
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="off"
                data-1p-ignore="true"
                data-lpignore="true"
                className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs"
              />
              <div className="flex gap-1.5">
                <input
                  type="password"
                  value={confirmPassphrase}
                  onChange={(e) => {
                    setConfirmPassphrase(e.target.value);
                    setBackupError(null);
                  }}
                  placeholder="Confirm passphrase"
                  autoComplete="off"
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="off"
                  data-1p-ignore="true"
                  data-lpignore="true"
                  className="zc-input h-8 flex-1 rounded-[4px] px-2.5 font-mono text-xs"
                />
                <button
                  type="button"
                  onClick={() => void handleDownloadEncryptedBackup()}
                  disabled={
                    isEncrypting ||
                    backupPassphrase.length < 8 ||
                    backupPassphrase !== confirmPassphrase
                  }
                  className="h-8 rounded-[4px] border border-[var(--zc-accent-border)] bg-[var(--zc-accent-soft)] px-3 font-mono text-[11px] font-medium text-[var(--zc-accent-text)] transition hover:bg-[var(--zc-accent-soft-hover)] disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {isEncrypting ? '…' : 'Save'}
                </button>
              </div>
              {confirmPassphrase.length > 0 && backupPassphrase !== confirmPassphrase && (
                <p className="font-mono text-[11px] text-[var(--zc-danger-text)]">
                  Passphrases do not match.
                </p>
              )}
              {backupError && (
                <p className="font-mono text-[11px] text-[var(--zc-danger-text)]">{backupError}</p>
              )}
            </div>
          )}

          {/* 60s clipboard auto-clear countdown (Audit PRIV-WEB-05 & B-10) */}
          {clipboardCountdown !== null && (
            <div className="flex items-center justify-between gap-2 rounded-[4px] border border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--zc-warn-text)] tabular-nums">
              <span>Clipboard auto-clears in {clipboardCountdown}s</span>
              <button
                type="button"
                onClick={() => void clearClipboardNow()}
                className="underline transition hover:text-[var(--zc-text)]"
              >
                Clear now
              </button>
            </div>
          )}

          {clipboardClearBlocked && (
            <div className="flex items-center justify-between gap-2 rounded-[4px] border border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--zc-warn-text)]">
              <span>Auto-clear blocked while tab was inactive.</span>
              <button
                type="button"
                onClick={() => void clearClipboardNow()}
                className="shrink-0 underline transition hover:text-[var(--zc-text)]"
              >
                Clear now
              </button>
            </div>
          )}

          {clipboardClearedMsg && (
            <p className="font-mono text-[11px] text-[var(--zc-accent-text)]">Clipboard cleared.</p>
          )}

          {/* Mandatory backup confirmation */}
          <label className="flex cursor-pointer items-start gap-2 pt-0.5 text-xs text-[var(--zc-text-secondary)] select-none">
            <input
              type="checkbox"
              checked={backupConfirmed}
              onChange={(e) => setBackupConfirmed(e.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 rounded-[2px] accent-[var(--zc-accent)]"
            />
            <span>I saved this note offline. Lost notes cannot be recovered.</span>
          </label>

          {/* Submit row */}
          <div className="flex gap-2 pt-0.5">
            <button
              type="button"
              onClick={() => void handleGenerateNote()}
              disabled={txStage === 'signing' || txStage === 'confirming'}
              className="h-10 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-3 font-mono text-xs text-[var(--zc-muted)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)] disabled:opacity-40"
            >
              New
            </button>

            <button
              type="button"
              onClick={() => void handleDeposit()}
              disabled={
                isPoolUnconfigured ||
                !backupConfirmed ||
                deployment.alphaLocked ||
                txStage === 'signing' ||
                txStage === 'confirming' ||
                txStage === 'confirmed'
              }
              className="zc-btn-primary h-10 flex-1 rounded-[4px] px-4 font-mono text-xs font-semibold uppercase tracking-[0.06em] tabular-nums"
            >
              {isPoolUnconfigured && 'Not deployed yet'}
              {!isPoolUnconfigured && txStage === 'signing' && 'Confirm in Wallet…'}
              {!isPoolUnconfigured && txStage === 'confirming' && 'Confirming on L1…'}
              {!isPoolUnconfigured && txStage === 'confirmed' && 'Deposited · Click New'}
              {!isPoolUnconfigured &&
                txStage === 'idle' &&
                (!wallet.address
                  ? 'Connect Wallet to Deposit'
                  : wallet.chainMismatch
                    ? `Switch to ${deployment.shortName}`
                    : `Deposit ${
                        poolState.denominationWei
                          ? `${formatEther(poolState.denominationWei)} ETH`
                          : denomCfg.label
                      }`)}
            </button>
          </div>
        </div>
      )}

      {txError && (
        <div className="rounded-[4px] border border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-3 py-2 font-mono text-[11px] text-[var(--zc-danger-text)]">
          {txError}
        </div>
      )}

      {/* Confirmed Receipt (Audit PRIV-WEB-06: Explorer link gated) */}
      {receipt && (
        <div className="space-y-1.5 rounded-[4px] border border-[var(--zc-accent-border)] bg-[var(--zc-accent-soft)] p-3 font-mono text-[11px] tabular-nums">
          <div className="flex items-center justify-between font-medium text-[var(--zc-accent-text)]">
            <span>Deposit Confirmed</span>
            <span>
              {receipt.leafIndex !== null ? `Leaf #${receipt.leafIndex}` : 'Recorded'} · Block{' '}
              {receipt.blockNumber.toString()}
            </span>
          </div>

          <div className="flex items-center justify-between gap-2 text-[var(--zc-muted)]">
            <span>Tx:</span>
            <div className="flex items-center gap-2">
              {deployment.explorerUrl && (deployment.enableExplorerLinks || revealExplorerLink) ? (
                <a
                  href={`${deployment.explorerUrl}/tx/${receipt.txHash}`}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="inline-flex items-center gap-1 text-[var(--zc-accent-text)] hover:underline"
                >
                  <span>
                    {receipt.txHash.slice(0, 10)}…{receipt.txHash.slice(-8)}
                  </span>
                  <ExternalLink className="h-3 w-3" />
                </a>
              ) : (
                <span className="text-[var(--zc-text-secondary)]">
                  {receipt.txHash.slice(0, 10)}…{receipt.txHash.slice(-8)}
                </span>
              )}
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(receipt.txHash).then(() => {
                    setTxHashCopied(true);
                    setTimeout(() => setTxHashCopied(false), 2000);
                  });
                }}
                className="text-[var(--zc-faint)] transition hover:text-[var(--zc-text)]"
                title="Copy tx hash"
              >
                {txHashCopied ? (
                  <Check className="h-3 w-3 text-[var(--zc-accent-text)]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
              </button>
            </div>
          </div>

          {deployment.explorerUrl && !deployment.enableExplorerLinks && !revealExplorerLink && (
            <div className="flex items-center justify-between gap-2 pt-1 text-[10px] text-[var(--zc-muted)]">
              <span>Explorer link hidden for privacy.</span>
              <button
                type="button"
                onClick={() => setRevealExplorerLink(true)}
                className="text-[var(--zc-warn-text)] underline transition hover:text-[var(--zc-text)]"
              >
                Reveal
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
