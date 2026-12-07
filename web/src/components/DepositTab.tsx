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
import type { NetworkDeployment } from '../config/deployments';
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

  return (
    <div className="space-y-4">
      {deployment.alphaLocked && (
        <div className="rounded-[3px] border border-[#993942]/50 bg-[#170c0e] px-3 py-2 text-[11px] text-[#e06c75]">
          Mainnet deposits are locked in this pre-audit build. Use Sepolia or local Anvil.
        </div>
      )}

      {/* Asset + Amount */}
      <div className="space-y-2">
        <div className="flex items-center justify-between font-mono text-[11px]">
          <span className="uppercase tracking-wider text-[#8b96a3]">Amount</span>
          <span className="text-[#5c6670]">
            Asset: <span className="text-[#d1d8e0]">ETH</span>
          </span>
        </div>

        <div className="grid grid-cols-4 gap-1.5" role="radiogroup" aria-label="ETH denomination">
          {DENOMINATIONS.map((item) => {
            const active = item.key === denomination;
            return (
              <button
                key={item.key}
                type="button"
                role="radio"
                aria-checked={active}
                onClick={() => onSelectDenomination(item.key)}
                className={`h-10 rounded-[3px] border font-mono text-sm font-medium transition ${
                  active
                    ? 'border-[#10b981] bg-[#10b981]/10 text-[#34d399]'
                    : 'border-[#1e242a] bg-[#0b0e10] text-[#b4bec8] hover:border-[#2c353e] hover:text-[#e6ebf0]'
                }`}
              >
                {item.shortLabel}
              </button>
            );
          })}
        </div>
      </div>

      {/* Single-row pool metadata */}
      <div className="flex items-center justify-between gap-2 border-y border-[#1e242a] py-2.5 font-mono text-[11px] text-[#8b96a3]">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
          {poolState.status === 'ready' ? (
            <>
              <span>
                Anonymity set:{' '}
                <strong className="font-medium text-[#e6ebf0]">
                  {anonymityCount !== null
                    ? `${anonymityCount.toLocaleString()} deposit${anonymityCount === 1 ? '' : 's'}`
                    : '—'}
                </strong>
              </span>
              {poolState.poolAddress && (
                <>
                  <span className="text-[#3a434d]">·</span>
                  <span className="text-[#64707c]" title={poolState.poolAddress}>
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
                Anonymity set: <span className="text-[#5c6670]">—</span>
              </span>
              <span className="text-[#3a434d]">·</span>
              <span className="text-[#64707c]">Not yet deployed</span>
            </>
          ) : poolState.status === 'local-rpc-paused' ? (
            <>
              <span>
                Anonymity set: <span className="text-[#5c6670]">—</span>
              </span>
              {poolState.poolAddress && (
                <>
                  <span className="text-[#3a434d]">·</span>
                  <span className="text-[#64707c]" title={poolState.poolAddress}>
                    {shortAddr(poolState.poolAddress)}
                  </span>
                </>
              )}
            </>
          ) : (
            <>
              <span className="text-[#c99b4f]">
                {poolState.status === 'not-deployed' ? 'Not deployed at address' : 'RPC offline'}
              </span>
              {poolState.poolAddress && (
                <>
                  <span className="text-[#3a434d]">·</span>
                  <span className="text-[#64707c]">{shortAddr(poolState.poolAddress)}</span>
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
              className="text-[#8b96a3] underline decoration-[#2c353e] underline-offset-2 transition hover:text-[#34d399]"
            >
              Config
            </button>
          )}
          {poolState.poolAddress && (
            <button
              type="button"
              onClick={() => void poolState.refresh()}
              disabled={poolState.status === 'loading'}
              className="inline-flex items-center gap-1 rounded-[2px] border border-[#1e242a] bg-[#0b0e10] px-2 py-1 text-[10px] text-[#8b96a3] transition hover:border-[#2c353e] hover:text-[#e6ebf0] disabled:opacity-50"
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
        <p className="font-mono text-[11px] leading-relaxed text-[#8b96a3]">
          Local Anvil RPC (<code className="text-[#b4bec8]">127.0.0.1:8545</code>) is for local
          runs (<code className="text-[#b4bec8]">localhost:4173</code>). Click{' '}
          <strong className="font-medium text-[#d1d8e0]">Sync</strong> to query manually.
        </p>
      )}

      {poolState.status === 'error' && poolState.error && (
        <p className="font-mono text-[11px] text-[#c99b4f]">{poolState.error}</p>
      )}

      {/* Primary Action / Mandatory Note Backup */}
      {!note ? (
        <div className="space-y-2.5 pt-1">
          {!wallet.address ? (
            <>
              <button
                type="button"
                onClick={() => void wallet.connect()}
                disabled={wallet.isConnecting}
                className="h-11 w-full rounded-[3px] bg-[#10b981] font-mono text-xs font-semibold uppercase tracking-wider text-[#06100c] transition hover:bg-[#34d399] disabled:opacity-50"
              >
                {wallet.isConnecting ? 'Connecting…' : 'Connect Wallet'}
              </button>
              <div className="text-center">
                <button
                  type="button"
                  onClick={() => void handleGenerateNote()}
                  disabled={isGenerating}
                  className="font-mono text-[11px] text-[#64707c] underline decoration-[#2a323b] underline-offset-2 transition hover:text-[#b4bec8]"
                >
                  {isGenerating ? 'Generating note…' : 'Generate note offline without connecting'}
                </button>
              </div>
            </>
          ) : (
            <button
              type="button"
              onClick={() => void handleGenerateNote()}
              disabled={isGenerating || deployment.alphaLocked}
              className="h-11 w-full rounded-[3px] bg-[#10b981] font-mono text-xs font-semibold uppercase tracking-wider text-[#06100c] transition hover:bg-[#34d399] disabled:cursor-not-allowed disabled:bg-[#1a2026] disabled:text-[#5c6670]"
            >
              {isGenerating ? 'Generating Note…' : `Generate Note & Deposit (${denomCfg.label})`}
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-3 rounded-[3px] border border-[#1e242a] bg-[#0b0e10] p-3.5">
          <div className="flex items-center justify-between font-mono text-[11px]">
            <span className="uppercase tracking-wider text-[#34d399]">Backup Secret Note</span>
            <span className="text-[#5c6670]">Sole withdrawal key</span>
          </div>

          <div className="rounded-[2px] border border-[#1e242a] bg-[#090b0c] p-2.5 font-mono text-[11px] leading-relaxed break-all text-[#d1d8e0] select-all">
            {note.raw}
          </div>

          {/* Compact Backup Actions: Copy (60s auto-clear), Encrypted .json, Plain .txt */}
          <div className="grid grid-cols-3 gap-1.5 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => void handleCopyNote()}
              className="flex h-8 items-center justify-center gap-1.5 rounded-[2px] border border-[#1e242a] bg-[#0f1215] px-2 text-[#d1d8e0] transition hover:border-[#2c353e] hover:text-white"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-[#34d399]" />
                  <span className="text-[#34d399]">Copied</span>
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
              className={`flex h-8 items-center justify-center gap-1.5 rounded-[2px] border px-2 transition ${
                showEncryptBox || downloadedEncrypted
                  ? 'border-[#10b981]/60 bg-[#10b981]/10 text-[#34d399]'
                  : 'border-[#1e242a] bg-[#0f1215] text-[#d1d8e0] hover:border-[#2c353e]'
              }`}
              title="Download AES-256-GCM encrypted backup (PBKDF2 600k)"
            >
              {downloadedEncrypted ? <Check className="h-3 w-3" /> : <Lock className="h-3 w-3" />}
              <span>{downloadedEncrypted ? 'Saved .enc' : 'Encrypt'}</span>
            </button>

            <button
              type="button"
              onClick={handleDownloadPlaintextNote}
              className="flex h-8 items-center justify-center gap-1.5 rounded-[2px] border border-[#1e242a] bg-[#0f1215] px-2 text-[#8b96a3] transition hover:border-[#2c353e] hover:text-[#e6ebf0]"
              title="Download plaintext zerocurve-note.txt"
            >
              {downloadedPlaintext ? (
                <>
                  <Check className="h-3 w-3 text-[#c99b4f]" />
                  <span className="text-[#c99b4f]">Saved .txt</span>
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
            <div className="space-y-2 rounded-[2px] border border-[#1e242a] bg-[#090b0c] p-2.5">
              <div className="flex items-center justify-between font-mono text-[10px] text-[#64707c]">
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
                className="zc-input h-8 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0] placeholder:text-[#5c6670]"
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
                  className="zc-input h-8 flex-1 rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0] placeholder:text-[#5c6670]"
                />
                <button
                  type="button"
                  onClick={() => void handleDownloadEncryptedBackup()}
                  disabled={
                    isEncrypting ||
                    backupPassphrase.length < 8 ||
                    backupPassphrase !== confirmPassphrase
                  }
                  className="h-8 rounded-[2px] border border-[#10b981]/60 bg-[#10b981]/15 px-3 font-mono text-[11px] font-medium text-[#34d399] transition hover:bg-[#10b981]/25 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {isEncrypting ? '…' : 'Save'}
                </button>
              </div>
              {confirmPassphrase.length > 0 && backupPassphrase !== confirmPassphrase && (
                <p className="font-mono text-[11px] text-[#e06c75]">Passphrases do not match.</p>
              )}
              {backupError && <p className="font-mono text-[11px] text-[#e06c75]">{backupError}</p>}
            </div>
          )}

          {/* 60s clipboard auto-clear countdown (Audit PRIV-WEB-05 & B-10) */}
          {clipboardCountdown !== null && (
            <div className="flex items-center justify-between gap-2 rounded-[2px] border border-[#c99b4f]/30 bg-[#15110a] px-2.5 py-1.5 font-mono text-[11px] text-[#c99b4f]">
              <span>Clipboard auto-clears in {clipboardCountdown}s</span>
              <button
                type="button"
                onClick={() => void clearClipboardNow()}
                className="underline hover:text-[#e6ebf0]"
              >
                Clear now
              </button>
            </div>
          )}

          {clipboardClearBlocked && (
            <div className="flex items-center justify-between gap-2 rounded-[2px] border border-[#c99b4f]/50 bg-[#1a150c] px-2.5 py-1.5 font-mono text-[11px] text-[#dfb368]">
              <span>Auto-clear blocked while tab was inactive.</span>
              <button
                type="button"
                onClick={() => void clearClipboardNow()}
                className="shrink-0 underline hover:text-[#e6ebf0]"
              >
                Clear now
              </button>
            </div>
          )}

          {clipboardClearedMsg && (
            <p className="font-mono text-[11px] text-[#34d399]">Clipboard cleared.</p>
          )}

          {/* Mandatory backup confirmation */}
          <label className="flex cursor-pointer items-start gap-2 pt-0.5 text-xs text-[#b4bec8] select-none">
            <input
              type="checkbox"
              checked={backupConfirmed}
              onChange={(e) => setBackupConfirmed(e.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 rounded-[2px] border-[#2c353e] bg-[#090b0c] accent-[#10b981]"
            />
            <span>I have backed up this secret note offline. Lost notes cannot be recovered.</span>
          </label>

          {/* Submit row */}
          <div className="flex gap-2 pt-0.5">
            <button
              type="button"
              onClick={() => void handleGenerateNote()}
              disabled={txStage === 'signing' || txStage === 'confirming'}
              className="h-10 rounded-[3px] border border-[#1e242a] bg-[#0f1215] px-3 font-mono text-xs text-[#8b96a3] transition hover:border-[#2c353e] hover:text-[#e6ebf0] disabled:opacity-40"
            >
              New
            </button>

            <button
              type="button"
              onClick={() => void handleDeposit()}
              disabled={
                !backupConfirmed ||
                deployment.alphaLocked ||
                txStage === 'signing' ||
                txStage === 'confirming' ||
                txStage === 'confirmed'
              }
              className="h-10 flex-1 rounded-[3px] bg-[#10b981] px-4 font-mono text-xs font-semibold uppercase tracking-wider text-[#06100c] transition hover:bg-[#34d399] disabled:cursor-not-allowed disabled:bg-[#1a2026] disabled:text-[#5c6670]"
            >
              {txStage === 'signing' && 'Confirm in Wallet…'}
              {txStage === 'confirming' && 'Confirming on L1…'}
              {txStage === 'confirmed' && 'Deposited · Click New'}
              {txStage === 'idle' &&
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
        <div className="rounded-[3px] border border-[#993942]/50 bg-[#170c0e] px-3 py-2 font-mono text-[11px] text-[#e06c75]">
          {txError}
        </div>
      )}

      {/* Confirmed Receipt (Audit PRIV-WEB-06: Explorer link gated) */}
      {receipt && (
        <div className="space-y-1.5 rounded-[3px] border border-[#10b981]/40 bg-[#0b1310] p-3 font-mono text-[11px]">
          <div className="flex items-center justify-between text-[#34d399]">
            <span>Deposit Confirmed</span>
            <span>
              {receipt.leafIndex !== null ? `Leaf #${receipt.leafIndex}` : 'Recorded'} · Block{' '}
              {receipt.blockNumber.toString()}
            </span>
          </div>

          <div className="flex items-center justify-between gap-2 text-[#8b96a3]">
            <span>Tx:</span>
            <div className="flex items-center gap-2">
              {deployment.explorerUrl && (deployment.enableExplorerLinks || revealExplorerLink) ? (
                <a
                  href={`${deployment.explorerUrl}/tx/${receipt.txHash}`}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="inline-flex items-center gap-1 text-[#34d399] hover:underline"
                >
                  <span>
                    {receipt.txHash.slice(0, 10)}…{receipt.txHash.slice(-8)}
                  </span>
                  <ExternalLink className="h-3 w-3" />
                </a>
              ) : (
                <span className="text-[#d1d8e0]">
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
                className="text-[#64707c] hover:text-[#e6ebf0]"
                title="Copy tx hash"
              >
                {txHashCopied ? <Check className="h-3 w-3 text-[#34d399]" /> : <Copy className="h-3 w-3" />}
              </button>
            </div>
          </div>

          {deployment.explorerUrl && !deployment.enableExplorerLinks && !revealExplorerLink && (
            <div className="flex items-center justify-between gap-2 pt-1 text-[10px] text-[#8b96a3]">
              <span>Explorer link hidden to avoid IP/cookie correlation.</span>
              <button
                type="button"
                onClick={() => setRevealExplorerLink(true)}
                className="text-[#c99b4f] underline hover:text-[#e6ebf0]"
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
