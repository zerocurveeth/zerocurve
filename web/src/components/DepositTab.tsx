import { useEffect, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Users,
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

function formatRelativeAge(timestampSec: bigint): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const diff = Math.max(0, nowSec - Number(timestampSec));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function DepositTab({
  deployment,
  denomination,
  onSelectDenomination,
  poolState,
  wallet,
  wasmStatus,
  onOpenSettings,
}: DepositTabProps) {
  const [note, setNote] = useState<GeneratedZeroCurveNote | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [copied, setCopied] = useState(false);
  const [clipboardCountdown, setClipboardCountdown] = useState<number | null>(null);
  const [clipboardClearedMsg, setClipboardClearedMsg] = useState(false);

  // Encrypted backup state (Audit PRIV-WEB-05)
  const [backupPassphrase, setBackupPassphrase] = useState('');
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
      setClipboardClearedMsg(true);
      setTimeout(() => setClipboardClearedMsg(false), 3000);
    } catch {
      // Browser may block clipboard write if tab lost focus
    }
  };

  useEffect(() => {
    return () => {
      stopClipboardTimer();
    };
  }, []);

  // Clear pending un-submitted note when switching network or denomination
  useEffect(() => {
    stopClipboardTimer();
    setNote(null);
    setCopied(false);
    setClipboardClearedMsg(false);
    setBackupPassphrase('');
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
    setTxError(null);
    setBackupError(null);
    setReceipt(null);
    setCopied(false);
    setClipboardClearedMsg(false);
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
      setTxError(
        'Clipboard access blocked by browser. Use the encrypted backup download below instead.',
      );
    }
  };

  const handleDownloadEncryptedBackup = async () => {
    if (!note) return;
    setBackupError(null);
    setIsEncrypting(true);
    try {
      await downloadEncryptedNoteBackup(note, backupPassphrase);
      setDownloadedEncrypted(true);
      setBackupPassphrase('');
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
      setTxError(
        'Ethereum Mainnet deposits are locked in this Alpha Pre-Audit build. Switch to Local Anvil or Sepolia.',
      );
      return;
    }
    if (!poolState.poolAddress) {
      setTxError(
        'Pool contract address is not configured for this denomination. Open Contracts settings.',
      );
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

      // Record depositor address in session memory so WithdrawTab can block accidental EOA reuse (Audit PRIV-WEB-03)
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
      setTxError(msg.length > 280 ? `${msg.slice(0, 280)}...` : msg);
    }
  };

  const recentDeposits = [...poolState.deposits].reverse().slice(0, 5);
  const anonymityCount =
    poolState.status === 'ready'
      ? Math.max(poolState.nextIndex, poolState.deposits.length)
      : null;

  return (
    <div className="space-y-5">
      {/* Mainnet Alpha Safety Lock */}
      {deployment.alphaLocked && (
        <div className="flex items-start gap-3 rounded-xl border border-rose-500/35 bg-rose-950/30 p-3.5 text-xs text-rose-200">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold text-rose-100">
              Mainnet Safety Lock Active (Alpha Build)
            </p>
            <p className="mt-1 leading-relaxed text-rose-200/85">
              Deposits on Ethereum Mainnet (chainId 1) are intentionally disabled until external
              cryptographic and smart contract audits finish. Test freely on{' '}
              <strong>Local Anvil (31337)</strong> or <strong>Sepolia (11155111)</strong>.
            </p>
          </div>
        </div>
      )}

      {/* Denomination Selector */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <label className="text-xs font-medium uppercase tracking-wider text-slate-400">
            1. Select Fixed Denomination
          </label>
          <span className="font-mono text-[11px] text-slate-500">
            Depth-20 Davies-Meyer Poseidon2 Tree
          </span>
        </div>

        <div className="grid grid-cols-3 gap-2.5">
          {DENOMINATIONS.map((item) => {
            const active = item.key === denomination;
            const configured = Boolean(deployment.pools[item.key]);
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onSelectDenomination(item.key)}
                className={`group relative rounded-xl border p-3.5 text-left transition ${
                  active
                    ? 'border-emerald-500/60 bg-emerald-500/12 shadow-[0_0_24px_-10px_rgba(16,185,129,0.55)]'
                    : 'border-slate-800 bg-[#0b0e14] hover:border-slate-700'
                }`}
              >
                <div className="flex items-baseline justify-between">
                  <span
                    className={`font-mono text-lg font-bold ${
                      active ? 'text-emerald-300' : 'text-slate-100'
                    }`}
                  >
                    {item.shortLabel}
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">ETH</span>
                </div>
                <p className="mt-1 text-[11px] text-slate-500">
                  {configured ? item.recommendedAnonymityNote : 'Address unset'}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Live Anonymity Set & Pool Telemetry */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0b0e14]/90 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/25 bg-cyan-500/10">
              <Users className="h-4 w-4 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-medium text-slate-300">
                  Live Anonymity Set
                </span>
                {poolState.status === 'ready' && (
                  <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                    ON-CHAIN
                  </span>
                )}
              </div>
              <p className="font-mono text-[11px] text-slate-500">
                {poolState.poolAddress
                  ? `${poolState.poolAddress.slice(0, 10)}...${poolState.poolAddress.slice(-8)}`
                  : 'No pool contract configured'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="text-right">
              <div className="font-mono text-lg font-bold text-white">
                {anonymityCount !== null ? anonymityCount.toLocaleString() : '—'}
              </div>
              <div className="text-[10px] uppercase tracking-wider text-slate-500">
                Equal Deposits
              </div>
            </div>
            <button
              type="button"
              onClick={() => void poolState.refresh()}
              disabled={poolState.status === 'loading'}
              className="rounded-lg border border-slate-800 bg-[#0e1218] p-2 text-slate-400 transition hover:border-slate-700 hover:text-slate-100 disabled:opacity-50"
              title="Refresh all pool Deposit & Withdrawal logs uniformly"
              aria-label="Refresh pool state"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${poolState.status === 'loading' ? 'animate-spin' : ''}`}
              />
            </button>
          </div>
        </div>

        {/* Pool error or unconfigured notice */}
        {(poolState.status === 'unconfigured' ||
          poolState.status === 'not-deployed' ||
          poolState.status === 'error') && (
          <div className="mt-3 flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-[11px] text-slate-400">
            <span>
              {poolState.error ??
                `Configure a ${denomCfg.label} StarkPool address for ${deployment.name} to read live logs.`}
            </span>
            <button
              type="button"
              onClick={onOpenSettings}
              className="shrink-0 font-medium text-emerald-400 hover:text-emerald-300"
            >
              Configure
            </button>
          </div>
        )}

        {/* Recent deposits mini-list */}
        {recentDeposits.length > 0 && (
          <div className="mt-3 border-t border-slate-800/80 pt-2.5">
            <div className="mb-1.5 flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-500">
              <span>Latest Deposit Events</span>
              <span>Leaf Index · Commitment</span>
            </div>
            <div className="space-y-1">
              {recentDeposits.map((d) => (
                <div
                  key={`${d.leafIndex}-${d.commitment}`}
                  className="flex items-center justify-between font-mono text-[11px] text-slate-400"
                >
                  <span className="text-emerald-400/90">#{d.leafIndex}</span>
                  <span className="text-slate-300">
                    {d.commitment.slice(0, 14)}...{d.commitment.slice(-8)}
                  </span>
                  <span className="text-slate-500">{formatRelativeAge(d.timestamp)}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Step 2: Generate Secret Note */}
      {!note ? (
        <div className="space-y-3">
          <button
            type="button"
            onClick={() => void handleGenerateNote()}
            disabled={isGenerating}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-3.5 text-sm font-semibold text-slate-950 shadow-[0_0_30px_-8px_rgba(16,185,129,0.7)] transition hover:bg-emerald-400 disabled:opacity-50"
          >
            <KeyRound className="h-4 w-4" />
            <span>
              {isGenerating
                ? 'Generating Client-Side Note...'
                : `Generate Private Note (${denomCfg.label})`}
            </span>
          </button>

          <p className="text-center text-[11px] text-slate-500">
            Generated 100% locally in your browser using Web Crypto CSPRNG + domain-separated
            2-permutation Poseidon2 sponge
            {wasmStatus?.bundled ? ' (WASM prover ready)' : ' (local verifier-exact Poseidon2)'}.
          </p>
        </div>
      ) : (
        /* Mandatory Note Backup Step */
        <div className="space-y-4 rounded-xl border border-emerald-500/35 bg-emerald-950/12 p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-emerald-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
                2. Mandatory Note Backup
              </h3>
            </div>
            <span className="rounded border border-slate-700 bg-slate-900/90 px-2 py-0.5 font-mono text-[10px] text-slate-400">
              {note.source === 'wasm' ? 'WASM CSPRNG' : 'Local Poseidon2 CSPRNG'}
            </span>
          </div>

          <div className="rounded-lg border border-amber-500/30 bg-amber-950/25 p-2.5 text-[11px] text-amber-200/90">
            <div className="flex items-start gap-2">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
              <span>
                <strong>Never share your note</strong> — it is the sole cryptographic key to
                withdraw your {denomCfg.label}. ZeroCurve has zero backend and cannot recover lost
                notes.
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#07090d] p-3 font-mono text-[11px] leading-relaxed break-all text-emerald-200 select-all">
            {note.raw}
          </div>

          {/* Primary Encrypted Backup (Audit PRIV-WEB-05) */}
          <div className="space-y-2 rounded-lg border border-emerald-500/25 bg-[#080b10] p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-medium text-emerald-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>Recommended: Encrypted Backup (AES-256-GCM)</span>
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                zerocurve-backup.enc.json
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              PBKDF2-SHA256 (600k iterations) + AES-256-GCM. Generic filename omits commitment
              prefix, chain ID, and timestamp so cloud-synced Downloads folders leak zero metadata.
            </p>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                type="password"
                value={backupPassphrase}
                onChange={(e) => setBackupPassphrase(e.target.value)}
                placeholder="Passphrase (min 8 chars)"
                autoComplete="new-password"
                className="zc-input flex-1 rounded-lg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600"
              />
              <button
                type="button"
                onClick={() => void handleDownloadEncryptedBackup()}
                disabled={isEncrypting || backupPassphrase.length < 8}
                className="flex items-center justify-center gap-1.5 rounded-lg bg-emerald-500/20 px-3.5 py-2 text-xs font-semibold text-emerald-200 ring-1 ring-emerald-500/40 transition hover:bg-emerald-500/30 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {downloadedEncrypted ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    <span>Saved .enc.json</span>
                  </>
                ) : (
                  <>
                    <Lock className="h-3.5 w-3.5" />
                    <span>{isEncrypting ? 'Encrypting...' : 'Download Encrypted'}</span>
                  </>
                )}
              </button>
            </div>
            {backupError && <p className="text-[11px] text-rose-300">{backupError}</p>}
          </div>

          {/* Secondary Copy (with 60s Auto-Clear) & Plaintext Backup */}
          <div className="grid grid-cols-2 gap-2 text-[11px]">
            <button
              type="button"
              onClick={() => void handleCopyNote()}
              className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-[#0e1218] px-3 py-2 font-medium text-slate-200 transition hover:border-emerald-500/50 hover:text-white"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="text-emerald-300">Copied (60s auto-clear)</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  <span>Copy Note</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleDownloadPlaintextNote}
              className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-[#0e1218] px-3 py-2 font-medium text-slate-300 transition hover:border-amber-500/50 hover:text-white"
              title="Plaintext download using generic filename zerocurve-note.txt (prefer Encrypted Backup above)"
            >
              {downloadedPlaintext ? (
                <>
                  <Check className="h-3.5 w-3.5 text-amber-400" />
                  <span className="text-amber-300">Saved Plaintext .txt</span>
                </>
              ) : (
                <>
                  <Download className="h-3.5 w-3.5" />
                  <span>Plaintext .txt</span>
                </>
              )}
            </button>
          </div>

          {/* Clipboard auto-clear live banner (Audit PRIV-WEB-05) */}
          {clipboardCountdown !== null && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/35 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
              <span>
                Clipboard auto-clears in <strong className="font-mono">{clipboardCountdown}s</strong>
                . Note: OS clipboard history managers may retain copied secrets.
              </span>
              <button
                type="button"
                onClick={() => void clearClipboardNow()}
                className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-100 hover:bg-amber-500/25"
              >
                <Trash2 className="h-3 w-3" />
                <span>Clear Now</span>
              </button>
            </div>
          )}

          {clipboardClearedMsg && (
            <p className="text-[11px] text-emerald-300">
              Clipboard overwritten with empty string.
            </p>
          )}

          <div className="space-y-1 rounded-lg border border-slate-800/80 bg-[#090c11] p-2.5 font-mono text-[10px] text-slate-400">
            <div className="flex justify-between gap-2">
              <span className="text-slate-500">Commitment:</span>
              <span className="truncate text-slate-300">{note.commitment}</span>
            </div>
            {note.nullifierHash && (
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">NullifierHash:</span>
                <span className="truncate text-slate-300">{note.nullifierHash}</span>
              </div>
            )}
          </div>

          {/* Mandatory backup confirmation checkbox */}
          <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-800 bg-[#0b0e14] p-3 text-xs text-slate-300 select-none">
            <input
              type="checkbox"
              checked={backupConfirmed}
              onChange={(e) => setBackupConfirmed(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 accent-emerald-500"
            />
            <span>
              I have securely backed up my secret note offline.{' '}
              <strong className="text-slate-100">
                Never share your note — it is the sole key to withdraw.
              </strong>
            </span>
          </label>

          {/* Deposit Submit Button */}
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => void handleGenerateNote()}
              disabled={txStage === 'signing' || txStage === 'confirming'}
              className="rounded-xl border border-slate-700 bg-[#0e1218] px-3.5 py-3 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white disabled:opacity-40"
            >
              Regenerate
            </button>

            <button
              type="button"
              onClick={() => void handleDeposit()}
              disabled={
                !backupConfirmed ||
                deployment.alphaLocked ||
                txStage === 'signing' ||
                txStage === 'confirming'
              }
              className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
            >
              {txStage === 'signing' && 'Confirm in Wallet...'}
              {txStage === 'confirming' && 'Waiting for L1 Confirmation...'}
              {(txStage === 'idle' || txStage === 'confirmed') && (
                <span>
                  {!wallet.address
                    ? 'Connect Wallet to Deposit'
                    : wallet.chainMismatch
                      ? `Switch Wallet to ${deployment.shortName}`
                      : `Deposit ${
                          poolState.denominationWei
                            ? `${formatEther(poolState.denominationWei)} ETH`
                            : denomCfg.label
                        }`}
                </span>
              )}
            </button>
          </div>
        </div>
      )}

      {/* Error Message */}
      {txError && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-950/35 p-3 text-xs text-rose-200">
          {txError}
        </div>
      )}

      {/* Confirmed Receipt (Audit PRIV-WEB-06: Explorer link gated by privacy warning) */}
      {receipt && (
        <div className="space-y-2 rounded-xl border border-emerald-500/40 bg-emerald-950/25 p-4 text-xs">
          <div className="flex items-center gap-2 font-semibold text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            <span>Deposit Confirmed On-Chain</span>
          </div>
          <div className="space-y-1 font-mono text-[11px] text-slate-300">
            <div className="flex justify-between gap-2">
              <span className="text-slate-500">Leaf Index:</span>
              <span className="font-bold text-emerald-300">
                {receipt.leafIndex !== null ? `#${receipt.leafIndex}` : 'Recorded'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-500">Block:</span>
              <span>{receipt.blockNumber.toString()}</span>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-500">Tx Hash:</span>
              <div className="flex items-center gap-2">
                {deployment.explorerUrl && (deployment.enableExplorerLinks || revealExplorerLink) ? (
                  <a
                    href={`${deployment.explorerUrl}/tx/${receipt.txHash}`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-cyan-300 hover:underline"
                  >
                    <span>
                      {receipt.txHash.slice(0, 12)}...{receipt.txHash.slice(-8)}
                    </span>
                    <ExternalLink className="h-3 w-3" />
                  </a>
                ) : (
                  <span>
                    {receipt.txHash.slice(0, 12)}...{receipt.txHash.slice(-8)}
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
                  className="text-slate-400 hover:text-white"
                  title="Copy tx hash"
                >
                  {txHashCopied ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </button>
              </div>
            </div>
          </div>

          {deployment.explorerUrl && !deployment.enableExplorerLinks && !revealExplorerLink && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-amber-950/20 px-2.5 py-1.5 text-[10.5px] text-amber-200/90">
              <span>
                External explorer link hidden to prevent IP/cookie correlation across deposit &amp;
                withdrawal.
              </span>
              <button
                type="button"
                onClick={() => setRevealExplorerLink(true)}
                className="font-mono text-amber-300 underline hover:text-amber-100"
              >
                Reveal Link
              </button>
            </div>
          )}

          <p className="pt-1 text-[11px] text-slate-400">
            Privacy tip: wait for at least 5+ subsequent deposits in this pool before withdrawing to
            a fresh address via a relayer or offline proof export.
          </p>
        </div>
      )}
    </div>
  );
}
