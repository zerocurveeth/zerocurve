import { useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileJson,
  Lock,
  Radio,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  SlidersHorizontal,
  Sparkles,
  Upload,
  Wallet,
} from 'lucide-react';
import {
  formatEther,
  isAddress,
  parseEther,
  type Address,
  type Hex,
} from 'viem';
import { STARK_POOL_ABI } from '../abi/starkPool';
import {
  DENOMINATION_MAP,
  SECURITY_PROFILES,
  STANDARD_RELAYER_FEE_BPS,
  type DenominationKey,
  type SecurityProfileId,
} from '../config/denominations';
import type { NetworkDeployment } from '../config/deployments';
import {
  decryptNoteBackup,
  deriveNoteNullifierHash,
  parseZeroCurveNote,
  type ParsedZeroCurveNote,
} from '../crypto/note';
import {
  buildWithdrawalPayload,
  downloadWithdrawalPayloadJson,
  submitToRelayerHttp,
  type WithdrawalCalldataPayload,
} from '../crypto/withdrawalPayload';
import type { AllPoolsState } from '../hooks/usePoolState';
import type { WalletState } from '../hooks/useWallet';
import { proverClient, type ProveProgressEvent } from '../prover/proverClient';
import type { WasmProveResult, WasmStatus } from '../prover/wasmAdapter';

interface WithdrawTabProps {
  deployment: NetworkDeployment;
  denomination: DenominationKey;
  onSelectDenomination: (denom: DenominationKey) => void;
  allPoolsState: AllPoolsState;
  wallet: WalletState;
  wasmStatus: WasmStatus | null;
}

type BroadcastMode = 'relayer' | 'export' | 'self-relay';

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000' as Address;

interface NoteInspection {
  note: ParsedZeroCurveNote;
  nullifierHash: Hex | null;
  leafIndex: number | null;
  subsequentDeposits: number | null;
  isSpent: boolean | null;
}

export function WithdrawTab({
  deployment,
  denomination,
  onSelectDenomination,
  allPoolsState,
  wallet,
  wasmStatus,
}: WithdrawTabProps) {
  const [noteInput, setNoteInput] = useState('');
  const [showNoteText, setShowNoteText] = useState(false);

  // Encrypted backup import state (Audit PRIV-WEB-05)
  const [pendingEncryptedRaw, setPendingEncryptedRaw] = useState<string | null>(null);
  const [importPassphrase, setImportPassphrase] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [isDecrypting, setIsDecrypting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [recipientInput, setRecipientInput] = useState('');
  const [broadcastMode, setBroadcastMode] = useState<BroadcastMode>('relayer');
  const [relayerUrlInput, setRelayerUrlInput] = useState(deployment.relayerUrl);
  const [relayerInput, setRelayerInput] = useState('');
  const [feeEthInput, setFeeEthInput] = useState('0');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [profileId, setProfileId] = useState<SecurityProfileId>(
    deployment.defaultSecurityProfile,
  );

  // Self-relay privacy acknowledgment (Audit PRIV-WEB-03)
  const [selfRelayRiskAccepted, setSelfRelayRiskAccepted] = useState(false);

  // Locally tracked nullifiers spent during this session (0 RPC queries)
  const [locallySpentNullifiers, setLocallySpentNullifiers] = useState<Set<string>>(
    () => new Set(),
  );

  const [proving, setProving] = useState(false);
  const [progressSteps, setProgressSteps] = useState<ProveProgressEvent[]>([]);
  const [proofResult, setProofResult] = useState<WasmProveResult | null>(null);
  const [proveError, setProveError] = useState<string | null>(null);

  const [copiedCalldata, setCopiedCalldata] = useState(false);
  const [copiedJson, setCopiedJson] = useState(false);
  const [downloadedJson, setDownloadedJson] = useState(false);

  const [txStage, setTxStage] = useState<
    'idle' | 'relaying' | 'signing' | 'confirming' | 'confirmed'
  >('idle');
  const [txHash, setTxHash] = useState<Hex | null>(null);
  const [relayerStatusNote, setRelayerStatusNote] = useState<string | null>(null);
  const [txError, setTxError] = useState<string | null>(null);
  const [revealExplorerLink, setRevealExplorerLink] = useState(false);
  const [txHashCopied, setTxHashCopied] = useState(false);

  useEffect(() => {
    setRelayerUrlInput(deployment.relayerUrl);
  }, [deployment.relayerUrl]);

  const parsedResult = useMemo<{
    note: ParsedZeroCurveNote | null;
    error: string | null;
  }>(() => {
    const trimmed = noteInput.trim();
    if (!trimmed) return { note: null, error: null };
    try {
      return { note: parseZeroCurveNote(trimmed), error: null };
    } catch (err) {
      return {
        note: null,
        error: err instanceof Error ? err.message : 'Invalid note format',
      };
    }
  }, [noteInput]);

  // Audit PRIV-WEB-04: All configured pools are already synced uniformly in memory by
  // `useAllPoolsState`. Selecting the note's denomination reads cached memory with ZERO RPC calls!
  const activeDenomination: DenominationKey = parsedResult.note?.denomination ?? denomination;
  const poolState = allPoolsState.pools[activeDenomination];

  useEffect(() => {
    if (parsedResult.note && parsedResult.note.denomination !== denomination) {
      onSelectDenomination(parsedResult.note.denomination);
    }
  }, [parsedResult.note, denomination, onSelectDenomination]);

  // Auto-align security profile when live on-chain verifier parameters are detected (Wave 2A 4/8/40/20 & 3/8/50/20)
  useEffect(() => {
    if (!poolState.verifierInfo) return;
    const v = poolState.verifierInfo;
    if (v.logBlowup === 4 && v.friNumQueries === 40 && v.friPowBits === 20) {
      setProfileId('alpha_default');
    } else if (v.logBlowup === 3 && v.friNumQueries === 50 && v.friPowBits === 20) {
      setProfileId('alpha_rate8');
    }
  }, [poolState.verifierInfo]);

  // Audit PRIV-WEB-01: ZERO `nullifierHashes(nullifierHash)` RPC call!
  // Spent status is verified 100% locally against bulk-synced `Withdrawal` event logs.
  const inspection = useMemo<NoteInspection | null>(() => {
    const parsed = parsedResult.note;
    if (!parsed) return null;

    const nullifierHash = poolState.poolAddress
      ? deriveNoteNullifierHash(parsed, deployment.chainId, poolState.poolAddress)
      : null;

    const depositIdx = poolState.deposits.findIndex(
      (d) => d.commitment.toLowerCase() === parsed.commitment.toLowerCase(),
    );
    const leafIndex = depositIdx >= 0 ? poolState.deposits[depositIdx].leafIndex : null;
    const totalDeposits = Math.max(poolState.nextIndex, poolState.deposits.length);
    const subsequentDeposits =
      leafIndex !== null ? Math.max(0, totalDeposits - leafIndex - 1) : null;

    const isSpent =
      nullifierHash && poolState.status === 'ready'
        ? poolState.spentNullifiers.has(nullifierHash.toLowerCase()) ||
          locallySpentNullifiers.has(nullifierHash.toLowerCase())
        : null;

    return {
      note: parsed,
      nullifierHash,
      leafIndex,
      subsequentDeposits,
      isSpent,
    };
  }, [
    parsedResult.note,
    deployment.chainId,
    poolState.poolAddress,
    poolState.deposits,
    poolState.nextIndex,
    poolState.status,
    poolState.spentNullifiers,
    locallySpentNullifiers,
  ]);

  // Reset derived proof & submission state when note or pool changes (zero RPC calls!)
  useEffect(() => {
    setProofResult(null);
    setProveError(null);
    setProgressSteps([]);
    setTxError(null);
    setTxHash(null);
    setRelayerStatusNote(null);
    setTxStage('idle');
    setCopiedCalldata(false);
    setCopiedJson(false);
    setDownloadedJson(false);
    setRevealExplorerLink(false);
  }, [inspection?.nullifierHash, poolState.poolAddress]);

  const denomWei = poolState.denominationWei ?? DENOMINATION_MAP[activeDenomination].wei;

  const parsedFeeWei = useMemo<bigint | null>(() => {
    const clean = feeEthInput.trim() || '0';
    try {
      const wei = parseEther(clean);
      if (wei < 0n || wei > denomWei) return null;
      return wei;
    } catch {
      return null;
    }
  }, [feeEthInput, denomWei]);

  const validRecipient =
    recipientInput.trim() && isAddress(recipientInput.trim())
      ? (recipientInput.trim() as Address)
      : null;

  const resolvedRelayer: Address | null = useMemo(() => {
    const clean = relayerInput.trim();
    if (!clean) return ZERO_ADDRESS;
    return isAddress(clean) ? (clean as Address) : null;
  }, [relayerInput]);

  const relayerFeeValid =
    parsedFeeWei !== null &&
    resolvedRelayer !== null &&
    (parsedFeeWei === 0n || resolvedRelayer !== ZERO_ADDRESS);

  const selectedProfile = SECURITY_PROFILES[profileId];

  // Clear stale proof if public inputs bound into the STARK transcript change
  useEffect(() => {
    setProofResult(null);
    setCopiedCalldata(false);
    setCopiedJson(false);
    setDownloadedJson(false);
  }, [recipientInput, relayerInput, feeEthInput, profileId]);

  const canProve =
    Boolean(inspection) &&
    inspection?.leafIndex !== null &&
    inspection?.isSpent === false &&
    Boolean(inspection?.nullifierHash) &&
    Boolean(poolState.poolAddress) &&
    Boolean(validRecipient) &&
    relayerFeeValid &&
    !deployment.alphaLocked &&
    !proving;

  const withdrawalPayload = useMemo<WithdrawalCalldataPayload | null>(() => {
    if (
      !proofResult ||
      !poolState.poolAddress ||
      !validRecipient ||
      !resolvedRelayer ||
      parsedFeeWei === null
    ) {
      return null;
    }
    return buildWithdrawalPayload({
      chainId: deployment.chainId,
      poolAddress: poolState.poolAddress,
      proof: proofResult,
      recipient: validRecipient,
      relayer: resolvedRelayer,
      feeWei: parsedFeeWei,
    });
  }, [
    proofResult,
    poolState.poolAddress,
    validRecipient,
    resolvedRelayer,
    parsedFeeWei,
    deployment.chainId,
  ]);

  const handleEncryptedFileSelect = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setImportError(null);
    try {
      const text = await file.text();
      setPendingEncryptedRaw(text);
      setImportPassphrase('');
    } catch {
      setImportError('Failed to read backup file.');
    }
  };

  const handleDecryptImportedBackup = async () => {
    if (!pendingEncryptedRaw) return;
    setImportError(null);
    setIsDecrypting(true);
    try {
      const decrypted = await decryptNoteBackup(pendingEncryptedRaw, importPassphrase);
      setNoteInput(decrypted.raw);
      setPendingEncryptedRaw(null);
      setImportPassphrase('');
    } catch (err) {
      setImportError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsDecrypting(false);
    }
  };

  const applyStandardFeeBps = (bps: bigint) => {
    const feeWei = (denomWei * bps) / 10_000n;
    setFeeEthInput(formatEther(feeWei));
  };

  const handleGenerateProof = async (): Promise<WasmProveResult | null> => {
    if (!inspection || !inspection.nullifierHash || inspection.leafIndex === null) return null;
    if (!poolState.poolAddress || !validRecipient || parsedFeeWei === null || !resolvedRelayer) {
      return null;
    }

    setProving(true);
    setProveError(null);
    setProofResult(null);
    setProgressSteps([]);
    setTxError(null);
    setRelayerStatusNote(null);

    try {
      const orderedCommitments = poolState.deposits.map((d) => d.commitment);
      const res = await proverClient.proveWithdrawal(
        {
          note: inspection.note.raw,
          leafIndex: inspection.leafIndex,
          commitments: orderedCommitments,
          expectedRoot: poolState.lastRoot,
          recipient: validRecipient,
          relayer: resolvedRelayer,
          feeWei: parsedFeeWei.toString(),
          chainId: deployment.chainId,
          poolAddress: poolState.poolAddress,
          profile: selectedProfile,
        },
        (evt) => {
          setProgressSteps((prev) => [...prev, evt]);
        },
      );
      setProofResult(res);
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setProveError(msg);
      return null;
    } finally {
      setProving(false);
    }
  };

  // Audit PRIV-WEB-02: Wallet-less Relayer HTTP submission (zero wallet.connect()!)
  const handleRelayerSubmit = async () => {
    if (deployment.alphaLocked) {
      setTxError('Mainnet withdrawals are locked in this Alpha Pre-Audit build.');
      return;
    }
    if (!poolState.poolAddress || !validRecipient || parsedFeeWei === null || !resolvedRelayer) {
      return;
    }
    const cleanUrl = relayerUrlInput.trim();
    if (!cleanUrl) {
      setTxError(
        'Enter a relayer HTTP/.onion endpoint URL above, or switch to Offline Export to copy/download the raw proof & calldata JSON.',
      );
      return;
    }

    const activeProof = proofResult ?? (await handleGenerateProof());
    if (!activeProof) return;

    const payload = buildWithdrawalPayload({
      chainId: deployment.chainId,
      poolAddress: poolState.poolAddress,
      proof: activeProof,
      recipient: validRecipient,
      relayer: resolvedRelayer,
      feeWei: parsedFeeWei,
    });

    setTxError(null);
    setRelayerStatusNote(null);
    setTxStage('relaying');

    try {
      const res = await submitToRelayerHttp(cleanUrl, payload);
      setRelayerStatusNote(res.statusMessage);
      if (res.txHash) {
        setTxStage('confirming');
        await wallet.publicClient.waitForTransactionReceipt({ hash: res.txHash });
        setTxHash(res.txHash);
        setTxStage('confirmed');
        setLocallySpentNullifiers((prev) => {
          const next = new Set(prev);
          next.add(activeProof.nullifierHash.toLowerCase());
          return next;
        });
        await allPoolsState.refreshAll();
      } else {
        setTxStage('confirmed');
      }
    } catch (err) {
      setTxStage('idle');
      const msg = err instanceof Error ? err.message : String(err);
      setTxError(msg.length > 280 ? `${msg.slice(0, 280)}...` : msg);
    }
  };

  // Audit PRIV-WEB-03: Explicit Self-Relay via injected wallet (requires red confirmation checkbox)
  const handleSelfRelayWithdraw = async () => {
    if (deployment.alphaLocked) {
      setTxError('Mainnet withdrawals are locked in this Alpha Pre-Audit build.');
      return;
    }
    if (!poolState.poolAddress || !validRecipient || parsedFeeWei === null || !resolvedRelayer) {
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
    if (!selfRelayRiskAccepted) {
      setTxError(
        'Confirm the self-relay privacy warning checkbox before broadcasting from your injected wallet.',
      );
      return;
    }

    const activeProof = proofResult ?? (await handleGenerateProof());
    if (!activeProof) return;

    setTxError(null);
    setRelayerStatusNote(null);
    setTxStage('signing');

    try {
      const hash = await wallet.walletClient.writeContract({
        address: poolState.poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'withdraw',
        args: [
          activeProof.proofHex,
          activeProof.root,
          activeProof.nullifierHash,
          validRecipient,
          resolvedRelayer,
          parsedFeeWei,
        ],
        account: wallet.address,
        chain: wallet.walletClient.chain,
      });

      setTxStage('confirming');
      await wallet.publicClient.waitForTransactionReceipt({ hash });
      setTxHash(hash);
      setTxStage('confirmed');
      setLocallySpentNullifiers((prev) => {
        const next = new Set(prev);
        next.add(activeProof.nullifierHash.toLowerCase());
        return next;
      });
      await allPoolsState.refreshAll();
    } catch (err) {
      setTxStage('idle');
      const msg = err instanceof Error ? err.message : String(err);
      setTxError(msg.length > 280 ? `${msg.slice(0, 280)}...` : msg);
    }
  };

  const handleCopyCalldata = async () => {
    if (!withdrawalPayload) return;
    try {
      await navigator.clipboard.writeText(withdrawalPayload.calldata);
      setCopiedCalldata(true);
      setTimeout(() => setCopiedCalldata(false), 2500);
    } catch {
      setTxError('Clipboard blocked. Use Download Proof JSON instead.');
    }
  };

  const handleCopyPayloadJson = async () => {
    if (!withdrawalPayload) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(withdrawalPayload, null, 2));
      setCopiedJson(true);
      setTimeout(() => setCopiedJson(false), 2500);
    } catch {
      setTxError('Clipboard blocked. Use Download Proof JSON instead.');
    }
  };

  const handleDownloadPayloadJson = () => {
    if (!withdrawalPayload) return;
    downloadWithdrawalPayloadJson(withdrawalPayload);
    setDownloadedJson(true);
  };

  const netPayoutEth = useMemo(() => {
    if (parsedFeeWei === null) return null;
    return formatEther(denomWei - parsedFeeWei);
  }, [parsedFeeWei, denomWei]);

  const verifierMismatchWarning = useMemo(() => {
    if (!poolState.verifierInfo) return null;
    const v = poolState.verifierInfo;
    if (
      v.logBlowup !== selectedProfile.logBlowup ||
      v.friNumQueries !== selectedProfile.friQueries ||
      v.friPowBits !== selectedProfile.friPowBits
    ) {
      return `On-chain StarkVerifier expects logBlowup=${v.logBlowup}, queries=${v.friNumQueries}, powBits=${v.friPowBits} (${v.johnsonQuerySecurityBits.toFixed(0)}b Johnson / ${v.conjecturedSecurityBits}b conj.). Switch profile to avoid proof length mismatch.`;
    }
    return null;
  }, [poolState.verifierInfo, selectedProfile]);

  // Self-relay privacy hazard analysis (Audit PRIV-WEB-03)
  const selfRelayHazards = useMemo(() => {
    if (!wallet.address) return [];
    const warnings: string[] = [];
    const lowerWallet = wallet.address.toLowerCase();
    if (wallet.sessionDepositorAddresses.has(lowerWallet)) {
      warnings.push(
        'CRITICAL: This exact wallet address was used to DEPOSIT in this browser session! Self-relaying with it completely links your deposit to this withdrawal.',
      );
    }
    if (validRecipient && lowerWallet === validRecipient.toLowerCase()) {
      warnings.push(
        'Connected broadcaster wallet matches your recipient address. If this address was funded from an exchange or prior wallet, your withdrawal privacy is compromised.',
      );
    }
    if (wallet.balanceWei !== null && wallet.balanceWei > 0n) {
      warnings.push(
        'Connected broadcaster wallet holds existing ETH balance/history. Its funding source and injected wallet RPC IP will be visible alongside StarkPool.withdraw().',
      );
    }
    if (warnings.length === 0) {
      warnings.push(
        'Self-relaying submits StarkPool.withdraw() through your injected browser wallet, exposing the broadcaster EOA and your wallet provider RPC IP. Prefer Relayer HTTP or Offline Export.',
      );
    }
    return warnings;
  }, [wallet.address, wallet.sessionDepositorAddresses, wallet.balanceWei, validRecipient]);

  return (
    <div className="space-y-5">
      {deployment.alphaLocked && (
        <div className="flex items-start gap-3 rounded-xl border border-rose-500/35 bg-rose-950/30 p-3.5 text-xs text-rose-200">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold text-rose-100">
              Mainnet Safety Lock Active (Alpha Build)
            </p>
            <p className="mt-1 text-rose-200/85">
              Switch to <strong>Local Anvil (31337)</strong> or <strong>Sepolia (11155111)</strong>{' '}
              to test client-side STARK proof generation and withdrawals.
            </p>
          </div>
        </div>
      )}

      {/* Secret Note Input + Encrypted Backup Import */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="zc-note-input"
            className="text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            1. Secret Note (or Encrypted Backup)
          </label>
          <div className="flex items-center gap-3">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleEncryptedFileSelect(e)}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="flex items-center gap-1 text-[11px] text-emerald-400 hover:text-emerald-300"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Import .enc.json</span>
            </button>
            <button
              type="button"
              onClick={() => setShowNoteText((v) => !v)}
              className="flex items-center gap-1 text-[11px] text-slate-400 hover:text-slate-200"
            >
              {showNoteText ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              <span>{showNoteText ? 'Mask' : 'Reveal'}</span>
            </button>
          </div>
        </div>

        <input
          id="zc-note-input"
          type={showNoteText ? 'text' : 'password'}
          value={noteInput}
          onChange={(e) => setNoteInput(e.target.value)}
          placeholder="zerocurve-eth-1-0x...-0x..."
          autoComplete="off"
          spellCheck={false}
          className="zc-input w-full rounded-xl px-3.5 py-3 font-mono text-xs text-slate-100 placeholder:text-slate-600"
        />

        {pendingEncryptedRaw && (
          <div className="space-y-2 rounded-xl border border-emerald-500/35 bg-emerald-950/15 p-3 text-xs">
            <p className="font-medium text-emerald-300">
              Decrypt Encrypted Backup Locally (AES-256-GCM)
            </p>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                type="password"
                value={importPassphrase}
                onChange={(e) => setImportPassphrase(e.target.value)}
                placeholder="Enter backup passphrase"
                className="zc-input flex-1 rounded-lg px-3 py-2 font-mono text-xs text-slate-100"
              />
              <button
                type="button"
                onClick={() => void handleDecryptImportedBackup()}
                disabled={isDecrypting || !importPassphrase}
                className="rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-45"
              >
                {isDecrypting ? 'Decrypting...' : 'Unlock Note'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setPendingEncryptedRaw(null);
                  setImportPassphrase('');
                  setImportError(null);
                }}
                className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:text-white"
              >
                Cancel
              </button>
            </div>
            {importError && <p className="text-[11px] text-rose-300">{importError}</p>}
          </div>
        )}

        {parsedResult.error && (
          <p className="text-xs text-rose-300">{parsedResult.error}</p>
        )}
      </div>

      {/* Live Note Verification Status (100% Local — ZERO RPC calls on paste!) */}
      {inspection && (
        <div className="space-y-3 rounded-xl border border-slate-800 bg-[#0b0e14] p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {inspection.isSpent === true ? (
                <ShieldX className="h-4 w-4 text-rose-400" />
              ) : inspection.leafIndex !== null ? (
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
              ) : (
                <AlertTriangle className="h-4 w-4 text-amber-400" />
              )}

              <span className="font-semibold text-white">
                {inspection.isSpent === true
                  ? 'Nullifier Already Spent'
                  : inspection.leafIndex !== null
                    ? `Valid Unspent Note (${inspection.note.denomination} ETH · Leaf #${inspection.leafIndex})`
                    : poolState.status === 'ready'
                      ? 'Commitment Not Found in Pool Deposit Logs'
                      : 'Note Parsed Locally (Pool Offline / Unconfigured)'}
              </span>
            </div>

            {inspection.isSpent === false ? (
              <span
                className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-300"
                title="Verified locally against bulk-synced Withdrawal logs with zero per-note RPC queries"
              >
                UNSPENT · LOCAL LOG CHECK (0 RPC)
              </span>
            ) : inspection.isSpent === true ? (
              <span className="rounded bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-medium text-rose-300">
                SPENT · LOCAL LOG MATCH
              </span>
            ) : null}
          </div>

          <div className="space-y-1 rounded-lg border border-slate-800/80 bg-[#080a0f] p-2.5 font-mono text-[10px] text-slate-400">
            <div className="flex justify-between gap-2">
              <span className="text-slate-500">Commitment:</span>
              <span className="truncate text-slate-300">{inspection.note.commitment}</span>
            </div>
            {inspection.nullifierHash && (
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Domain NullifierHash:</span>
                <span className="truncate text-slate-300">{inspection.nullifierHash}</span>
              </div>
            )}
          </div>

          {/* Privacy Hygiene Coach (Anti-AI Metadata Protection) */}
          {inspection.leafIndex !== null && inspection.isSpent !== true && (
            <div
              className={`rounded-lg border p-3 text-[11px] ${
                (inspection.subsequentDeposits ?? 0) < 5
                  ? 'border-amber-500/35 bg-amber-950/25 text-amber-200'
                  : 'border-cyan-500/25 bg-cyan-950/20 text-cyan-200'
              }`}
            >
              <div className="flex items-start gap-2">
                {(inspection.subsequentDeposits ?? 0) < 5 ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                ) : (
                  <Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                )}
                <div className="space-y-1">
                  <p className="font-semibold">
                    Privacy Hygiene Coach:{' '}
                    <span className="font-mono">
                      {inspection.subsequentDeposits ?? 0} subsequent deposit
                      {inspection.subsequentDeposits === 1 ? '' : 's'}
                    </span>{' '}
                    since leaf #{inspection.leafIndex}
                  </p>
                  {(inspection.subsequentDeposits ?? 0) < 5 ? (
                    <p className="leading-relaxed opacity-90">
                      <strong>Timing correlation warning:</strong> Fewer than 5 deposits have
                      occurred after yours. Modern AI/graph heuristics easily link immediate
                      withdrawals. Consider waiting for more equal-denomination deposits before
                      withdrawing.
                    </p>
                  ) : (
                    <p className="leading-relaxed opacity-90">
                      Your deposit is shielded behind {inspection.subsequentDeposits} newer
                      deposits. Maintain hygiene by withdrawing via Relayer HTTP or Offline Export
                      to a fresh address.
                    </p>
                  )}
                  <p className="text-[10px] opacity-80">
                    Fresh recipient reminder: always withdraw to a brand-new, never-spent address
                    (also hides your secp256k1 EOA public key from future quantum attacks).
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Recipient Address */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <label
            htmlFor="zc-recipient-input"
            className="text-xs font-medium uppercase tracking-wider text-slate-400"
          >
            2. Fresh Recipient Address
          </label>
          <span className="text-[11px] text-slate-500">
            Cryptographically bound inside STARK transcript
          </span>
        </div>

        <input
          id="zc-recipient-input"
          type="text"
          value={recipientInput}
          onChange={(e) => setRecipientInput(e.target.value)}
          placeholder="0x... (use a fresh, never-used Ethereum address)"
          spellCheck={false}
          className="zc-input w-full rounded-xl px-3.5 py-3 font-mono text-xs text-slate-100 placeholder:text-slate-600"
        />

        {recipientInput.trim() && !validRecipient && (
          <p className="text-xs text-rose-300">Enter a valid 20-byte Ethereum address (0x...).</p>
        )}
      </div>

      {/* Step 3: Broadcast Transport Mode (Audit PRIV-WEB-02) */}
      <div className="space-y-3 rounded-xl border border-slate-800 bg-[#0b0e14] p-4 text-xs">
        <div className="flex items-center justify-between">
          <span className="font-medium uppercase tracking-wider text-slate-400">
            3. Broadcast Transport (Wallet-less Recommended)
          </span>
          <span className="font-mono text-[10px] text-emerald-300">
            No wallet required to prove
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <button
            type="button"
            onClick={() => setBroadcastMode('relayer')}
            className={`rounded-lg border p-2.5 text-left transition ${
              broadcastMode === 'relayer'
                ? 'border-emerald-500/55 bg-emerald-500/12 text-emerald-200'
                : 'border-slate-800 bg-[#080a0f] text-slate-300 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold">
              <Radio className="h-3.5 w-3.5 text-emerald-400" />
              <span>Relayer HTTP</span>
            </div>
            <p className="mt-1 text-[10.5px] text-slate-400">
              Wallet-less POST to HTTPS / .onion relayer. Best for 0-ETH recipients.
            </p>
          </button>

          <button
            type="button"
            onClick={() => setBroadcastMode('export')}
            className={`rounded-lg border p-2.5 text-left transition ${
              broadcastMode === 'export'
                ? 'border-cyan-500/55 bg-cyan-500/12 text-cyan-200'
                : 'border-slate-800 bg-[#080a0f] text-slate-300 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold">
              <FileJson className="h-3.5 w-3.5 text-cyan-400" />
              <span>Offline Export</span>
            </div>
            <p className="mt-1 text-[10.5px] text-slate-400">
              Copy/Download raw proof &amp; calldata JSON for Flashbots, Tor, or CLI.
            </p>
          </button>

          <button
            type="button"
            onClick={() => setBroadcastMode('self-relay')}
            className={`rounded-lg border p-2.5 text-left transition ${
              broadcastMode === 'self-relay'
                ? 'border-amber-500/55 bg-amber-950/30 text-amber-200'
                : 'border-slate-800 bg-[#080a0f] text-slate-300 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold">
              <Wallet className="h-3.5 w-3.5 text-amber-400" />
              <span>Self-Relay (Wallet)</span>
            </div>
            <p className="mt-1 text-[10.5px] text-slate-400">
              Broadcast via injected EOA. Lower privacy unless unlinked burner.
            </p>
          </button>
        </div>

        {/* Relayer HTTP Configuration */}
        {broadcastMode === 'relayer' && (
          <div className="space-y-3 border-t border-slate-800/80 pt-3">
            <div className="space-y-1">
              <label className="block text-[11px] text-slate-400" htmlFor="zc-relayer-url">
                Relayer HTTP / .onion Endpoint URL
              </label>
              <input
                id="zc-relayer-url"
                type="text"
                value={relayerUrlInput}
                onChange={(e) => setRelayerUrlInput(e.target.value)}
                placeholder="https://relayer.example.org/v1/withdraw"
                spellCheck={false}
                className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600"
              />
              <p className="text-[10.5px] text-slate-500">
                Sent with `credentials: omit` and `referrerPolicy: no-referrer`. Never touches your
                browser wallet.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="space-y-1 sm:col-span-2">
                <label className="block text-[11px] text-slate-400" htmlFor="zc-relayer-input">
                  Relayer Payout Address (bound in STARK proof)
                </label>
                <input
                  id="zc-relayer-input"
                  type="text"
                  value={relayerInput}
                  onChange={(e) => setRelayerInput(e.target.value)}
                  placeholder="0x... (relayer's fee payout address)"
                  spellCheck={false}
                  className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-[11px] text-slate-400" htmlFor="zc-fee-input">
                  Relayer Fee (ETH)
                </label>
                <input
                  id="zc-fee-input"
                  type="text"
                  value={feeEthInput}
                  onChange={(e) => setFeeEthInput(e.target.value)}
                  placeholder="0"
                  className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100"
                />
              </div>
            </div>

            {/* Standardized Fee Presets to prevent unique fee fingerprinting (Audit PRIV-WEB-02) */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-slate-400">
                Standardized fee tiers (anti-fingerprinting):
              </span>
              <div className="flex flex-wrap gap-1.5">
                {STANDARD_RELAYER_FEE_BPS.map((tier) => (
                  <button
                    key={tier.label}
                    type="button"
                    onClick={() => applyStandardFeeBps(tier.bps)}
                    className="rounded-md border border-slate-700 bg-[#080a0f] px-2.5 py-1 font-mono text-[10.5px] text-slate-200 transition hover:border-emerald-500/50 hover:text-emerald-300"
                  >
                    {tier.label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setFeeEthInput('0')}
                  className="rounded-md border border-slate-800 bg-[#080a0f] px-2.5 py-1 font-mono text-[10.5px] text-slate-400 hover:text-slate-200"
                >
                  0 ETH
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Offline Export Relayer/Fee optional binding */}
        {broadcastMode === 'export' && (
          <div className="space-y-3 border-t border-slate-800/80 pt-3">
            <p className="text-[11px] text-slate-400">
              Generate the STARK proof locally in your browser without connecting a wallet, then
              export the exact ABI-encoded calldata &amp; JSON payload to broadcast via Flashbots
              Protect, Tor CLI (`cast send`), or a separate burner node.
            </p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="space-y-1 sm:col-span-2">
                <label className="block text-[11px] text-slate-400" htmlFor="zc-export-relayer">
                  Optional Relayer Address (blank = 0x00..00)
                </label>
                <input
                  id="zc-export-relayer"
                  type="text"
                  value={relayerInput}
                  onChange={(e) => setRelayerInput(e.target.value)}
                  placeholder="0x0000000000000000000000000000000000000000"
                  spellCheck={false}
                  className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] text-slate-400" htmlFor="zc-export-fee">
                  Fee (ETH)
                </label>
                <input
                  id="zc-export-fee"
                  type="text"
                  value={feeEthInput}
                  onChange={(e) => setFeeEthInput(e.target.value)}
                  placeholder="0"
                  className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100"
                />
              </div>
            </div>
          </div>
        )}

        {/* Self-Relay Blocking Red Confirmation Banner (Audit PRIV-WEB-03) */}
        {broadcastMode === 'self-relay' && (
          <div className="space-y-3 border-t border-slate-800/80 pt-3">
            <div className="space-y-2 rounded-xl border border-rose-500/45 bg-rose-950/35 p-3 text-[11px] text-rose-200">
              <div className="flex items-center gap-2 font-semibold text-rose-100">
                <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
                <span>Self-Relay Privacy Warning (Wallet Linkage Risk)</span>
              </div>
              <ul className="list-disc space-y-1 pl-4 leading-relaxed">
                {selfRelayHazards.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
              <label className="mt-2 flex cursor-pointer items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-950/50 p-2 text-rose-100 select-none">
                <input
                  type="checkbox"
                  checked={selfRelayRiskAccepted}
                  onChange={(e) => setSelfRelayRiskAccepted(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-rose-500 bg-slate-900 accent-rose-500"
                />
                <span>
                  I understand self-relaying exposes my connected wallet address and wallet RPC IP,
                  and I accept the reduced privacy vs. Relayer HTTP / Offline Export.
                </span>
              </label>
            </div>
          </div>
        )}

        {!relayerFeeValid && (
          <p className="text-[11px] text-rose-300">
            Invalid relayer/fee: non-zero fee requires a valid non-zero relayer address and cannot
            exceed pool denomination.
          </p>
        )}

        {netPayoutEth !== null && relayerFeeValid && (
          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#080a0f] px-3 py-2 font-mono text-[11px]">
            <span className="text-slate-400">Recipient Net Payout:</span>
            <span className="font-semibold text-emerald-300">{netPayoutEth} ETH</span>
          </div>
        )}
      </div>

      {/* Expandable STARK Security Profile Selector */}
      <div className="rounded-xl border border-slate-800 bg-[#0b0e14]">
        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="flex w-full items-center justify-between px-4 py-3 text-xs font-medium text-slate-300 hover:text-white"
        >
          <span className="flex items-center gap-2">
            <SlidersHorizontal className="h-3.5 w-3.5 text-emerald-400" />
            <span>STARK Soundness Profile</span>
          </span>
          <span className="flex items-center gap-2 font-mono text-[11px] text-slate-400">
            <span>{selectedProfile.label}</span>
            {showAdvanced ? (
              <ChevronUp className="h-4 w-4" />
            ) : (
              <ChevronDown className="h-4 w-4" />
            )}
          </span>
        </button>

        {showAdvanced && (
          <div className="space-y-3 border-t border-slate-800 px-4 py-4 text-xs">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {(['alpha_default', 'alpha_rate8'] as SecurityProfileId[]).map((id) => {
                const prof = SECURITY_PROFILES[id];
                const active = profileId === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setProfileId(id)}
                    className={`rounded-lg border p-3 text-left transition ${
                      active
                        ? 'border-emerald-500/55 bg-emerald-500/12 text-emerald-200'
                        : 'border-slate-800 bg-[#080a0f] text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between font-mono text-xs font-semibold">
                      <span>{prof.shortLabel}</span>
                      <span className="text-[11px] text-emerald-400">{prof.approxGas}</span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">
                      {prof.description} ({prof.approxProofKb})
                    </p>
                  </button>
                );
              })}
            </div>
            {verifierMismatchWarning && (
              <p className="rounded-lg border border-amber-500/30 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                {verifierMismatchWarning}
              </p>
            )}
          </div>
        )}
      </div>

      {/* Web Worker WASM Prover Console */}
      <div className="rounded-xl border border-slate-800/90 bg-[#07090d] p-3.5 text-xs">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-cyan-400" />
            <span className="font-medium text-slate-200">Web Worker STARK Prover</span>
          </div>
          <span
            className={`rounded px-2 py-0.5 font-mono text-[10px] ${
              wasmStatus?.bundled
                ? 'bg-emerald-500/15 text-emerald-300'
                : 'bg-amber-500/15 text-amber-300'
            }`}
          >
            {wasmStatus?.bundled ? 'WASM READY' : 'WASM NOT BUILT YET'}
          </span>
        </div>

        {progressSteps.length > 0 ? (
          <div className="mt-2.5 space-y-1 border-t border-slate-800/80 pt-2.5 font-mono text-[11px]">
            {progressSteps.map((step, i) => (
              <div key={`${step.stage}-${i}`} className="flex items-start gap-2">
                <span className="text-emerald-400">&gt;</span>
                <span
                  className={
                    step.stage === 'done' ? 'font-semibold text-emerald-300' : 'text-slate-300'
                  }
                >
                  {step.message}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
            {wasmStatus?.bundled
              ? 'Proof generation runs off the main thread in a dedicated Web Worker (27-col KoalaBear/Ext4 AIR + 3-layer perfect ZK: 288 trace rows, 5 overlapping Q chunks, FRI mask M) with zero network calls.'
              : 'Waiting for `prover-wasm/pkg` artifact. Build the Rust WASM crate with `wasm-pack` and re-run `npm run build` in `web/` to enable client-side STARK proof synthesis.'}
          </p>
        )}

        {/* Proof Ready + Raw Proof & Calldata Export Bar (Audit PRIV-WEB-02) */}
        {proofResult && withdrawalPayload && (
          <div className="mt-3 space-y-2.5 rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-emerald-200">
              <span>
                Proof ready: {(proofResult.proofBytesLength / 1024).toFixed(1)} KB (
                {proofResult.proofBytesLength.toLocaleString()} B) ·{' '}
                {proofResult.johnsonSecurityBits}b Johnson / {proofResult.securityBits}b conj.
              </span>
              <span>{proofResult.provingTimeMs} ms</span>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <button
                type="button"
                onClick={() => void handleCopyCalldata()}
                className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b0e14] px-2.5 py-2 font-mono text-[11px] text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
              >
                {copiedCalldata ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    <span className="text-emerald-300">Copied Calldata</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy Calldata</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => void handleCopyPayloadJson()}
                className="flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b0e14] px-2.5 py-2 font-mono text-[11px] text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
              >
                {copiedJson ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    <span className="text-emerald-300">Copied JSON</span>
                  </>
                ) : (
                  <>
                    <FileJson className="h-3.5 w-3.5" />
                    <span>Copy Proof JSON</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={handleDownloadPayloadJson}
                className="flex items-center justify-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-2 font-mono text-[11px] font-medium text-emerald-200 transition hover:bg-emerald-500/25"
              >
                {downloadedJson ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    <span>Saved JSON</span>
                  </>
                ) : (
                  <>
                    <Download className="h-3.5 w-3.5" />
                    <span>Download JSON</span>
                  </>
                )}
              </button>
            </div>
          </div>
        )}
      </div>

      {proveError && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-950/35 p-3 text-xs text-rose-200">
          {proveError}
        </div>
      )}

      {txError && (
        <div className="rounded-xl border border-rose-500/35 bg-rose-950/35 p-3 text-xs text-rose-200">
          {txError}
        </div>
      )}

      {/* Action Buttons */}
      <div className="flex flex-col gap-2 sm:flex-row">
        <button
          type="button"
          onClick={() => void handleGenerateProof()}
          disabled={!canProve}
          className="flex flex-1 items-center justify-center gap-2 rounded-xl border border-cyan-500/45 bg-cyan-500/12 px-4 py-3 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:border-slate-800 disabled:bg-slate-900 disabled:text-slate-500"
        >
          <Cpu className={`h-4 w-4 ${proving ? 'animate-spin' : ''}`} />
          <span>
            {proving
              ? 'Proving in Web Worker...'
              : proofResult
                ? 'Re-generate STARK Proof'
                : 'Generate STARK Proof (Wallet-less)'}
          </span>
        </button>

        {broadcastMode === 'relayer' && (
          <button
            type="button"
            onClick={() => void handleRelayerSubmit()}
            disabled={
              !canProve ||
              !relayerUrlInput.trim() ||
              txStage === 'relaying' ||
              txStage === 'confirming'
            }
            className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
          >
            <Radio className="h-4 w-4" />
            <span>
              {txStage === 'relaying' && 'Submitting to Relayer...'}
              {txStage === 'confirming' && 'Waiting for L1 Confirmation...'}
              {(txStage === 'idle' || txStage === 'confirmed') &&
                (proofResult ? 'Submit via Relayer HTTP' : 'Prove & Submit via Relayer')}
            </span>
          </button>
        )}

        {broadcastMode === 'export' && (
          <button
            type="button"
            onClick={handleDownloadPayloadJson}
            disabled={!withdrawalPayload}
            className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-cyan-400 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
          >
            <Download className="h-4 w-4" />
            <span>
              {withdrawalPayload
                ? 'Download Raw Proof & Calldata JSON'
                : 'Generate Proof First to Export'}
            </span>
          </button>
        )}

        {broadcastMode === 'self-relay' && (
          <button
            type="button"
            onClick={() => void handleSelfRelayWithdraw()}
            disabled={
              !canProve ||
              (Boolean(wallet.address) && !selfRelayRiskAccepted) ||
              txStage === 'signing' ||
              txStage === 'confirming'
            }
            className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-amber-500 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-amber-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
          >
            {txStage === 'signing' && 'Confirm Withdrawal in Wallet...'}
            {txStage === 'confirming' && 'Verifying STARK Proof On-Chain...'}
            {(txStage === 'idle' || txStage === 'confirmed') && (
              <span>
                {!wallet.address
                  ? 'Connect Burner Wallet to Self-Relay'
                  : wallet.chainMismatch
                    ? `Switch Wallet to ${deployment.shortName}`
                    : proofResult
                      ? 'Self-Relay StarkPool.withdraw()'
                      : 'Prove & Self-Relay'}
              </span>
            )}
          </button>
        )}
      </div>

      {/* Withdrawal Receipt (Audit PRIV-WEB-06: Explorer link gated by privacy warning) */}
      {txStage === 'confirmed' && (txHash || relayerStatusNote) && (
        <div className="space-y-2 rounded-xl border border-emerald-500/40 bg-emerald-950/25 p-4 text-xs">
          <div className="flex items-center gap-2 font-semibold text-emerald-300">
            <CheckCircle2 className="h-4 w-4" />
            <span>
              {txHash
                ? 'STARK Proof Verified & ETH Withdrawn'
                : 'Withdrawal Accepted by Relayer'}
            </span>
          </div>
          {relayerStatusNote && <p className="text-[11px] text-slate-300">{relayerStatusNote}</p>}
          {txHash && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-300">
                <span className="text-slate-500">Tx Hash:</span>
                <div className="flex items-center gap-2">
                  {deployment.explorerUrl &&
                  (deployment.enableExplorerLinks || revealExplorerLink) ? (
                    <a
                      href={`${deployment.explorerUrl}/tx/${txHash}`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-cyan-300 hover:underline"
                    >
                      <span>
                        {txHash.slice(0, 12)}...{txHash.slice(-8)}
                      </span>
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  ) : (
                    <span>
                      {txHash.slice(0, 12)}...{txHash.slice(-8)}
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(txHash).then(() => {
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

              {deployment.explorerUrl && !deployment.enableExplorerLinks && !revealExplorerLink && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-amber-950/20 px-2.5 py-1.5 text-[10.5px] text-amber-200/90">
                  <span>
                    External explorer link hidden to prevent IP/cookie correlation with your deposit
                    transaction.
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
            </>
          )}
        </div>
      )}
    </div>
  );
}
