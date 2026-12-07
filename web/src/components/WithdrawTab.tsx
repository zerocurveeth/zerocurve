import { useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  Check,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Upload,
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

function progressPercentForStage(
  steps: ProveProgressEvent[],
  proving: boolean,
  hasProof: boolean,
): number {
  if (hasProof) return 100;
  if (!proving && steps.length === 0) return 0;
  const last = steps[steps.length - 1]?.stage;
  if (last === 'done') return 100;
  if (last === 'proving') return 72;
  if (last === 'wasm-init') return 44;
  if (last === 'merkle') return 22;
  return 12;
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

  // Auto-align security profile when live on-chain verifier parameters are detected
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
      setTxError('Mainnet withdrawals are locked in this pre-audit alpha build.');
      return;
    }
    if (!poolState.poolAddress || !validRecipient || parsedFeeWei === null || !resolvedRelayer) {
      return;
    }
    const cleanUrl = relayerUrlInput.trim();
    if (!cleanUrl) {
      await handleGenerateProof();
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
      setTxError(msg.length > 240 ? `${msg.slice(0, 240)}…` : msg);
    }
  };

  // Audit PRIV-WEB-03: Explicit Self-Relay via injected wallet (requires explicit confirmation)
  const handleSelfRelayWithdraw = async () => {
    if (deployment.alphaLocked) {
      setTxError('Mainnet withdrawals are locked in this pre-audit alpha build.');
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
      setTxError('Confirm the self-relay warning inside Relayer / Advanced first.');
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
      setTxError(msg.length > 240 ? `${msg.slice(0, 240)}…` : msg);
    }
  };

  const handleCopyCalldata = async () => {
    if (!withdrawalPayload) return;
    try {
      await navigator.clipboard.writeText(withdrawalPayload.calldata);
      setCopiedCalldata(true);
      setTimeout(() => setCopiedCalldata(false), 2500);
    } catch {
      setTxError('Clipboard blocked. Use Download JSON instead.');
    }
  };

  const handleCopyPayloadJson = async () => {
    if (!withdrawalPayload) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(withdrawalPayload, null, 2));
      setCopiedJson(true);
      setTimeout(() => setCopiedJson(false), 2500);
    } catch {
      setTxError('Clipboard blocked. Use Download JSON instead.');
    }
  };

  const handleDownloadPayloadJson = () => {
    if (!withdrawalPayload) return;
    downloadWithdrawalPayloadJson(withdrawalPayload);
    setDownloadedJson(true);
  };

  const handlePrimaryAction = async () => {
    if (broadcastMode === 'relayer') {
      await handleRelayerSubmit();
      return;
    }
    if (broadcastMode === 'export') {
      if (withdrawalPayload) {
        handleDownloadPayloadJson();
      } else {
        await handleGenerateProof();
      }
      return;
    }
    await handleSelfRelayWithdraw();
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
      return `On-chain verifier expects ${v.logBlowup}/${v.friNumRounds}/${v.friNumQueries}/${v.friPowBits}. Switch profile to match.`;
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
        'CRITICAL: This wallet deposited in this session — self-relaying links deposit and withdrawal.',
      );
    }
    if (validRecipient && lowerWallet === validRecipient.toLowerCase()) {
      warnings.push('Broadcaster wallet matches recipient address.');
    }
    if (wallet.balanceWei !== null && wallet.balanceWei > 0n) {
      warnings.push('Broadcaster holds prior ETH/history; its funding source and RPC IP are exposed.');
    }
    if (warnings.length === 0) {
      warnings.push('Self-relay exposes your broadcaster EOA and wallet RPC IP. Prefer Relayer HTTP or Raw Export.');
    }
    return warnings;
  }, [wallet.address, wallet.sessionDepositorAddresses, wallet.balanceWei, validRecipient]);

  const latestProgress = progressSteps[progressSteps.length - 1] ?? null;
  const progressPct = progressPercentForStage(progressSteps, proving, Boolean(proofResult));

  const primaryDisabled =
    !canProve ||
    txStage === 'relaying' ||
    txStage === 'signing' ||
    txStage === 'confirming' ||
    (broadcastMode === 'self-relay' && Boolean(wallet.address) && !selfRelayRiskAccepted);

  const primaryLabel = (() => {
    if (proving) return 'Proving in Worker…';
    if (txStage === 'relaying') return 'Submitting to Relayer…';
    if (txStage === 'signing') return 'Confirm in Wallet…';
    if (txStage === 'confirming') return 'Confirming on L1…';

    if (broadcastMode === 'relayer') {
      if (relayerUrlInput.trim()) {
        return proofResult ? 'Submit via Relayer' : 'Withdraw';
      }
      return proofResult ? 'Re-generate Proof' : 'Generate STARK Proof';
    }
    if (broadcastMode === 'export') {
      return withdrawalPayload ? 'Download Proof JSON' : 'Generate Proof & Export';
    }
    if (!wallet.address) return 'Connect Burner Wallet';
    if (wallet.chainMismatch) return `Switch to ${deployment.shortName}`;
    return proofResult ? 'Withdraw (Self-Relay)' : 'Prove & Self-Relay';
  })();

  return (
    <div className="space-y-4">
      {deployment.alphaLocked && (
        <div className="rounded-[3px] border border-[#993942]/50 bg-[#170c0e] px-3 py-2 text-[11px] text-[#e06c75]">
          Mainnet withdrawals are locked in this pre-audit build. Use Sepolia or local Anvil.
        </div>
      )}

      {/* Note Input */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between font-mono text-[11px]">
          <label htmlFor="zc-note-input" className="uppercase tracking-wider text-[#8b96a3]">
            Note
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
              className="inline-flex items-center gap-1 text-[#8b96a3] transition hover:text-[#34d399]"
            >
              <Upload className="h-3 w-3" />
              <span>.enc.json</span>
            </button>
            <button
              type="button"
              onClick={() => setShowNoteText((v) => !v)}
              className="inline-flex items-center gap-1 text-[#64707c] transition hover:text-[#d1d8e0]"
            >
              {showNoteText ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
              <span>{showNoteText ? 'Mask' : 'Show'}</span>
            </button>
          </div>
        </div>

        <input
          id="zc-note-input"
          type={showNoteText ? 'text' : 'password'}
          value={noteInput}
          onChange={(e) => setNoteInput(e.target.value)}
          placeholder="zerocurve-eth-0.1-0x…-0x…"
          autoComplete="off"
          spellCheck={false}
          className="zc-input h-10 w-full rounded-[3px] px-3 font-mono text-xs text-[#e6ebf0] placeholder:text-[#4e5862]"
        />

        {/* Encrypted Backup Unlock (Audit PRIV-WEB-05) */}
        {pendingEncryptedRaw && (
          <div className="space-y-2 rounded-[3px] border border-[#1e242a] bg-[#0b0e10] p-2.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[#34d399]">
              Unlock Encrypted Backup (AES-256-GCM)
            </div>
            <div className="flex gap-1.5">
              <input
                type="password"
                value={importPassphrase}
                onChange={(e) => setImportPassphrase(e.target.value)}
                placeholder="Backup passphrase"
                className="zc-input h-8 flex-1 rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0]"
              />
              <button
                type="button"
                onClick={() => void handleDecryptImportedBackup()}
                disabled={isDecrypting || !importPassphrase}
                className="h-8 rounded-[2px] bg-[#10b981] px-3 font-mono text-[11px] font-semibold text-[#06100c] hover:bg-[#34d399] disabled:opacity-45"
              >
                {isDecrypting ? '…' : 'Unlock'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setPendingEncryptedRaw(null);
                  setImportPassphrase('');
                  setImportError(null);
                }}
                className="h-8 rounded-[2px] border border-[#1e242a] px-2.5 font-mono text-[11px] text-[#8b96a3] hover:text-[#e6ebf0]"
              >
                ×
              </button>
            </div>
            {importError && <p className="font-mono text-[11px] text-[#e06c75]">{importError}</p>}
          </div>
        )}

        {parsedResult.error && (
          <p className="font-mono text-[11px] text-[#e06c75]">{parsedResult.error}</p>
        )}

        {/* Compact Note Status & Inline Privacy Hygiene (only when a note is loaded — 0 RPC!) */}
        {inspection && (
          <div className="space-y-1.5 pt-1 font-mono text-[11px]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={
                  inspection.isSpent === true
                    ? 'text-[#e06c75]'
                    : inspection.leafIndex !== null
                      ? 'text-[#34d399]'
                      : 'text-[#c99b4f]'
                }
              >
                {inspection.isSpent === true
                  ? `Spent · ${inspection.note.denomination} ETH`
                  : inspection.leafIndex !== null
                    ? `Unspent · ${inspection.note.denomination} ETH · Leaf #${inspection.leafIndex}`
                    : poolState.status === 'ready'
                      ? `Not found in ${inspection.note.denomination} ETH pool`
                      : poolState.status === 'local-rpc-paused'
                        ? 'Parsed locally · click Sync for local Anvil'
                        : 'Parsed locally · pool not deployed'}
              </span>

              {inspection.isSpent !== null && (
                <span className="text-[10px] text-[#5c6670]">local log check · 0 RPC</span>
              )}
            </div>

            {inspection.leafIndex !== null && inspection.isSpent !== true && (
              <p
                className={`text-[11px] leading-snug ${
                  (inspection.subsequentDeposits ?? 0) < 5 ? 'text-[#c99b4f]' : 'text-[#64707c]'
                }`}
              >
                {inspection.subsequentDeposits ?? 0} subsequent deposit
                {inspection.subsequentDeposits === 1 ? '' : 's'} since #{inspection.leafIndex}
                {(inspection.subsequentDeposits ?? 0) < 5
                  ? ' — wait ≥5 deposits and withdraw to a fresh address.'
                  : ' · withdraw to a fresh address via relayer or offline export.'}
              </p>
            )}
          </div>
        )}
      </div>

      {/* Recipient Address */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between font-mono text-[11px]">
          <label htmlFor="zc-recipient-input" className="uppercase tracking-wider text-[#8b96a3]">
            Recipient Address
          </label>
          <span className="text-[#5c6670]">Fresh EOA</span>
        </div>

        <input
          id="zc-recipient-input"
          type="text"
          value={recipientInput}
          onChange={(e) => setRecipientInput(e.target.value)}
          placeholder="0x…"
          spellCheck={false}
          className="zc-input h-10 w-full rounded-[3px] px-3 font-mono text-xs text-[#e6ebf0] placeholder:text-[#4e5862]"
        />

        {recipientInput.trim() && !validRecipient && (
          <p className="font-mono text-[11px] text-[#e06c75]">Invalid Ethereum address.</p>
        )}
      </div>

      {/* Collapsible Relayer / Advanced */}
      <details className="group rounded-[3px] border border-[#1e242a] bg-[#0b0e10]">
        <summary className="flex cursor-pointer list-none items-center justify-between px-3 py-2.5 font-mono text-[11px] text-[#8b96a3] select-none hover:text-[#e6ebf0]">
          <span className="inline-flex items-center gap-1.5">
            <ChevronRight className="h-3.5 w-3.5 text-[#5c6670] transition-transform group-open:rotate-90" />
            <span>Relayer / Advanced</span>
          </span>
          <span className="text-[10px] text-[#5c6670]">
            {broadcastMode === 'relayer'
              ? relayerUrlInput.trim()
                ? 'Relayer'
                : 'Wallet-less'
              : broadcastMode === 'export'
                ? 'Raw JSON'
                : 'Self-Relay'}{' '}
            · {selectedProfile.logBlowup}/{selectedProfile.friRounds}/{selectedProfile.friQueries}/
            {selectedProfile.friPowBits}
          </span>
        </summary>

        <div className="space-y-3.5 border-t border-[#1e242a] px-3 py-3 text-xs">
          {/* Broadcast Transport Mode (Audit PRIV-WEB-02 & PRIV-WEB-03) */}
          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[#64707c]">
              Broadcast Transport
            </div>
            <div className="grid grid-cols-3 gap-1.5 font-mono text-[11px]">
              {(
                [
                  { id: 'relayer', label: 'Relayer HTTP' },
                  { id: 'export', label: 'Raw Export' },
                  { id: 'self-relay', label: 'Self-Relay' },
                ] as const
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setBroadcastMode(m.id)}
                  className={`h-8 rounded-[2px] border px-2 transition ${
                    broadcastMode === m.id
                      ? 'border-[#10b981] bg-[#10b981]/10 text-[#34d399]'
                      : 'border-[#1e242a] bg-[#090b0c] text-[#8b96a3] hover:border-[#2c353e] hover:text-[#e6ebf0]'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>

          {/* Relayer URL & Fee (Relayer HTTP / Raw Export) */}
          {broadcastMode === 'relayer' && (
            <div className="space-y-2.5">
              <div className="space-y-1">
                <label
                  htmlFor="zc-relayer-url"
                  className="block font-mono text-[10px] uppercase tracking-wider text-[#64707c]"
                >
                  Relayer URL (HTTPS / .onion · no cookies)
                </label>
                <input
                  id="zc-relayer-url"
                  type="text"
                  value={relayerUrlInput}
                  onChange={(e) => setRelayerUrlInput(e.target.value)}
                  placeholder="https://relayer.example.org/v1/withdraw"
                  spellCheck={false}
                  className="zc-input h-8 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0] placeholder:text-[#4e5862]"
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2 space-y-1">
                  <label
                    htmlFor="zc-relayer-input"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[#64707c]"
                  >
                    Relayer Address
                  </label>
                  <input
                    id="zc-relayer-input"
                    type="text"
                    value={relayerInput}
                    onChange={(e) => setRelayerInput(e.target.value)}
                    placeholder="0x0000…0000"
                    spellCheck={false}
                    className="zc-input h-8 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0] placeholder:text-[#4e5862]"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="zc-fee-input"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[#64707c]"
                  >
                    Fee (ETH)
                  </label>
                  <input
                    id="zc-fee-input"
                    type="text"
                    value={feeEthInput}
                    onChange={(e) => setFeeEthInput(e.target.value)}
                    placeholder="0"
                    className="zc-input h-8 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0]"
                  />
                </div>
              </div>

              {/* Standardized Fee Tiers (Audit PRIV-WEB-02) */}
              <div className="flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px]">
                <span className="text-[#5c6670]">Fee tier:</span>
                <div className="flex gap-1">
                  {STANDARD_RELAYER_FEE_BPS.map((tier) => (
                    <button
                      key={tier.label}
                      type="button"
                      onClick={() => applyStandardFeeBps(tier.bps)}
                      className="rounded-[2px] border border-[#1e242a] bg-[#090b0c] px-2 py-0.5 text-[#8b96a3] transition hover:border-[#2c353e] hover:text-[#34d399]"
                    >
                      {tier.label}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => setFeeEthInput('0')}
                    className="rounded-[2px] border border-[#1e242a] bg-[#090b0c] px-2 py-0.5 text-[#64707c] hover:text-[#d1d8e0]"
                  >
                    0
                  </button>
                </div>
              </div>
            </div>
          )}

          {broadcastMode === 'export' && (
            <div className="space-y-2">
              <p className="text-[11px] leading-relaxed text-[#8b96a3]">
                Proves wallet-lessly in a Web Worker and exports raw ABI calldata + JSON for
                Flashbots Protect, Tor CLI, or a separate broadcaster.
              </p>
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2 space-y-1">
                  <label
                    htmlFor="zc-export-relayer"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[#64707c]"
                  >
                    Optional Relayer
                  </label>
                  <input
                    id="zc-export-relayer"
                    type="text"
                    value={relayerInput}
                    onChange={(e) => setRelayerInput(e.target.value)}
                    placeholder="0x0000…0000"
                    spellCheck={false}
                    className="zc-input h-8 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0] placeholder:text-[#4e5862]"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="zc-export-fee"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[#64707c]"
                  >
                    Fee (ETH)
                  </label>
                  <input
                    id="zc-export-fee"
                    type="text"
                    value={feeEthInput}
                    onChange={(e) => setFeeEthInput(e.target.value)}
                    placeholder="0"
                    className="zc-input h-8 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6ebf0]"
                  />
                </div>
              </div>
            </div>
          )}

          {broadcastMode === 'self-relay' && (
            <div className="space-y-2 rounded-[2px] border border-[#993942]/50 bg-[#170c0e] p-2.5 text-[11px] text-[#e06c75]">
              <div className="font-mono text-[10px] uppercase tracking-wider">
                Self-Relay Privacy Warning
              </div>
              <ul className="list-disc space-y-1 pl-4 leading-snug text-[#d68c93]">
                {selfRelayHazards.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
              <label className="flex cursor-pointer items-start gap-2 pt-1 text-[#e6ebf0] select-none">
                <input
                  type="checkbox"
                  checked={selfRelayRiskAccepted}
                  onChange={(e) => setSelfRelayRiskAccepted(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 rounded-[2px] accent-[#e06c75]"
                />
                <span>I accept the wallet/IP linkage risk of self-relaying.</span>
              </label>
            </div>
          )}

          {!relayerFeeValid && (
            <p className="font-mono text-[11px] text-[#e06c75]">
              Non-zero fee requires a valid relayer address and cannot exceed denomination.
            </p>
          )}

          {netPayoutEth !== null && relayerFeeValid && (
            <div className="flex items-center justify-between font-mono text-[11px] text-[#8b96a3]">
              <span>Net recipient payout</span>
              <span className="text-[#e6ebf0]">{netPayoutEth} ETH</span>
            </div>
          )}

          {/* STARK Security Profile */}
          <div className="space-y-1.5 border-t border-[#1e242a] pt-3">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[#64707c]">
              STARK Soundness Profile
            </div>
            <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px]">
              {(['alpha_default', 'alpha_rate8'] as SecurityProfileId[]).map((id) => {
                const prof = SECURITY_PROFILES[id];
                const active = profileId === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setProfileId(id)}
                    className={`rounded-[2px] border px-2.5 py-2 text-left transition ${
                      active
                        ? 'border-[#10b981] bg-[#10b981]/10 text-[#34d399]'
                        : 'border-[#1e242a] bg-[#090b0c] text-[#8b96a3] hover:border-[#2c353e]'
                    }`}
                  >
                    <div className="font-medium">
                      {prof.logBlowup}/{prof.friRounds}/{prof.friQueries}/{prof.friPowBits}
                    </div>
                    <div className="mt-0.5 text-[10px] text-[#64707c]">
                      {prof.approxProofKb} · {prof.approxGas}
                    </div>
                  </button>
                );
              })}
            </div>
            {verifierMismatchWarning && (
              <p className="font-mono text-[10px] text-[#c99b4f]">{verifierMismatchWarning}</p>
            )}
          </div>

          {/* Raw Proof / Calldata JSON Export (also surfaced in progress area when ready) */}
          {proofResult && withdrawalPayload && (
            <div className="space-y-1.5 border-t border-[#1e242a] pt-3">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#64707c]">
                Raw Proof &amp; Calldata Export
              </div>
              <div className="grid grid-cols-3 gap-1.5 font-mono text-[10px]">
                <button
                  type="button"
                  onClick={() => void handleCopyCalldata()}
                  className="flex h-8 items-center justify-center gap-1 rounded-[2px] border border-[#1e242a] bg-[#090b0c] text-[#d1d8e0] hover:border-[#2c353e]"
                >
                  {copiedCalldata ? <Check className="h-3 w-3 text-[#34d399]" /> : <Copy className="h-3 w-3" />}
                  <span>Calldata</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleCopyPayloadJson()}
                  className="flex h-8 items-center justify-center gap-1 rounded-[2px] border border-[#1e242a] bg-[#090b0c] text-[#d1d8e0] hover:border-[#2c353e]"
                >
                  {copiedJson ? <Check className="h-3 w-3 text-[#34d399]" /> : <Copy className="h-3 w-3" />}
                  <span>Copy JSON</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadPayloadJson}
                  className="flex h-8 items-center justify-center gap-1 rounded-[2px] border border-[#10b981]/50 bg-[#10b981]/10 text-[#34d399] hover:bg-[#10b981]/20"
                >
                  {downloadedJson ? <Check className="h-3 w-3" /> : <Download className="h-3 w-3" />}
                  <span>Save JSON</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </details>

      {/* Web Worker Proving Progress Bar */}
      {(proving || proofResult || !wasmStatus?.bundled) && (
        <div className="space-y-2 rounded-[3px] border border-[#1e242a] bg-[#0b0e10] p-3 font-mono text-[11px]">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[#8b96a3]">
              {proving
                ? latestProgress?.message ?? 'Running STARK prover in Web Worker…'
                : proofResult
                  ? `Proof ready · ${(proofResult.proofBytesLength / 1024).toFixed(1)} KB · ${proofResult.provingTimeMs} ms`
                  : 'WASM prover artifact pending (prover-wasm/pkg)'}
            </span>
            {(proving || proofResult) && (
              <span className="shrink-0 text-[#34d399]">{progressPct}%</span>
            )}
          </div>

          {(proving || proofResult) && (
            <div className="h-1 w-full overflow-hidden rounded-[1px] bg-[#1a2026]">
              <div
                className="h-full bg-[#10b981] transition-all duration-300"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          )}

          {proofResult && withdrawalPayload && (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[10px]">
              <span className="text-[#64707c]">
                {proofResult.johnsonSecurityBits}b Johnson / {proofResult.securityBits}b conj.
                {proofResult.locallyVerified ? ' · verified locally' : ''}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopyCalldata()}
                  className="text-[#8b96a3] underline decoration-[#2a323b] underline-offset-2 hover:text-[#34d399]"
                >
                  {copiedCalldata ? 'Copied calldata' : 'Copy calldata'}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadPayloadJson}
                  className="text-[#34d399] underline decoration-[#10b981]/40 underline-offset-2 hover:text-[#6ee7b7]"
                >
                  {downloadedJson ? 'Saved JSON' : 'Download JSON'}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {proveError && (
        <div className="rounded-[3px] border border-[#993942]/50 bg-[#170c0e] px-3 py-2 font-mono text-[11px] text-[#e06c75]">
          {proveError}
        </div>
      )}

      {txError && (
        <div className="rounded-[3px] border border-[#993942]/50 bg-[#170c0e] px-3 py-2 font-mono text-[11px] text-[#e06c75]">
          {txError}
        </div>
      )}

      {/* Primary Withdraw Button */}
      <button
        type="button"
        onClick={() => void handlePrimaryAction()}
        disabled={primaryDisabled}
        className="h-11 w-full rounded-[3px] bg-[#10b981] font-mono text-xs font-semibold uppercase tracking-wider text-[#06100c] transition hover:bg-[#34d399] disabled:cursor-not-allowed disabled:bg-[#1a2026] disabled:text-[#5c6670]"
      >
        {primaryLabel}
      </button>

      {/* Withdrawal Receipt (Audit PRIV-WEB-06: Explorer link gated) */}
      {txStage === 'confirmed' && (txHash || relayerStatusNote) && (
        <div className="space-y-1.5 rounded-[3px] border border-[#10b981]/40 bg-[#0b1310] p-3 font-mono text-[11px]">
          <div className="text-[#34d399]">
            {txHash ? 'Withdrawal Confirmed On-Chain' : 'Withdrawal Accepted by Relayer'}
          </div>
          {relayerStatusNote && <p className="text-[#8b96a3]">{relayerStatusNote}</p>}
          {txHash && (
            <>
              <div className="flex items-center justify-between gap-2 text-[#8b96a3]">
                <span>Tx:</span>
                <div className="flex items-center gap-2">
                  {deployment.explorerUrl &&
                  (deployment.enableExplorerLinks || revealExplorerLink) ? (
                    <a
                      href={`${deployment.explorerUrl}/tx/${txHash}`}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-flex items-center gap-1 text-[#34d399] hover:underline"
                    >
                      <span>
                        {txHash.slice(0, 10)}…{txHash.slice(-8)}
                      </span>
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  ) : (
                    <span className="text-[#d1d8e0]">
                      {txHash.slice(0, 10)}…{txHash.slice(-8)}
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
            </>
          )}
        </div>
      )}
    </div>
  );
}
