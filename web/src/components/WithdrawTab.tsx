import { useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  Check,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  RefreshCw,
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
import {
  classifyRpcPrivacy,
  isLocalRpcUrl,
  type NetworkDeployment,
} from '../config/deployments';
import {
  decryptNoteBackup,
  deriveNoteNullifierHash,
  parseZeroCurveNote,
  type ParsedZeroCurveNote,
} from '../crypto/note';
import {
  buildWithdrawalPayload,
  computeSafeWithdrawGasLimit,
  downloadWithdrawalPayloadJson,
  fetchRelayerJobStatus,
  fetchRelayerStatus,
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
  onOpenSettings?: () => void;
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

const DEFAULT_SEPOLIA_RELAYER_URL = 'https://relay-sepolia.zerocurve.org';

function resolveDefaultRelayerUrl(deployment: NetworkDeployment): string {
  const configured = deployment.relayerUrl.trim();
  if (configured) return configured;
  return deployment.chainId === 11155111 ? DEFAULT_SEPOLIA_RELAYER_URL : '';
}

export function WithdrawTab({
  deployment,
  denomination,
  onSelectDenomination,
  allPoolsState,
  wallet,
  wasmStatus,
  onOpenSettings,
}: WithdrawTabProps) {
  const defaultRelayerUrl = resolveDefaultRelayerUrl(deployment);
  const [noteInput, setNoteInput] = useState('');
  const [showNoteText, setShowNoteText] = useState(false);

  // Encrypted backup import state (Audit PRIV-WEB-05)
  const [pendingEncryptedRaw, setPendingEncryptedRaw] = useState<string | null>(null);
  const [importPassphrase, setImportPassphrase] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [isDecrypting, setIsDecrypting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [recipientInput, setRecipientInput] = useState('');
  const [broadcastMode, setBroadcastMode] = useState<BroadcastMode>(() =>
    defaultRelayerUrl ? 'relayer' : 'self-relay',
  );
  const [relayerUrlInput, setRelayerUrlInput] = useState(() => defaultRelayerUrl);
  const [relayerInput, setRelayerInput] = useState('');
  const [feeEthInput, setFeeEthInput] = useState('0');
  const [fetchingQuote, setFetchingQuote] = useState(false);
  const [relayerQuoteNote, setRelayerQuoteNote] = useState<string | null>(null);
  const [relayerQuoteError, setRelayerQuoteError] = useState<string | null>(null);
  const [profileId, setProfileId] = useState<SecurityProfileId>(
    deployment.defaultSecurityProfile,
  );
  const pollCancelRef = useRef(0);

  // Self-relay privacy acknowledgment (Audit PRIV-WEB-03)
  const [selfRelayRiskAccepted, setSelfRelayRiskAccepted] = useState(false);
  // Self-relay smart-contract recipient guard (Audit OPUSV2-01)
  const [selfRelayContractRecipient, setSelfRelayContractRecipient] = useState<Address | null>(null);
  const [selfRelayContractRiskAccepted, setSelfRelayContractRiskAccepted] = useState(false);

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
    'idle' | 'relaying' | 'signing' | 'confirming' | 'submitted' | 'confirmed'
  >('idle');
  const [txHash, setTxHash] = useState<Hex | null>(null);
  const [relayerStatusNote, setRelayerStatusNote] = useState<string | null>(null);
  const [txError, setTxError] = useState<string | null>(null);
  const [revealExplorerLink, setRevealExplorerLink] = useState(false);
  const [txHashCopied, setTxHashCopied] = useState(false);
  const [verifyingOnChain, setVerifyingOnChain] = useState(false);
  const [onChainVerified, setOnChainVerified] = useState(false);
  const [onChainCredited, setOnChainCredited] = useState(false);
  const [submittedNullifier, setSubmittedNullifier] = useState<string | null>(null);
  // Audit OPUS-05: Cross-source latest Merkle root reported by relayer /status
  const [relayerLatestRoot, setRelayerLatestRoot] = useState<{
    poolAddress: string;
    root: Hex;
  } | null>(null);

  useEffect(() => {
    const nextDefault = resolveDefaultRelayerUrl(deployment);
    setRelayerUrlInput(nextDefault);
    setRelayerInput('');
    setFeeEthInput('0');
    setRelayerQuoteNote(null);
    setRelayerQuoteError(null);
    setRelayerLatestRoot(null);
    setBroadcastMode(nextDefault ? 'relayer' : 'self-relay');
  }, [deployment.chainId, deployment.relayerUrl]);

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

  const lastAppliedNoteRef = useRef<string | null>(null);
  useEffect(() => {
    const raw = parsedResult.note?.raw ?? null;
    if (!raw) {
      lastAppliedNoteRef.current = null;
      return;
    }
    if (raw === lastAppliedNoteRef.current) return;
    lastAppliedNoteRef.current = raw;
    if (parsedResult.note && parsedResult.note.denomination !== denomination) {
      onSelectDenomination(parsedResult.note.denomination);
    }
  }, [parsedResult.note, denomination, onSelectDenomination]);

  // Auto-align security profile when live on-chain verifier parameters are detected (Audit B-05 / R2-07 / UI-04)
  useEffect(() => {
    if (!poolState.verifierInfo) return;
    const v = poolState.verifierInfo;
    if (
      v.logBlowup === 5 &&
      v.friNumRounds === 7 &&
      v.friNumQueries === 33 &&
      v.friPowBits === 20
    ) {
      setProfileId('alpha_default');
    } else if (
      v.logBlowup === 3 &&
      v.friNumRounds === 8 &&
      v.friNumQueries === 54 &&
      v.friPowBits === 20
    ) {
      setProfileId('alpha_rate8');
    }
  }, [poolState.verifierInfo]);

  useEffect(() => {
    return () => {
      pollCancelRef.current += 1;
    };
  }, []);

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
    setOnChainVerified(false);
    setOnChainCredited(false);
    setSubmittedNullifier(null);
  }, [inspection?.nullifierHash, poolState.poolAddress]);

  useEffect(() => {
    setSelfRelayContractRecipient(null);
    setSelfRelayContractRiskAccepted(false);
  }, [recipientInput, broadcastMode, deployment.chainId]);

  const relayerRootMismatch = useMemo(() => {
    if (!relayerLatestRoot || !poolState.poolAddress || !poolState.lastRoot) return null;
    if (relayerLatestRoot.poolAddress.toLowerCase() !== poolState.poolAddress.toLowerCase()) {
      return null;
    }
    if (relayerLatestRoot.root.toLowerCase() === poolState.lastRoot.toLowerCase()) {
      return null;
    }
    return {
      relayerRoot: relayerLatestRoot.root,
      rpcRoot: poolState.lastRoot,
    };
  }, [relayerLatestRoot, poolState.poolAddress, poolState.lastRoot]);

  const rpcPrivacyTier = useMemo(
    () => classifyRpcPrivacy(deployment.defaultRpcUrl),
    [deployment.defaultRpcUrl],
  );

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

  // Direct wallet withdrawal (self-relay) ALWAYS binds relayer = 0x0 and fee = 0
  const effectiveRelayer: Address | null =
    broadcastMode === 'self-relay' ? ZERO_ADDRESS : resolvedRelayer;
  const effectiveFeeWei: bigint | null =
    broadcastMode === 'self-relay' ? 0n : parsedFeeWei;

  const relayerUrlActive = broadcastMode === 'relayer' && Boolean(relayerUrlInput.trim());

  const relayerFeeValid =
    effectiveFeeWei !== null &&
    effectiveRelayer !== null &&
    (effectiveFeeWei === 0n || effectiveRelayer !== ZERO_ADDRESS);

  const relayerNeedsBinding = relayerUrlActive && effectiveRelayer === ZERO_ADDRESS;

  const selectedProfile = SECURITY_PROFILES[profileId];

  const matchingOnChainProfileId: SecurityProfileId | null = useMemo(() => {
    const v = poolState.verifierInfo;
    if (!v) return null;
    if (
      v.logBlowup === 5 &&
      v.friNumRounds === 7 &&
      v.friNumQueries === 33 &&
      v.friPowBits === 20
    ) {
      return 'alpha_default';
    }
    if (
      v.logBlowup === 3 &&
      v.friNumRounds === 8 &&
      v.friNumQueries === 54 &&
      v.friPowBits === 20
    ) {
      return 'alpha_rate8';
    }
    return null;
  }, [poolState.verifierInfo]);

  const verifierMismatchWarning = useMemo(() => {
    if (!poolState.verifierInfo) return null;
    const v = poolState.verifierInfo;
    if (
      v.logBlowup !== selectedProfile.logBlowup ||
      v.friNumRounds !== selectedProfile.friRounds ||
      v.friNumQueries !== selectedProfile.friQueries ||
      v.friPowBits !== selectedProfile.friPowBits ||
      v.expectedProofLen !== selectedProfile.exactProofBytes
    ) {
      return `On-chain verifier expects ${v.logBlowup}/${v.friNumRounds}/${v.friNumQueries}/${v.friPowBits} (${v.expectedProofLen.toLocaleString()} B). Switch profile to match.`;
    }
    return null;
  }, [poolState.verifierInfo, selectedProfile]);

  // Clear stale proof if public inputs bound into the STARK transcript change
  useEffect(() => {
    setProofResult(null);
    setCopiedCalldata(false);
    setCopiedJson(false);
    setDownloadedJson(false);
  }, [recipientInput, effectiveRelayer, effectiveFeeWei, profileId]);

  const canProve =
    Boolean(inspection) &&
    inspection?.leafIndex !== null &&
    inspection?.isSpent === false &&
    Boolean(inspection?.nullifierHash) &&
    Boolean(poolState.poolAddress) &&
    poolState.status === 'ready' &&
    Boolean(validRecipient) &&
    relayerFeeValid &&
    !relayerNeedsBinding &&
    !verifierMismatchWarning &&
    !deployment.alphaLocked &&
    !proving;

  const withdrawalPayload = useMemo<WithdrawalCalldataPayload | null>(() => {
    if (
      !proofResult ||
      !poolState.poolAddress ||
      !validRecipient ||
      !effectiveRelayer ||
      effectiveFeeWei === null
    ) {
      return null;
    }
    return buildWithdrawalPayload({
      chainId: deployment.chainId,
      poolAddress: poolState.poolAddress,
      proof: proofResult,
      recipient: validRecipient,
      relayer: effectiveRelayer,
      feeWei: effectiveFeeWei,
    });
  }, [
    proofResult,
    poolState.poolAddress,
    validRecipient,
    effectiveRelayer,
    effectiveFeeWei,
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

  // Audit UI-03 & B-04: Explicit relayer GET /status discovery (populates relayerAddress & live minFeeWei)
  const handleFetchRelayerQuote = async () => {
    const cleanUrl = relayerUrlInput.trim();
    if (!cleanUrl) {
      setRelayerQuoteError('Enter a Relayer URL first.');
      setRelayerQuoteNote(null);
      return;
    }
    setFetchingQuote(true);
    setRelayerQuoteError(null);
    setRelayerQuoteNote(null);
    try {
      const status = await fetchRelayerStatus(cleanUrl);
      if (status.chainId !== deployment.chainId) {
        throw new Error(
          `Relayer serves chain ${status.chainId}, but ${deployment.shortName} is chain ${deployment.chainId}.`,
        );
      }
      setRelayerInput(status.relayerAddress);

      const poolMatch = poolState.poolAddress
        ? status.pools.find(
            (p) => p.address.toLowerCase() === poolState.poolAddress!.toLowerCase(),
          )
        : status.pools.find((p) => p.denominationWei === denomWei);

      if (!poolMatch) {
        setRelayerLatestRoot(null);
        setRelayerQuoteNote(
          `Relayer address loaded (${status.healthy ? 'healthy' : 'low balance'}). Selected ${activeDenomination} ETH pool not listed in relayer allowlist.`,
        );
        return;
      }

      // Audit OPUS-05: Record optional relayer-reported head root to cross-check RPC freshness
      if (poolMatch.latestRoot) {
        setRelayerLatestRoot({
          poolAddress: poolMatch.address,
          root: poolMatch.latestRoot,
        });
      } else {
        setRelayerLatestRoot(null);
      }

      if (!poolMatch.relayable || poolMatch.minFeeWei >= denomWei) {
        setRelayerQuoteError(
          'Current gas exceeds pool denomination; try a larger pool or lower gas',
        );
        return;
      }

      // Audit R3-02 & OPUS-08: Add +5% gas-movement safety buffer and quantize onto a coarse discrete ETH grid
      // (0.0005 / 0.001 / 0.005 ETH) so exact sub-wei maxFeePerGas values never fingerprint quote block timing.
      // Never fall back to an unquantized exact-wei fee when quantized upward exceeds the pool denomination.
      const buffered = poolMatch.minFeeWei + poolMatch.minFeeWei / 20n;
      const quantStep =
        denomWei <= 10_000_000_000_000_000n
          ? 500_000_000_000_000n // 0.0005 ETH for 0.01 ETH pool
          : denomWei <= 1_000_000_000_000_000_000n
            ? 1_000_000_000_000_000n // 0.001 ETH for 0.1 / 1 ETH pools
            : 5_000_000_000_000_000n; // 0.005 ETH for >= 10 ETH pools
      const quantizedUp = ((buffered + quantStep - 1n) / quantStep) * quantStep;
      let suggestedWei: bigint | null = null;
      if (quantizedUp < denomWei) {
        suggestedWei = quantizedUp;
      } else {
        const floorToStep =
          denomWei % quantStep === 0n
            ? denomWei - quantStep
            : (denomWei / quantStep) * quantStep;
        if (floorToStep >= poolMatch.minFeeWei && floorToStep < denomWei) {
          suggestedWei = floorToStep;
        }
      }

      if (suggestedWei === null) {
        setRelayerQuoteError(
          'Current gas exceeds pool denomination; try a larger pool or lower gas',
        );
        return;
      }

      setFeeEthInput(formatEther(suggestedWei));
      setRelayerQuoteNote(
        `Relayer ${status.healthy ? 'healthy' : 'low gas balance'} · min fee ${formatEther(poolMatch.minFeeWei)} ETH (quantized to ${formatEther(suggestedWei)} ETH for privacy).`,
      );
    } catch (err) {
      setRelayerQuoteError(err instanceof Error ? err.message : String(err));
    } finally {
      setFetchingQuote(false);
    }
  };

  const handleGenerateProof = async (): Promise<WasmProveResult | null> => {
    if (!inspection || !inspection.nullifierHash || inspection.leafIndex === null) return null;
    if (
      !poolState.poolAddress ||
      !validRecipient ||
      effectiveFeeWei === null ||
      !effectiveRelayer
    ) {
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
          relayer: effectiveRelayer,
          feeWei: effectiveFeeWei.toString(),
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

  // Audit PRIV-WEB-02, R2-02, OPUS-03 & B-04:
  // Wallet-less Relayer HTTP submission with ZERO `eth_getTransactionReceipt(txHash)` calls
  // AND ZERO post-relay `refreshAll()` RPC burst spikes!
  // Settlement status is polled ONLY against the relayer's own `GET <relayerBase>/job/<txHash>` endpoint
  // (which already knows the withdrawal), with graceful 404 fallback for older relayers.
  const handleRelayerSubmit = async () => {
    if (deployment.alphaLocked) {
      setTxError('Mainnet withdrawals are locked in this pre-audit alpha build.');
      return;
    }
    if (
      !poolState.poolAddress ||
      !validRecipient ||
      effectiveFeeWei === null ||
      !effectiveRelayer
    ) {
      return;
    }
    const cleanUrl = relayerUrlInput.trim();
    if (!cleanUrl) {
      await handleGenerateProof();
      return;
    }
    if (effectiveRelayer === ZERO_ADDRESS) {
      setTxError('Set Relayer Address (or click Fetch Quote) before proving for a relayer.');
      return;
    }

    const activeProof = proofResult ?? (await handleGenerateProof());
    if (!activeProof) return;

    const payload = buildWithdrawalPayload({
      chainId: deployment.chainId,
      poolAddress: poolState.poolAddress,
      proof: activeProof,
      recipient: validRecipient,
      relayer: effectiveRelayer,
      feeWei: effectiveFeeWei,
    });

    setTxError(null);
    setRelayerStatusNote(null);
    setTxHash(null);
    setOnChainVerified(false);
    setOnChainCredited(false);
    setSubmittedNullifier(activeProof.nullifierHash.toLowerCase());
    setTxStage('relaying');

    try {
      const res = await submitToRelayerHttp(cleanUrl, payload);
      setRelayerStatusNote(res.statusMessage);

      if (!res.txHash) {
        setRelayerStatusNote(
          res.jobId
            ? `Submitted to relayer (job ${res.jobId}). Click Refresh later to verify on-chain.`
            : 'Submitted to relayer. Click Refresh later to verify on-chain.',
        );
        setTxStage('submitted');
        return;
      }

      const submittedHash = res.txHash;
      setTxHash(submittedHash);
      setTxStage('confirming');

      const pollToken = ++pollCancelRef.current;
      const localRelayer = isLocalRpcUrl(cleanUrl);
      const maxAttempts = localRelayer ? 25 : 25;
      let consecutiveErrors = 0;

      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        if (pollCancelRef.current !== pollToken) return;
        const delayMs = localRelayer
          ? attempt === 0
            ? 200
            : 500
          : attempt === 0
            ? 1_500
            : 3_000;
        await new Promise((resolve) => globalThis.setTimeout(resolve, delayMs));
        if (pollCancelRef.current !== pollToken) return;

        let job;
        try {
          job = await fetchRelayerJobStatus(cleanUrl, submittedHash);
          consecutiveErrors = 0;
        } catch {
          consecutiveErrors += 1;
          if (consecutiveErrors >= 3) {
            setRelayerStatusNote(
              `Submitted to relayer (${submittedHash}). Unable to reach relayer /job status — click Refresh later to verify on-chain.`,
            );
            setTxStage('submitted');
            return;
          }
          continue;
        }

        if (pollCancelRef.current !== pollToken) return;

        if (job.status === 'confirmed') {
          // G4-05 / OPUS2-06: Do NOT mark note spent solely on relayer attestation;
          // wait for on-chain Withdrawal log verification via manual Verify on-chain.
          setTxHash(submittedHash);
          setRelayerStatusNote(
            'Relayer reported confirmed — keep your note until you verify ETH arrived at your destination (or click Verify on-chain).',
          );
          setTxStage('confirmed');
          return;
        }

        if (job.status === 'unsupported') {
          setTxHash(submittedHash);
          setRelayerStatusNote(
            `Submitted to relayer (${submittedHash}). Click Refresh later to verify on-chain.`,
          );
          setTxStage('submitted');
          return;
        }

        if (job.status === 'reverted' || job.status === 'failed') {
          setTxStage('idle');
          setTxError(
            job.error
              ? `Relayed withdrawal failed on-chain: ${job.error}`
              : 'Relayed withdrawal reverted on-chain. Verify pool logs before retrying.',
          );
          return;
        }

        if (job.status === 'timeout' || job.status === 'unknown') {
          setTxHash(submittedHash);
          setRelayerStatusNote(
            `Submitted to relayer (${submittedHash}). Relayer status unavailable or timed out — click Verify on-chain later.`,
          );
          setTxStage('submitted');
          return;
        }
      }

      if (pollCancelRef.current !== pollToken) return;
      setTxHash(submittedHash);
      setRelayerStatusNote(
        `Submitted to relayer (${submittedHash}). Click Refresh later to verify on-chain.`,
      );
      setTxStage('submitted');
    } catch (err) {
      setTxStage('idle');
      const msg = err instanceof Error ? err.message : String(err);
      setTxError(msg.length > 240 ? `${msg.slice(0, 240)}…` : msg);
    }
  };

  // Manual user-initiated on-chain log verification (never auto-triggered after relay, Audit OPUS-03 + R3-03)
  const handleManualVerifyOnChain = async () => {
    setVerifyingOnChain(true);
    setTxError(null);
    try {
      const freshPools = await allPoolsState.refreshAll();
      const freshPool = freshPools?.[activeDenomination];
      const targetNullifier = submittedNullifier ?? inspection?.nullifierHash?.toLowerCase() ?? null;
      if (targetNullifier && freshPool?.spentNullifiers.has(targetNullifier)) {
        const logEntry = freshPool.withdrawalByNullifier.get(targetNullifier);
        if (logEntry && validRecipient && logEntry.to.toLowerCase() !== validRecipient.toLowerCase()) {
          setTxStage('idle');
          setTxError(
            'Nullifier was spent on-chain to a different recipient address than expected. Verify pool logs before retrying.',
          );
          return;
        }
        const verifiedTxHash = logEntry?.txHash ?? txHash;
        if (logEntry?.txHash) setTxHash(logEntry.txHash);
        const wasCredited = Boolean(
          verifiedTxHash && freshPool.creditedTxHashes.has(verifiedTxHash.toLowerCase()),
        );
        setOnChainVerified(true);
        setOnChainCredited(wasCredited);
        setTxStage('confirmed');
        setRelayerStatusNote(
          wasCredited
            ? 'Direct ETH transfer did not succeed; funds were credited to pendingWithdrawals[recipient]. Connect the recipient address (with gas) to call claimPendingWithdrawal().'
            : 'Verified on-chain via manual bulk Withdrawal log sync (0 direct receipt RPC calls).',
        );
        setLocallySpentNullifiers((prev) => {
          const next = new Set(prev);
          next.add(targetNullifier);
          return next;
        });
      } else {
        if (!onChainVerified) {
          setTxStage('submitted');
        }
        setRelayerStatusNote(
          txHash
            ? `Withdrawal log for ${txHash.slice(0, 10)}…${txHash.slice(-8)} not yet observed in synced logs. Click Verify on-chain again shortly.`
            : 'Withdrawal log not yet observed in synced logs. Click Verify on-chain again shortly.',
        );
      }
    } finally {
      setVerifyingOnChain(false);
    }
  };

  // Audit PRIV-WEB-03: Explicit Self-Relay via injected wallet (requires explicit confirmation)
  const handleSelfRelayWithdraw = async () => {
    if (deployment.alphaLocked) {
      setTxError('Mainnet withdrawals are locked in this pre-audit alpha build.');
      return;
    }
    if (
      !poolState.poolAddress ||
      !validRecipient ||
      effectiveFeeWei === null ||
      !effectiveRelayer
    ) {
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
      setTxError('Confirm the self-relay warning below first.');
      return;
    }

    // Audit OPUSV2-01: In Self-Relay mode ONLY (never Relayer HTTP mode), check whether
    // `recipient` has deployed bytecode before submitting `withdraw`.
    const alreadyConfirmedContract =
      selfRelayContractRecipient?.toLowerCase() === validRecipient.toLowerCase() &&
      selfRelayContractRiskAccepted;

    if (!alreadyConfirmedContract) {
      let recipientCode: Hex | undefined;
      try {
        recipientCode = await wallet.publicClient.getCode({ address: validRecipient });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setTxError(
          `Unable to verify recipient bytecode via RPC (${msg.slice(0, 140)}). Retry before self-relaying.`,
        );
        return;
      }
      if (recipientCode && recipientCode !== '0x') {
        setSelfRelayContractRecipient(validRecipient);
        setSelfRelayContractRiskAccepted(false);
        setTxError(
          'Recipient is a smart contract. Confirm the pull-payment contract warning below before submitting.',
        );
        return;
      }
      setSelfRelayContractRecipient(null);
    }

    const activeProof = proofResult ?? (await handleGenerateProof());
    if (!activeProof) return;

    setTxError(null);
    setRelayerStatusNote(null);
    setOnChainCredited(false);
    setTxStage('signing');

    try {
      const withdrawArgs = [
        activeProof.proofHex,
        activeProof.root,
        activeProof.nullifierHash,
        validRecipient,
        effectiveRelayer,
        effectiveFeeWei,
      ] as const;

      // Estimate gas and clamp strictly below Fusaka EIP-7825 per-tx gas cap (16,777,216)
      let estimatedGas: bigint | null = null;
      try {
        estimatedGas = await wallet.publicClient.estimateContractGas({
          address: poolState.poolAddress,
          abi: STARK_POOL_ABI,
          functionName: 'withdraw',
          args: withdrawArgs,
          account: wallet.address,
        });
      } catch (estErr) {
        const estMsg = estErr instanceof Error ? estErr.message : String(estErr);
        if (
          /InvalidProof|UnknownRoot|NullifierAlreadySpent|InvalidFee|execution reverted/i.test(
            estMsg,
          )
        ) {
          throw estErr;
        }
        estimatedGas = null;
      }
      const gas = computeSafeWithdrawGasLimit(estimatedGas);

      const hash = await wallet.walletClient.writeContract({
        address: poolState.poolAddress,
        abi: STARK_POOL_ABI,
        functionName: 'withdraw',
        args: withdrawArgs,
        gas,
        account: wallet.address,
        chain: wallet.walletClient.chain,
      });

      setTxStage('confirming');
      const receipt = await wallet.publicClient.waitForTransactionReceipt({ hash });
      if (receipt.status !== 'success') {
        throw new Error('Self-relayed withdrawal transaction reverted on-chain.');
      }
      setLocallySpentNullifiers((prev) => {
        const next = new Set(prev);
        next.add(activeProof.nullifierHash.toLowerCase());
        return next;
      });
      const freshPools = await allPoolsState.refreshAll();
      const freshPool = freshPools?.[activeDenomination];
      const wasCredited = Boolean(freshPool?.creditedTxHashes.has(hash.toLowerCase()));
      setTxHash(hash);
      setOnChainVerified(true);
      setOnChainCredited(wasCredited);
      if (wasCredited) {
        setRelayerStatusNote(
          'Direct ETH transfer did not succeed; funds were credited to pendingWithdrawals[recipient]. Connect the recipient address (with gas) to call claimPendingWithdrawal().',
        );
      }
      setTxStage('confirmed');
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
    if (effectiveFeeWei === null) return null;
    return formatEther(denomWei - effectiveFeeWei);
  }, [effectiveFeeWei, denomWei]);

  // Self-relay privacy hazard analysis (Audit PRIV-WEB-03)
  const selfRelayHazards = useMemo(() => {
    if (!wallet.address) {
      return [
        'Direct wallet withdrawal (relayer = 0x0, fee = 0) submits from your connected wallet and exposes your broadcaster EOA and RPC IP. Prefer a fresh burner wallet, Raw Export, or a custom relayer in Config.',
      ];
    }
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

  const contractRecipientBlocked =
    broadcastMode === 'self-relay' &&
    Boolean(validRecipient) &&
    selfRelayContractRecipient?.toLowerCase() === validRecipient?.toLowerCase() &&
    !selfRelayContractRiskAccepted;

  const primaryDisabled =
    !canProve ||
    txStage === 'relaying' ||
    txStage === 'signing' ||
    txStage === 'confirming' ||
    (broadcastMode === 'self-relay' && Boolean(wallet.address) && !selfRelayRiskAccepted) ||
    contractRecipientBlocked;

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
    return proofResult ? 'Withdraw Directly' : 'Prove & Withdraw Direct';
  })();

  return (
    <div className="space-y-4">
      {deployment.alphaLocked && (
        <div className="rounded-[4px] border border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-3 py-2 font-mono text-[11px] text-[var(--zc-danger-text)]">
          Mainnet withdrawals are locked. Switch to Sepolia or local Anvil.
        </div>
      )}

      {rpcPrivacyTier === 'public-third-party' && (
        <p className="rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] px-2.5 py-1.5 font-mono text-[10px] leading-snug text-[var(--zc-muted)]">
          Using a public RPC — for strongest privacy, use Tor Browser or your own RPC node in
          Settings.
        </p>
      )}

      {relayerRootMismatch && (
        <div className="rounded-[4px] border border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] px-3 py-2 font-mono text-[11px] leading-snug text-[var(--zc-warn-text)]">
          Head root mismatch: RPC root ({relayerRootMismatch.rpcRoot.slice(0, 10)}…
          {relayerRootMismatch.rpcRoot.slice(-6)}) differs from relayer head root (
          {relayerRootMismatch.relayerRoot.slice(0, 10)}…
          {relayerRootMismatch.relayerRoot.slice(-6)}). Your RPC may be stale or forked — click
          Sync or switch RPCs in Config before proving.
        </div>
      )}

      {/* Note Input */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between font-mono text-[11px]">
          <label htmlFor="zc-note-input" className="uppercase tracking-wider text-[var(--zc-muted)]">
            Note
          </label>
          <div className="flex items-center gap-2.5">
            {poolState.poolAddress && (
              <button
                type="button"
                onClick={() => void allPoolsState.refreshAll()}
                disabled={allPoolsState.isAnyLoading}
                className="inline-flex items-center gap-1 rounded-[3px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] px-1.5 py-0.5 text-[10px] text-[var(--zc-muted)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)] disabled:opacity-50"
                title="Sync all pool Deposit & Withdrawal logs uniformly"
                aria-label="Sync pool state"
              >
                <RefreshCw
                  className={`h-2.5 w-2.5 ${allPoolsState.isAnyLoading ? 'animate-spin' : ''}`}
                />
                <span>Sync</span>
              </button>
            )}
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
              className="inline-flex items-center gap-1 text-[var(--zc-muted)] transition hover:text-[var(--zc-accent-text)]"
            >
              <Upload className="h-3 w-3" />
              <span>.enc.json</span>
            </button>
            <button
              type="button"
              onClick={() => setShowNoteText((v) => !v)}
              className="inline-flex items-center gap-1 text-[var(--zc-faint)] transition hover:text-[var(--zc-text)]"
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
          placeholder={
            deployment.key === 'mainnet'
              ? 'zerocurve-eth-0.01-0x…-0x…'
              : 'zerocurve-eth-0.1-0x…-0x…'
          }
          autoComplete="off"
          spellCheck={false}
          autoCorrect="off"
          autoCapitalize="off"
          data-1p-ignore="true"
          data-lpignore="true"
          className="zc-input h-10 w-full rounded-[4px] px-3 font-mono text-xs"
        />

        {/* Encrypted Backup Unlock (Audit PRIV-WEB-05 & B-10) */}
        {pendingEncryptedRaw && (
          <div className="space-y-2 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] p-2.5">
            <div className="font-mono text-[10px] font-medium uppercase tracking-wider text-[var(--zc-text)]">
              Unlock Encrypted Backup (AES-256-GCM)
            </div>
            <div className="flex gap-1.5">
              <input
                type="password"
                value={importPassphrase}
                onChange={(e) => setImportPassphrase(e.target.value)}
                placeholder="Backup passphrase"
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
                onClick={() => void handleDecryptImportedBackup()}
                disabled={isDecrypting || !importPassphrase}
                className="zc-btn-primary h-8 rounded-[4px] px-3 font-mono text-[11px] font-semibold"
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
                className="h-8 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-2.5 font-mono text-[11px] text-[var(--zc-muted)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]"
              >
                ×
              </button>
            </div>
            {importError && (
              <p className="font-mono text-[11px] text-[var(--zc-danger-text)]">{importError}</p>
            )}
          </div>
        )}

        {parsedResult.error && (
          <p className="font-mono text-[11px] text-[var(--zc-danger-text)]">{parsedResult.error}</p>
        )}

        {poolState.status === 'error' && poolState.error && (
          <div className="rounded-[4px] border border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] px-2.5 py-2 font-mono text-[11px] text-[var(--zc-warn-text)]">
            {poolState.error}
          </div>
        )}

        {/* Compact Note Status & Inline Privacy Hygiene (only when a note is loaded — 0 RPC!) */}
        {inspection && (
          <div className="space-y-1.5 pt-1 font-mono text-[11px] tabular-nums">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={
                  inspection.isSpent === true
                    ? 'font-medium text-[var(--zc-danger-text)]'
                    : inspection.leafIndex !== null
                      ? 'font-medium text-[var(--zc-accent-text)]'
                      : 'text-[var(--zc-warn-text)]'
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
                <span className="text-[10px] text-[var(--zc-faint)]">local log check · 0 RPC</span>
              )}
            </div>

            {inspection.leafIndex !== null && inspection.isSpent !== true && (
              <p
                className={`text-[11px] leading-snug ${
                  (inspection.subsequentDeposits ?? 0) < 5
                    ? 'text-[var(--zc-warn-text)]'
                    : 'text-[var(--zc-faint)]'
                }`}
              >
                {inspection.subsequentDeposits ?? 0} subsequent deposit
                {inspection.subsequentDeposits === 1 ? '' : 's'} since #{inspection.leafIndex}
                {(inspection.subsequentDeposits ?? 0) < 5
                  ? ' — wait ≥5 deposits and withdraw to a fresh address.'
                  : ' · use a fresh address via relayer or export.'}
              </p>
            )}
          </div>
        )}
      </div>

      {/* Recipient Address */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between font-mono text-[11px]">
          <label
            htmlFor="zc-recipient-input"
            className="uppercase tracking-wider text-[var(--zc-muted)]"
          >
            Recipient Address
          </label>
          <span className="text-[var(--zc-faint)]">Fresh EOA</span>
        </div>

        <input
          id="zc-recipient-input"
          type="text"
          value={recipientInput}
          onChange={(e) => setRecipientInput(e.target.value)}
          placeholder="0x…"
          autoComplete="off"
          spellCheck={false}
          autoCorrect="off"
          autoCapitalize="off"
          data-1p-ignore="true"
          data-lpignore="true"
          className="zc-input h-10 w-full rounded-[4px] px-3 font-mono text-xs"
        />

        {recipientInput.trim() && !validRecipient && (
          <p className="font-mono text-[11px] text-[var(--zc-danger-text)]">
            Invalid Ethereum address.
          </p>
        )}
      </div>

      {/* Direct self-withdrawal notice when no default relayer is configured (e.g. Mainnet) */}
      {broadcastMode === 'self-relay' && !defaultRelayerUrl && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] px-3 py-2 font-mono text-[11px] leading-snug text-[var(--zc-muted)]">
          <span>
            Direct wallet withdrawal active (relayer = 0x0, fee = 0) — no public{' '}
            {deployment.shortName} relayer is configured yet.
          </span>
          {onOpenSettings && (
            <button
              type="button"
              onClick={onOpenSettings}
              className="shrink-0 text-[var(--zc-accent-text)] underline decoration-[var(--zc-accent-border)] underline-offset-2 transition hover:text-[var(--zc-accent-text-hover)]"
            >
              Set relayer
            </button>
          )}
        </div>
      )}

      {/* Collapsible Relayer / Advanced */}
      <details className="group overflow-hidden rounded-[5px] border border-[var(--zc-border)] bg-[var(--zc-subtle)]">
        <summary className="flex cursor-pointer list-none items-center justify-between px-3 py-2.5 font-mono text-[11px] text-[var(--zc-muted)] transition select-none hover:text-[var(--zc-text)]">
          <span className="inline-flex items-center gap-1.5">
            <ChevronRight className="h-3.5 w-3.5 text-[var(--zc-faint)] transition-transform group-open:rotate-90 group-open:text-[var(--zc-accent-text)]" />
            <span>Relayer / Advanced</span>
          </span>
          <span className="text-[10px] text-[var(--zc-faint)] tabular-nums">
            {broadcastMode === 'relayer'
              ? relayerUrlInput.trim()
                ? 'Relayer'
                : 'Wallet-less'
              : broadcastMode === 'export'
                ? 'Raw JSON'
                : 'Self-Relay (0x0)'}{' '}
            · {selectedProfile.logBlowup}/{selectedProfile.friRounds}/{selectedProfile.friQueries}/
            {selectedProfile.friPowBits}
          </span>
        </summary>

        <div className="space-y-3.5 border-t border-[var(--zc-border)] px-3 py-3 text-xs">
          {/* Broadcast Transport Mode (Audit PRIV-WEB-02 & PRIV-WEB-03) */}
          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]">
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
                  className={`h-8 rounded-[4px] border px-2 transition ${
                    broadcastMode === m.id
                      ? 'border-[var(--zc-accent)] bg-[var(--zc-accent-soft)] font-medium text-[var(--zc-text)]'
                      : 'border-[var(--zc-border)] bg-[var(--zc-card)] text-[var(--zc-muted)] hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]'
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
                  className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]"
                >
                  Relayer URL (HTTPS / .onion)
                </label>
                <div className="flex gap-1.5">
                  <input
                    id="zc-relayer-url"
                    type="text"
                    value={relayerUrlInput}
                    onChange={(e) => {
                      setRelayerUrlInput(e.target.value);
                      setRelayerQuoteError(null);
                      setRelayerQuoteNote(null);
                      setRelayerLatestRoot(null);
                    }}
                    placeholder={
                      deployment.chainId === 11155111
                        ? 'https://relay-sepolia.zerocurve.org'
                        : 'https://your-relayer.example.org'
                    }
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
                    onClick={() => void handleFetchRelayerQuote()}
                    disabled={fetchingQuote || !relayerUrlInput.trim()}
                    className="h-8 shrink-0 rounded-[4px] border border-[var(--zc-accent-border)] bg-[var(--zc-accent-soft)] px-2.5 font-mono text-[10px] font-medium text-[var(--zc-accent-text)] transition hover:bg-[var(--zc-accent-soft-hover)] disabled:cursor-not-allowed disabled:opacity-40"
                    title="Query relayer GET /status for relayer address and live minimum fee"
                  >
                    {fetchingQuote ? '…' : 'Fetch Quote'}
                  </button>
                </div>
                {relayerQuoteNote && (
                  <p className="font-mono text-[10px] text-[var(--zc-accent-text)] tabular-nums">
                    {relayerQuoteNote}
                  </p>
                )}
                {relayerQuoteError && (
                  <p className="font-mono text-[10px] text-[var(--zc-danger-text)]">
                    {relayerQuoteError}
                  </p>
                )}
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2 space-y-1">
                  <label
                    htmlFor="zc-relayer-input"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]"
                  >
                    Relayer Address
                  </label>
                  <input
                    id="zc-relayer-input"
                    type="text"
                    value={relayerInput}
                    onChange={(e) => setRelayerInput(e.target.value)}
                    placeholder="0x0000…0000"
                    autoComplete="off"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="zc-fee-input"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]"
                  >
                    Fee (ETH)
                  </label>
                  <input
                    id="zc-fee-input"
                    type="text"
                    value={feeEthInput}
                    onChange={(e) => setFeeEthInput(e.target.value)}
                    placeholder="0"
                    autoComplete="off"
                    spellCheck={false}
                    className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs tabular-nums"
                  />
                </div>
              </div>

              {/* Standardized Fee Tiers (Audit PRIV-WEB-02) */}
              <div className="flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px] tabular-nums">
                <span className="text-[var(--zc-faint)]">Fee tier:</span>
                <div className="flex gap-1">
                  {STANDARD_RELAYER_FEE_BPS.map((tier) => (
                    <button
                      key={tier.label}
                      type="button"
                      onClick={() => applyStandardFeeBps(tier.bps)}
                      className="rounded-[3px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-2 py-0.5 text-[var(--zc-muted)] transition hover:border-[var(--zc-accent-border)] hover:text-[var(--zc-accent-text)]"
                    >
                      {tier.label}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => setFeeEthInput('0')}
                    className="rounded-[3px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-2 py-0.5 text-[var(--zc-faint)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]"
                  >
                    0
                  </button>
                </div>
              </div>
            </div>
          )}

          {broadcastMode === 'export' && (
            <div className="space-y-2">
              <p className="text-[11px] leading-relaxed text-[var(--zc-muted)]">
                Proves locally without a wallet and exports calldata + JSON for an external
                broadcaster.
              </p>
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2 space-y-1">
                  <label
                    htmlFor="zc-export-relayer"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]"
                  >
                    Optional Relayer
                  </label>
                  <input
                    id="zc-export-relayer"
                    type="text"
                    value={relayerInput}
                    onChange={(e) => setRelayerInput(e.target.value)}
                    placeholder="0x0000…0000"
                    autoComplete="off"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="zc-export-fee"
                    className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]"
                  >
                    Fee (ETH)
                  </label>
                  <input
                    id="zc-export-fee"
                    type="text"
                    value={feeEthInput}
                    onChange={(e) => setFeeEthInput(e.target.value)}
                    placeholder="0"
                    autoComplete="off"
                    spellCheck={false}
                    className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs tabular-nums"
                  />
                </div>
              </div>
            </div>
          )}

          {broadcastMode === 'self-relay' && (
            <p className="font-mono text-[11px] leading-relaxed text-[var(--zc-muted)]">
              Direct wallet broadcast sets <code className="text-[var(--zc-text)]">relayer = 0x0</code>{' '}
              and <code className="text-[var(--zc-text)]">fee = 0</code>. Gas limit is clamped below
              the 16,777,216 EIP-7825 L1 cap.
            </p>
          )}

          {!relayerFeeValid && (
            <p className="font-mono text-[11px] text-[var(--zc-danger-text)]">
              Non-zero fee requires a valid relayer address and cannot exceed denomination.
            </p>
          )}

          {relayerNeedsBinding && (
            <p className="font-mono text-[11px] text-[var(--zc-warn-text)]">
              Click Fetch Quote or enter the Relayer Address before proving for relayer submission.
            </p>
          )}

          {netPayoutEth !== null && relayerFeeValid && (
            <div className="flex items-center justify-between font-mono text-[11px] text-[var(--zc-muted)] tabular-nums">
              <span>Net recipient payout</span>
              <span className="font-medium text-[var(--zc-text)]">{netPayoutEth} ETH</span>
            </div>
          )}

          {effectiveFeeWei !== null && relayerFeeValid && effectiveFeeWei > denomWei / 10n && (
            <p className="font-mono text-[11px] text-[var(--zc-warn-text)]">
              High fee warning: relayer fee exceeds 10% of the pool denomination.
            </p>
          )}

          {/* STARK Security Profile */}
          <div className="space-y-1.5 border-t border-[var(--zc-border)] pt-3">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]">
              STARK Soundness Profile
            </div>
            <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px] tabular-nums">
              {(['alpha_default', 'alpha_rate8'] as SecurityProfileId[]).map((id) => {
                const prof = SECURITY_PROFILES[id];
                const active = profileId === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setProfileId(id)}
                    className={`rounded-[4px] border px-2.5 py-2 text-left transition ${
                      active
                        ? 'border-[var(--zc-accent)] bg-[var(--zc-accent-soft)] text-[var(--zc-text)]'
                        : 'border-[var(--zc-border)] bg-[var(--zc-card)] text-[var(--zc-muted)] hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]'
                    }`}
                  >
                    <div className="font-medium">
                      {prof.logBlowup}/{prof.friRounds}/{prof.friQueries}/{prof.friPowBits}
                    </div>
                    <div className="mt-0.5 text-[10px] text-[var(--zc-faint)]">
                      {prof.approxProofKb} · {prof.approxGas}
                    </div>
                  </button>
                );
              })}
            </div>
            {verifierMismatchWarning && (
              <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-[var(--zc-warn-text)]">
                <span>{verifierMismatchWarning}</span>
                {matchingOnChainProfileId && (
                  <button
                    type="button"
                    onClick={() => setProfileId(matchingOnChainProfileId)}
                    className="shrink-0 underline transition hover:text-[var(--zc-text)]"
                  >
                    Match on-chain
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Raw Proof / Calldata JSON Export (also surfaced in progress area when ready) */}
          {proofResult && withdrawalPayload && (
            <div className="space-y-1.5 border-t border-[var(--zc-border)] pt-3">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--zc-faint)]">
                Raw Proof &amp; Calldata Export
              </div>
              <div className="grid grid-cols-3 gap-1.5 font-mono text-[10px]">
                <button
                  type="button"
                  onClick={() => void handleCopyCalldata()}
                  className="flex h-8 items-center justify-center gap-1 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] text-[var(--zc-text-secondary)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]"
                >
                  {copiedCalldata ? (
                    <Check className="h-3 w-3 text-[var(--zc-accent-text)]" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  <span>Calldata</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleCopyPayloadJson()}
                  className="flex h-8 items-center justify-center gap-1 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] text-[var(--zc-text-secondary)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]"
                >
                  {copiedJson ? (
                    <Check className="h-3 w-3 text-[var(--zc-accent-text)]" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  <span>Copy JSON</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadPayloadJson}
                  className="flex h-8 items-center justify-center gap-1 rounded-[4px] border border-[var(--zc-accent-border)] bg-[var(--zc-accent-soft)] font-medium text-[var(--zc-accent-text)] transition hover:bg-[var(--zc-accent-soft-hover)]"
                >
                  {downloadedJson ? <Check className="h-3 w-3" /> : <Download className="h-3 w-3" />}
                  <span>Save JSON</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </details>

      {/* Self-Relay privacy warning & explicit risk acknowledgment (always visible in Self-Relay mode) */}
      {broadcastMode === 'self-relay' && (
        <div className="space-y-2 rounded-[4px] border border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] p-2.5 text-[11px] text-[var(--zc-danger-text)]">
          <div className="font-mono text-[10px] font-medium uppercase tracking-wider">
            Self-Relay Privacy Warning
          </div>
          <ul className="list-disc space-y-1 pl-4 leading-snug text-[var(--zc-danger-muted)]">
            {selfRelayHazards.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
          <label className="flex cursor-pointer items-start gap-2 pt-1 text-[var(--zc-text)] select-none">
            <input
              type="checkbox"
              checked={selfRelayRiskAccepted}
              onChange={(e) => setSelfRelayRiskAccepted(e.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 rounded-[2px] accent-[var(--zc-danger-text)]"
            />
            <span>I accept the wallet/IP linkage risk of self-relaying.</span>
          </label>
        </div>
      )}

      {/* Web Worker Proving Progress Bar */}
      {(proving || proofResult || !wasmStatus?.bundled) && (
        <div className="space-y-2 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] p-3 font-mono text-[11px] tabular-nums">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--zc-muted)]">
              {proving
                ? latestProgress?.message ?? 'Running STARK prover in Web Worker…'
                : proofResult
                  ? `Proof ready · ${(proofResult.proofBytesLength / 1024).toFixed(1)} KB · ${proofResult.provingTimeMs} ms`
                  : 'WASM prover artifact pending (prover-wasm/pkg)'}
            </span>
            {(proving || proofResult) && (
              <span className="shrink-0 font-medium text-[var(--zc-accent-text)]">
                {progressPct}%
              </span>
            )}
          </div>

          {(proving || proofResult) && (
            <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-[var(--zc-border)]">
              <div
                className="h-full bg-[var(--zc-accent-btn-bg)] transition-all duration-300"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          )}

          {proofResult && withdrawalPayload && (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[10px]">
              <span className="text-[var(--zc-faint)]">
                {proofResult.bciks20SecurityBits.toFixed(2)}b BCIKS20 ·{' '}
                {proofResult.johnsonSecurityBits}b Johnson q+PoW · {proofResult.securityBits}b conj.
                {proofResult.locallyVerified ? ' · verified locally' : ''}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopyCalldata()}
                  className="text-[var(--zc-muted)] underline decoration-[var(--zc-border-hover)] underline-offset-2 transition hover:text-[var(--zc-accent-text)]"
                >
                  {copiedCalldata ? 'Copied calldata' : 'Copy calldata'}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadPayloadJson}
                  className="font-medium text-[var(--zc-accent-text)] underline decoration-[var(--zc-accent-border)] underline-offset-2 transition hover:text-[var(--zc-accent-text-hover)]"
                >
                  {downloadedJson ? 'Saved JSON' : 'Download JSON'}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {proveError && (
        <div className="rounded-[4px] border border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-3 py-2 font-mono text-[11px] text-[var(--zc-danger-text)]">
          {proveError}
        </div>
      )}

      {broadcastMode === 'self-relay' &&
        validRecipient &&
        selfRelayContractRecipient?.toLowerCase() === validRecipient.toLowerCase() && (
          <div className="space-y-2 rounded-[4px] border border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] p-3 text-[11px] text-[var(--zc-warn-text)]">
            <p className="leading-snug">
              Warning: recipient is a smart contract. In v0.2 pull-payment mode, if a contract
              rejects ETH (or lacks claim ability), the note is still spent and ETH is credited to{' '}
              <code className="font-mono">pendingWithdrawals[recipient]</code> — contracts that
              cannot call <code className="font-mono">claimPendingWithdrawal()</code> will
              permanently lock funds.
            </p>
            <label className="flex cursor-pointer items-start gap-2 pt-0.5 text-[var(--zc-text)] select-none">
              <input
                type="checkbox"
                checked={selfRelayContractRiskAccepted}
                onChange={(e) => {
                  setSelfRelayContractRiskAccepted(e.target.checked);
                  if (e.target.checked) setTxError(null);
                }}
                className="mt-0.5 h-3.5 w-3.5 rounded-[2px] accent-[var(--zc-warn-text)]"
              />
              <span>
                I understand this recipient is a smart contract and can safely receive or claim ETH.
              </span>
            </label>
          </div>
        )}

      {txError && (
        <div className="rounded-[4px] border border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-3 py-2 font-mono text-[11px] text-[var(--zc-danger-text)]">
          {txError}
        </div>
      )}

      {/* Primary Withdraw Button */}
      <button
        type="button"
        onClick={() => void handlePrimaryAction()}
        disabled={primaryDisabled}
        className="zc-btn-primary h-11 w-full rounded-[4px] font-mono text-xs font-semibold uppercase tracking-[0.06em]"
      >
        {primaryLabel}
      </button>

      {/* Withdrawal Receipt (Audit PRIV-WEB-06, OPUS-03 & OPUSV2-02: Explorer link gated, manual verify only) */}
      {(txStage === 'confirmed' || txStage === 'submitted') && (txHash || relayerStatusNote) && (
        <div
          className={`space-y-1.5 rounded-[4px] border p-3 font-mono text-[11px] tabular-nums ${
            onChainCredited
              ? 'border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)]'
              : 'border-[var(--zc-accent-border)] bg-[var(--zc-accent-soft)]'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className={`font-medium ${
                onChainCredited ? 'text-[var(--zc-warn-text)]' : 'text-[var(--zc-accent-text)]'
              }`}
            >
              {txStage === 'confirmed'
                ? onChainVerified
                  ? onChainCredited
                    ? 'Credited On-Chain — Claim Required from Recipient Address (Recipient Needs Gas)'
                    : 'Withdrawal Confirmed On-Chain'
                  : 'Relayer Reported Confirmed (Unverified)'
                : 'Withdrawal Submitted to Relayer'}
            </span>
            {broadcastMode === 'relayer' && !onChainVerified && (
              <button
                type="button"
                onClick={() => void handleManualVerifyOnChain()}
                disabled={verifyingOnChain}
                className="inline-flex shrink-0 items-center gap-1 rounded-[3px] border border-[var(--zc-accent-border)] bg-[var(--zc-card)] px-2 py-0.5 text-[10px] font-medium text-[var(--zc-accent-text)] transition hover:brightness-110 disabled:opacity-50"
              >
                <RefreshCw className={`h-2.5 w-2.5 ${verifyingOnChain ? 'animate-spin' : ''}`} />
                <span>{verifyingOnChain ? 'Checking…' : 'Verify on-chain'}</span>
              </button>
            )}
          </div>
          {relayerStatusNote && (
            <p className="break-words text-[var(--zc-muted)]">{relayerStatusNote}</p>
          )}
          {txHash && (
            <>
              <div className="flex items-center justify-between gap-2 text-[var(--zc-muted)]">
                <span>Tx:</span>
                <div className="flex items-center gap-2">
                  {deployment.explorerUrl &&
                  (deployment.enableExplorerLinks || revealExplorerLink) ? (
                    <a
                      href={`${deployment.explorerUrl}/tx/${txHash}`}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-flex items-center gap-1 text-[var(--zc-accent-text)] hover:underline"
                    >
                      <span>
                        {txHash.slice(0, 10)}…{txHash.slice(-8)}
                      </span>
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  ) : (
                    <span className="text-[var(--zc-text-secondary)]">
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
            </>
          )}
        </div>
      )}
    </div>
  );
}
