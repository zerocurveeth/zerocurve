import { encodeFunctionData, isAddress, type Address, type Hex } from 'viem';
import { STARK_POOL_ABI } from '../abi/starkPool';
import { validateTransportUrl } from '../config/deployments';
import type { WasmProveResult } from '../prover/wasmAdapter';

export interface WithdrawalCalldataPayload {
  version: 'zerocurve-withdraw-v0.1';
  chainId: number;
  poolAddress: Address;
  to: Address;
  function: 'withdraw(bytes,bytes32,bytes32,address,address,uint256)';
  calldata: Hex;
  args: {
    proof: Hex;
    root: Hex;
    nullifierHash: Hex;
    recipient: Address;
    relayer: Address;
    fee: string;
  };
  meta: {
    profile: string;
    proofBytes: number;
    conjecturedSecurityBits: number;
    johnsonSecurityBits: number;
    bciks20SecurityBits: number;
    locallyVerified: boolean;
  };
}

export interface RelayerSubmitResponse {
  txHash: Hex | null;
  jobId: string | null;
  statusMessage: string;
}

export interface RelayerPoolQuote {
  address: Address;
  denominationWei: bigint;
  minFeeWei: bigint;
  expectedProofBytes: number | null;
  relayable: boolean;
  /** Optional relayer-reported latest Merkle root for cross-source freshness check (Audit OPUS-05) */
  latestRoot: Hex | null;
}

export interface RelayerStatusQuote {
  chainId: number;
  relayerAddress: Address;
  healthy: boolean;
  relayerFeeBps: number | null;
  pools: RelayerPoolQuote[];
}

export type RelayerJobState =
  | 'pending'
  | 'confirmed'
  | 'reverted'
  | 'failed'
  | 'timeout'
  | 'unsupported'
  | 'unknown';

export interface RelayerJobStatus {
  status: RelayerJobState;
  txHash: Hex | null;
  blockNumber: number | null;
  error: string | null;
}

const MAX_RELAYER_RESPONSE_BYTES = 65_536; // 64 KiB cap (Audit B-04)
const RELAY_SUBMIT_TIMEOUT_MS = 25_000;
const RELAY_STATUS_TIMEOUT_MS = 10_000;
const RELAY_JOB_TIMEOUT_MS = 10_000;

/** Fusaka EIP-7825 per-transaction protocol gas cap (2^24 = 16,777,216 gas). */
export const EIP7825_TX_GAS_CAP = 16_777_216n;
/** Safe upper bound strictly below EIP-7825 cap for StarkPool.withdraw(). */
export const MAX_WITHDRAW_GAS_LIMIT = 15_500_000n;
/** Fallback gas limit if eth_estimateGas fails (real v0.2 withdraw uses ~11.10M gas). */
export const FALLBACK_WITHDRAW_GAS_LIMIT = 13_000_000n;
/** Minimum gas floor so an under-estimated RPC response cannot cause out-of-gas. */
export const MIN_WITHDRAW_GAS_LIMIT = 12_000_000n;

/**
 * Compute a safe L1 gas limit for `StarkPool.withdraw(...)` using `estimateGas * 1.15`
 * clamped cleanly below Fusaka EIP-7825 (`16,777,216 gas`), with a `13,000,000` gas fallback.
 */
export function computeSafeWithdrawGasLimit(
  estimatedGas: bigint | null | undefined,
): bigint {
  if (estimatedGas === null || estimatedGas === undefined || estimatedGas <= 0n) {
    return FALLBACK_WITHDRAW_GAS_LIMIT;
  }
  const buffered = (estimatedGas * 115n + 99n) / 100n;
  const floored = buffered < MIN_WITHDRAW_GAS_LIMIT ? MIN_WITHDRAW_GAS_LIMIT : buffered;
  const capped = floored > MAX_WITHDRAW_GAS_LIMIT ? MAX_WITHDRAW_GAS_LIMIT : floored;
  return capped >= EIP7825_TX_GAS_CAP ? EIP7825_TX_GAS_CAP - 1n : capped;
}

function sanitizePlainText(raw: string, maxLen: number): string {
  return raw
    .replace(/<[^>]*>/g, ' ')
    .replace(/[^\x20-\x7e]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Stream-read an HTTP response body with a strict byte ceiling to prevent OOM
 * from a malicious or misconfigured relayer (Audit B-04).
 */
async function readResponseTextBounded(response: Response, maxBytes: number): Promise<string> {
  const declaredLen = response.headers.get('content-length');
  if (declaredLen && /^\d+$/.test(declaredLen.trim()) && Number(declaredLen.trim()) > maxBytes) {
    throw new Error(`Relayer response exceeds maximum allowed size (${maxBytes} bytes).`);
  }

  if (!response.body) {
    const text = await response.text();
    if (new TextEncoder().encode(text).length > maxBytes) {
      throw new Error(`Relayer response exceeds maximum allowed size (${maxBytes} bytes).`);
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore cancel errors
        }
        throw new Error(`Relayer response exceeds maximum allowed size (${maxBytes} bytes).`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

/**
 * Validate and normalize a user-entered relayer URL for POST /relay (Audit UI-07 & B-15).
 * Base URLs without a path (e.g. `https://relayer.example.org` or `http://127.0.0.1:8787`)
 * automatically normalize to `<origin>/relay`, while explicit paths (`/relay`, `/v1/withdraw`)
 * are preserved verbatim.
 */
export function normalizeRelayerRelayUrl(relayerUrl: string): string {
  const parsed = validateTransportUrl(relayerUrl, 'Relayer endpoint URL');
  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  if (!trimmedPath || trimmedPath === '') {
    parsed.pathname = '/relay';
  } else if (trimmedPath === '/status' || trimmedPath === '/health') {
    parsed.pathname = '/relay';
  }
  return parsed.toString();
}

/**
 * Derive the relayer `GET /status` discovery URL from either a base URL or a `/relay` / `/v1/withdraw` URL.
 */
export function deriveRelayerStatusUrl(relayerUrl: string): string {
  const parsed = validateTransportUrl(relayerUrl, 'Relayer endpoint URL');
  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  if (!trimmedPath || trimmedPath === '/relay' || trimmedPath === '/v1/withdraw') {
    parsed.pathname = '/status';
  } else if (trimmedPath.endsWith('/relay')) {
    parsed.pathname = `${trimmedPath.slice(0, -'/relay'.length)}/status`;
  } else if (trimmedPath.endsWith('/v1/withdraw')) {
    parsed.pathname = `${trimmedPath.slice(0, -'/v1/withdraw'.length)}/status`;
  } else if (!trimmedPath.endsWith('/status')) {
    parsed.pathname = `${trimmedPath}/status`;
  }
  parsed.search = '';
  return parsed.toString();
}

/**
 * Derive the relayer `GET /job/<txHash>` status URL from either a base URL or a `/relay` / `/v1/withdraw` URL
 * (Audit OPUS-03: poll only the relayer that already knows the withdrawal — zero extra third-party timing channel).
 */
export function deriveRelayerJobUrl(relayerUrl: string, txHash: Hex): string {
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error('Invalid transaction hash for relayer job lookup.');
  }
  const parsed = validateTransportUrl(relayerUrl, 'Relayer endpoint URL');
  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  let basePath = trimmedPath;
  if (
    !trimmedPath ||
    trimmedPath === '/relay' ||
    trimmedPath === '/v1/withdraw' ||
    trimmedPath === '/status' ||
    trimmedPath === '/health'
  ) {
    basePath = '';
  } else if (trimmedPath.endsWith('/relay')) {
    basePath = trimmedPath.slice(0, -'/relay'.length);
  } else if (trimmedPath.endsWith('/v1/withdraw')) {
    basePath = trimmedPath.slice(0, -'/v1/withdraw'.length);
  } else if (trimmedPath.endsWith('/status')) {
    basePath = trimmedPath.slice(0, -'/status'.length);
  } else if (trimmedPath.endsWith('/health')) {
    basePath = trimmedPath.slice(0, -'/health'.length);
  }
  parsed.pathname = `${basePath}/job/${txHash}`;
  parsed.search = '';
  return parsed.toString();
}

/**
 * Poll the relayer's own `GET /job/<txHash>` endpoint with bounded timeout and 64 KiB body cap
 * (Audit OPUS-03). Gracefully returns `{ status: 'unsupported' }` if an older relayer returns 404/405/501.
 */
export async function fetchRelayerJobStatus(
  relayerUrl: string,
  txHash: Hex,
): Promise<RelayerJobStatus> {
  const jobUrl = deriveRelayerJobUrl(relayerUrl, txHash);
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), RELAY_JOB_TIMEOUT_MS);

  let response: Response;
  let text: string;
  try {
    response = await fetch(jobUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      mode: 'cors',
      signal: controller.signal,
    });
    text = await readResponseTextBounded(response, MAX_RELAYER_RESPONSE_BYTES);
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new Error('Relayer /job status request timed out (10s).');
    }
    throw err;
  } finally {
    globalThis.clearTimeout(timer);
  }

  if (response.status === 404 || response.status === 405 || response.status === 501) {
    return {
      status: 'unsupported',
      txHash,
      blockNumber: null,
      error: null,
    };
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  } catch {
    parsed = null;
  }

  if (!response.ok || !parsed) {
    const errDetail =
      (parsed && typeof parsed.error === 'string' && sanitizePlainText(parsed.error, 180)) ||
      sanitizePlainText(text, 180) ||
      `HTTP ${response.status}`;
    throw new Error(`Relayer /job check failed (${response.status}): ${errDetail}`);
  }

  const rawState = String(parsed.status ?? parsed.state ?? '').trim().toLowerCase();
  let status: RelayerJobState = 'unknown';
  if (
    rawState === 'confirmed' ||
    rawState === 'mined' ||
    rawState === 'succeeded' ||
    rawState === 'success'
  ) {
    status = 'confirmed';
  } else if (rawState === 'reverted') {
    status = 'reverted';
  } else if (rawState === 'failed' || rawState === 'error') {
    status = 'failed';
  } else if (rawState === 'timeout' || rawState === 'timed_out' || rawState === 'expired') {
    status = 'timeout';
  } else if (
    rawState === 'pending' ||
    rawState === 'submitted' ||
    rawState === 'in_flight' ||
    rawState === 'broadcast' ||
    rawState === 'queued' ||
    rawState === 'mining'
  ) {
    status = 'pending';
  }

  const rawRespHash =
    (typeof parsed.txHash === 'string' && parsed.txHash) ||
    (typeof parsed.transactionHash === 'string' && parsed.transactionHash) ||
    null;
  const parsedTxHash =
    rawRespHash && /^0x[0-9a-fA-F]{64}$/.test(rawRespHash) ? (rawRespHash as Hex) : txHash;

  let blockNumber: number | null = null;
  if (typeof parsed.blockNumber === 'number' && Number.isSafeInteger(parsed.blockNumber)) {
    blockNumber = parsed.blockNumber;
  } else if (typeof parsed.blockNumber === 'string' && /^\d+$/.test(parsed.blockNumber)) {
    const n = Number(parsed.blockNumber);
    if (Number.isSafeInteger(n)) blockNumber = n;
  }

  const rawErr =
    (typeof parsed.error === 'string' && sanitizePlainText(parsed.error, 200)) ||
    (typeof parsed.reason === 'string' && sanitizePlainText(parsed.reason, 200)) ||
    null;

  return {
    status,
    txHash: parsedTxHash,
    blockNumber,
    error: rawErr,
  };
}

/**
 * Fetch and validate a relayer's `GET /status` quote (relayerAddress, chainId, per-pool minFeeWei)
 * with strict timeout, 64 KiB body cap, `credentials: 'omit'`, and `referrerPolicy: 'no-referrer'`
 * (Audit UI-03 & B-04).
 */
export async function fetchRelayerStatus(relayerUrl: string): Promise<RelayerStatusQuote> {
  const statusUrl = deriveRelayerStatusUrl(relayerUrl);
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), RELAY_STATUS_TIMEOUT_MS);

  let response: Response;
  let text: string;
  try {
    response = await fetch(statusUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      mode: 'cors',
      signal: controller.signal,
    });
    text = await readResponseTextBounded(response, MAX_RELAYER_RESPONSE_BYTES);
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new Error('Relayer /status request timed out (10s).');
    }
    throw err;
  } finally {
    globalThis.clearTimeout(timer);
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  } catch {
    parsed = null;
  }

  if (!response.ok || !parsed) {
    const errDetail =
      (parsed && typeof parsed.error === 'string' && sanitizePlainText(parsed.error, 180)) ||
      sanitizePlainText(text, 180) ||
      `HTTP ${response.status}`;
    throw new Error(`Relayer /status failed (${response.status}): ${errDetail}`);
  }

  if (typeof parsed.relayerAddress !== 'string' || !isAddress(parsed.relayerAddress)) {
    throw new Error('Relayer /status returned an invalid relayerAddress.');
  }
  if (typeof parsed.chainId !== 'number' || !Number.isSafeInteger(parsed.chainId)) {
    throw new Error('Relayer /status returned an invalid chainId.');
  }

  const poolsRaw = Array.isArray(parsed.pools) ? parsed.pools : [];
  const pools: RelayerPoolQuote[] = [];
  for (const item of poolsRaw) {
    if (!item || typeof item !== 'object') continue;
    const p = item as Record<string, unknown>;
    if (typeof p.address !== 'string' || !isAddress(p.address)) continue;
    if (typeof p.denominationWei !== 'string' || !/^\d+$/.test(p.denominationWei)) continue;
    if (typeof p.minFeeWei !== 'string' || !/^\d+$/.test(p.minFeeWei)) continue;
    const denominationWei = BigInt(p.denominationWei);
    const minFeeWei = BigInt(p.minFeeWei);
    const rawLatestRoot =
      typeof p.latestRoot === 'string'
        ? p.latestRoot
        : typeof p.lastRoot === 'string'
          ? p.lastRoot
          : null;
    const latestRoot =
      rawLatestRoot && /^0x[0-9a-fA-F]{64}$/.test(rawLatestRoot)
        ? (rawLatestRoot as Hex)
        : null;
    pools.push({
      address: p.address as Address,
      denominationWei,
      minFeeWei,
      expectedProofBytes:
        typeof p.expectedProofBytes === 'number' && Number.isSafeInteger(p.expectedProofBytes)
          ? p.expectedProofBytes
          : null,
      relayable:
        typeof p.relayable === 'boolean' ? p.relayable : minFeeWei <= denominationWei,
      latestRoot,
    });
  }

  return {
    chainId: parsed.chainId,
    relayerAddress: parsed.relayerAddress as Address,
    healthy: parsed.healthy !== false,
    relayerFeeBps:
      typeof parsed.relayerFeeBps === 'number' && Number.isSafeInteger(parsed.relayerFeeBps)
        ? parsed.relayerFeeBps
        : null,
    pools,
  };
}

/**
 * Encode `StarkPool.withdraw(proof, root, nullifierHash, recipient, relayer, fee)` calldata
 * and package a portable JSON payload for relayers, Flashbots Protect, or offline CLI broadcast
 * (Audit PRIV-WEB-02).
 */
export function buildWithdrawalPayload(params: {
  chainId: number;
  poolAddress: Address;
  proof: WasmProveResult;
  recipient: Address;
  relayer: Address;
  feeWei: bigint;
}): WithdrawalCalldataPayload {
  const calldata = encodeFunctionData({
    abi: STARK_POOL_ABI,
    functionName: 'withdraw',
    args: [
      params.proof.proofHex,
      params.proof.root,
      params.proof.nullifierHash,
      params.recipient,
      params.relayer,
      params.feeWei,
    ],
  });

  return {
    version: 'zerocurve-withdraw-v0.1',
    chainId: params.chainId,
    poolAddress: params.poolAddress,
    to: params.poolAddress,
    function: 'withdraw(bytes,bytes32,bytes32,address,address,uint256)',
    calldata,
    args: {
      proof: params.proof.proofHex,
      root: params.proof.root,
      nullifierHash: params.proof.nullifierHash,
      recipient: params.recipient,
      relayer: params.relayer,
      fee: params.feeWei.toString(),
    },
    meta: {
      profile: params.proof.profile,
      proofBytes: params.proof.proofBytesLength,
      conjecturedSecurityBits: params.proof.securityBits,
      johnsonSecurityBits: params.proof.johnsonSecurityBits,
      bciks20SecurityBits: params.proof.bciks20SecurityBits,
      locallyVerified: params.proof.locallyVerified,
    },
  };
}

/**
 * Download the raw withdrawal proof + ABI calldata JSON using a generic filename
 * (`zerocurve-withdrawal-proof.json`) without leaking note/commitment/timestamp metadata.
 */
export function downloadWithdrawalPayloadJson(payload: WithdrawalCalldataPayload): void {
  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'zerocurve-withdrawal-proof.json';
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Submit a pre-computed STARK withdrawal payload to a user-configured HTTP/.onion relayer
 * without connecting any browser wallet (Audit PRIV-WEB-02, B-04, B-15, UI-07).
 *
 * Uses `credentials: 'omit'`, `referrerPolicy: 'no-referrer'`, 25s AbortController timeout,
 * 64 KiB bounded response read, and strict txHash/jobId validation.
 */
export async function submitToRelayerHttp(
  relayerUrl: string,
  payload: WithdrawalCalldataPayload,
): Promise<RelayerSubmitResponse> {
  const targetUrl = normalizeRelayerRelayUrl(relayerUrl);
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), RELAY_SUBMIT_TIMEOUT_MS);

  let response: Response;
  let text: string;
  try {
    response = await fetch(targetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      mode: 'cors',
      signal: controller.signal,
      body: JSON.stringify(payload),
    });
    text = await readResponseTextBounded(response, MAX_RELAYER_RESPONSE_BYTES);
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new Error('Relayer submission timed out (25s).');
    }
    throw err;
  } finally {
    globalThis.clearTimeout(timer);
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  } catch {
    parsed = null;
  }

  if (!response.ok) {
    const errDetail =
      (parsed && typeof parsed.error === 'string' && sanitizePlainText(parsed.error, 220)) ||
      (parsed && typeof parsed.message === 'string' && sanitizePlainText(parsed.message, 220)) ||
      sanitizePlainText(text, 220) ||
      `HTTP ${response.status}`;
    throw new Error(`Relayer rejected withdrawal (${response.status}): ${errDetail}`);
  }

  const rawHash =
    (parsed && typeof parsed.txHash === 'string' && parsed.txHash) ||
    (parsed && typeof parsed.transactionHash === 'string' && parsed.transactionHash) ||
    (parsed && typeof parsed.hash === 'string' && parsed.hash) ||
    null;

  const txHash =
    rawHash && /^0x[0-9a-fA-F]{64}$/.test(rawHash) ? (rawHash as Hex) : null;
  const rawJobId =
    parsed && (typeof parsed.jobId === 'string' || typeof parsed.id === 'string')
      ? String(parsed.jobId ?? parsed.id)
      : null;
  const jobId = rawJobId ? sanitizePlainText(rawJobId, 64) : null;

  return {
    txHash,
    jobId: jobId || null,
    statusMessage: txHash
      ? 'Relayer broadcast transaction; checking relayer /job status (0 receipt RPCs, 0 post-relay RPC burst).'
      : jobId
        ? `Relayer accepted withdrawal job (${jobId}).`
        : 'Relayer accepted withdrawal payload.',
  };
}
