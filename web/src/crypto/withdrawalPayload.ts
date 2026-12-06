import { encodeFunctionData, type Address, type Hex } from 'viem';
import { STARK_POOL_ABI } from '../abi/starkPool';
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
 * without connecting any browser wallet (Audit PRIV-WEB-02).
 *
 * Uses `credentials: 'omit'` and `referrerPolicy: 'no-referrer'` to strip cookies and referrer headers.
 */
export async function submitToRelayerHttp(
  relayerUrl: string,
  payload: WithdrawalCalldataPayload,
): Promise<RelayerSubmitResponse> {
  const cleanUrl = relayerUrl.trim();
  if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
    throw new Error('Relayer endpoint URL must start with http:// or https://');
  }

  const response = await fetch(cleanUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
    mode: 'cors',
    body: JSON.stringify(payload),
  });

  const text = await response.text();
  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  } catch {
    parsed = null;
  }

  if (!response.ok) {
    const errDetail =
      (parsed && typeof parsed.error === 'string' && parsed.error) ||
      (parsed && typeof parsed.message === 'string' && parsed.message) ||
      text.slice(0, 220) ||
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
  const jobId =
    parsed && (typeof parsed.jobId === 'string' || typeof parsed.id === 'string')
      ? String(parsed.jobId ?? parsed.id)
      : null;

  return {
    txHash,
    jobId,
    statusMessage: txHash
      ? 'Relayer broadcast transaction to Ethereum L1.'
      : jobId
        ? `Relayer accepted withdrawal job (${jobId}).`
        : 'Relayer accepted withdrawal payload.',
  };
}
