import { DEFAULT_PROOF_BYTES, EIP7825_MAX_TX_GAS } from './abi.js';

export interface FeeQuoteInput {
  denominationWei: bigint;
  estimatedGas: bigint;
  maxFeePerGas: bigint;
  relayerFeeBps: number;
  minFeeWeiFloor: bigint;
  gasPriceMultiplierBps: number;
}

export interface FeeQuote {
  estimatedGas: bigint;
  effectiveGasPriceWei: bigint;
  estimatedGasCostWei: bigint;
  serviceFeeWei: bigint;
  minFeeWei: bigint;
}

export interface FeeCheckResult {
  ok: boolean;
  requiredFeeWei: bigint;
  shortfallWei: bigint;
}

/**
 * Default conservative gas baseline for ZeroCurve v0.2 Ext6 STARK profiles:
 *   - 5/7/33/20 (124,124 B proof, L1 P2P-safe): ~11.17M actual gas / ~11.22M estimate -> 11.5M baseline
 *     (15% margined baseline = 13.225M, strictly under MAX_WITHDRAW_GAS = 14.5M and EIP-7825 = 16,777,216)
 */
export function baselineGasForProofBytes(
  proofBytes: number | null,
  override: bigint | null = null,
): bigint {
  if (override !== null) return override;
  if (proofBytes === DEFAULT_PROOF_BYTES || proofBytes === null) return 11_500_000n;
  return 12_500_000n;
}

/**
 * Compute the margined gas-limit baseline used for `/status` quotes so clients paying
 * the advertised `minFeeWei` satisfy the exact `gasBudget.gasLimit`-priced check on `/relay` (R2-01).
 */
export function marginedBaselineGasForProofBytes(
  proofBytes: number | null,
  maxWithdrawGas: bigint,
  override: bigint | null = null,
): bigint {
  const effectiveMax = maxWithdrawGas < EIP7825_MAX_TX_GAS ? maxWithdrawGas : EIP7825_MAX_TX_GAS;
  const base = baselineGasForProofBytes(proofBytes, override);
  const withMargin = (base * 115n + 99n) / 100n;
  return withMargin > effectiveMax ? effectiveMax : withMargin;
}

export function computeFeeQuote(input: FeeQuoteInput): FeeQuote {
  const effectiveGasPriceWei =
    (input.maxFeePerGas * BigInt(input.gasPriceMultiplierBps) + 9_999n) / 10_000n;
  const estimatedGasCostWei = input.estimatedGas * effectiveGasPriceWei;
  const serviceFeeWei = (input.denominationWei * BigInt(input.relayerFeeBps)) / 10_000n;
  const dynamicFloor = estimatedGasCostWei + serviceFeeWei;
  const minFeeWei =
    dynamicFloor > input.minFeeWeiFloor ? dynamicFloor : input.minFeeWeiFloor;

  return {
    estimatedGas: input.estimatedGas,
    effectiveGasPriceWei,
    estimatedGasCostWei,
    serviceFeeWei,
    minFeeWei,
  };
}

export function checkFeeSufficiency(offeredFeeWei: bigint, quote: FeeQuote): FeeCheckResult {
  if (offeredFeeWei >= quote.minFeeWei) {
    return { ok: true, requiredFeeWei: quote.minFeeWei, shortfallWei: 0n };
  }
  return {
    ok: false,
    requiredFeeWei: quote.minFeeWei,
    shortfallWei: quote.minFeeWei - offeredFeeWei,
  };
}

/**
 * Add a 15% safety margin on top of `estimateContractGas`, enforcing a strict ceiling
 * to protect the relayer against gas-griefing recipient contracts.
 */
export function computeGasLimitWithMargin(
  estimatedGas: bigint,
  maxWithdrawGas: bigint,
): { ok: true; gasLimit: bigint } | { ok: false; error: string } {
  const effectiveMax = maxWithdrawGas < EIP7825_MAX_TX_GAS ? maxWithdrawGas : EIP7825_MAX_TX_GAS;
  if (estimatedGas > effectiveMax) {
    return {
      ok: false,
      error: `Estimated withdrawal gas (${estimatedGas.toString()}) exceeds relayer maximum (${effectiveMax.toString()})`,
    };
  }
  const withMargin = (estimatedGas * 115n + 99n) / 100n;
  const gasLimit = withMargin > effectiveMax ? effectiveMax : withMargin;
  return { ok: true, gasLimit };
}
