import fs from 'node:fs';
import path from 'node:path';
import { getAddress, isAddress, type Address, type Hex } from 'viem';
import { EIP7825_MAX_TX_GAS, ZERO_ADDRESS } from './abi.js';

export const MAINNET_CHAIN_ID = 1;

export interface RelayerConfig {
  rpcUrl: string;
  privateRpcUrl: string | null;
  allowPublicMempoolMainnet: boolean;
  privateKey: Hex;
  allowedPools: Address[];
  expectedChainId: number | null;
  host: string;
  port: number;
  relayerFeeBps: number;
  minFeeWei: bigint;
  minPriorityFeeWei: bigint;
  gasPriceMultiplierBps: number;
  estimatedWithdrawGasOverride: bigint | null;
  maxWithdrawGas: bigint;
  localProofVerify: boolean;
  allowContractRecipients: boolean;
  minRootFreshnessMargin: number;
  failedNullifierTtlMs: number;
  inFlightNullifierTtlMs: number;
  statusCacheTtlMs: number;
  statusRateLimitGlobalMax: number;
  statusRateLimitPerClientMax: number;
  trustProxy: boolean;
  trustProxyHops: number;
  rpcTimeoutMs: number;
  txConfirmTimeoutMs: number;
  nonceStaleMs: number;
  shutdownGraceMs: number;
  corsOrigins: '*' | string[];
  maxBodyBytes: number;
  rateLimitWindowMs: number;
  rateLimitGlobalMax: number;
  rateLimitPerClientMax: number;
}

/**
 * Load `.env` from `cwd` into `env` without overwriting already-set environment variables.
 */
export function loadDotEnvFile(
  cwd: string = process.cwd(),
  env: Record<string, string | undefined> = process.env,
): void {
  const envPath = path.join(cwd, '.env');
  if (!fs.existsSync(envPath)) return;
  const content = fs.readFileSync(envPath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    if (!key || env[key] !== undefined) continue;
    let value = line.slice(eqIdx + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    env[key] = value;
  }
}

function parseIntInRange(
  raw: string | undefined,
  name: string,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`${name} must be a non-negative integer`);
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be between ${min} and ${max}`);
  }
  return n;
}

function parseBigIntNonNegative(
  raw: string | undefined,
  name: string,
  defaultValue: bigint,
): bigint {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`${name} must be a non-negative integer string in wei`);
  }
  return BigInt(trimmed);
}

function parsePrivateKey(raw: string | undefined): Hex {
  const clean = raw?.trim() ?? '';
  if (!/^0x[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error('RELAYER_PRIVATE_KEY must be a 32-byte 0x-prefixed hex private key');
  }
  if (/^0x0{64}$/.test(clean)) {
    throw new Error('RELAYER_PRIVATE_KEY cannot be the all-zero placeholder key');
  }
  return clean as Hex;
}

function parseAllowedPools(raw: string | undefined): Address[] {
  const clean = raw?.trim() ?? '';
  if (!clean) {
    throw new Error('ALLOWED_POOLS must contain at least one deployed StarkPool address');
  }
  const seen = new Set<string>();
  const pools: Address[] = [];
  for (const token of clean.split(',')) {
    const addr = token.trim();
    if (!addr) continue;
    if (!isAddress(addr)) {
      throw new Error(`Invalid Ethereum address in ALLOWED_POOLS: ${addr}`);
    }
    const checksummed = getAddress(addr);
    if (checksummed === ZERO_ADDRESS) {
      throw new Error('ALLOWED_POOLS cannot contain the zero address');
    }
    const key = checksummed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      pools.push(checksummed);
    }
  }
  if (pools.length === 0) {
    throw new Error('ALLOWED_POOLS must contain at least one valid StarkPool address');
  }
  return pools;
}

function parseBooleanFlag(
  raw: string | undefined,
  name: string,
  defaultValue: boolean,
): boolean {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  throw new Error(`${name} must be a boolean ('true' or 'false')`);
}

function parseOptionalHttpUrl(raw: string | undefined, name: string): string | null {
  const clean = raw?.trim() ?? '';
  if (!clean) return null;
  let parsed: URL;
  try {
    parsed = new URL(clean);
  } catch {
    throw new Error(`${name} must be a valid http:// or https:// URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${name} must start with http:// or https://`);
  }
  return clean;
}

/**
 * OPUS2-03: Fail closed on Ethereum Mainnet (chainId=1) unless a revert-protected private builder
 * RPC (`PRIVATE_RPC_URL`) is configured or the operator explicitly opts in via
 * `ALLOW_PUBLIC_MEMPOOL_MAINNET=true`. Prevents ~4.97M gas EIP-7623 early-revert drain.
 */
export function assertMainnetRevertProtection(
  chainId: number,
  privateRpcUrl: string | null,
  allowPublicMempoolMainnet: boolean,
): void {
  if (chainId === MAINNET_CHAIN_ID && !privateRpcUrl && !allowPublicMempoolMainnet) {
    throw new Error(
      'Mainnet (chainId=1) requires PRIVATE_RPC_URL (revert-protected builder such as Flashbots Protect or MEV-Blocker) to prevent EIP-7623 ~4.97M early-revert gas drain (OPUS2-03). Set PRIVATE_RPC_URL or explicitly opt in with ALLOW_PUBLIC_MEMPOOL_MAINNET=true.',
    );
  }
}

function parseCorsOrigins(raw: string | undefined): '*' | string[] {
  const clean = raw?.trim();
  if (!clean || clean === '*') return '*';
  const origins = clean
    .split(',')
    .map((o) => o.trim().replace(/\/+$/, ''))
    .filter((o) => o.length > 0);
  if (origins.length === 0 || origins.includes('*')) return '*';
  return origins;
}

export function parseConfigFromEnv(
  env: Record<string, string | undefined> = process.env,
): RelayerConfig {
  const rpcUrl = env.RPC_URL?.trim() ?? '';
  if (!rpcUrl.startsWith('http://') && !rpcUrl.startsWith('https://')) {
    throw new Error('RPC_URL must start with http:// or https://');
  }

  const privateRpcUrl = parseOptionalHttpUrl(env.PRIVATE_RPC_URL, 'PRIVATE_RPC_URL');
  const allowPublicMempoolMainnet = parseBooleanFlag(
    env.ALLOW_PUBLIC_MEMPOOL_MAINNET,
    'ALLOW_PUBLIC_MEMPOOL_MAINNET',
    false,
  );

  const privateKey = parsePrivateKey(env.RELAYER_PRIVATE_KEY);
  const allowedPools = parseAllowedPools(env.ALLOWED_POOLS);

  const expectedChainId =
    env.CHAIN_ID && env.CHAIN_ID.trim() !== ''
      ? parseIntInRange(env.CHAIN_ID, 'CHAIN_ID', 1, 1, Number.MAX_SAFE_INTEGER)
      : null;

  if (expectedChainId !== null) {
    assertMainnetRevertProtection(expectedChainId, privateRpcUrl, allowPublicMempoolMainnet);
  }

  const host = env.HOST?.trim() || '127.0.0.1';
  const port = parseIntInRange(env.PORT, 'PORT', 8787, 0, 65535);
  const relayerFeeBps = parseIntInRange(env.RELAYER_FEE_BPS, 'RELAYER_FEE_BPS', 50, 0, 10_000);
  const minFeeWei = parseBigIntNonNegative(env.MIN_FEE_WEI, 'MIN_FEE_WEI', 0n);
  const minPriorityFeeWei = parseBigIntNonNegative(
    env.MIN_PRIORITY_FEE_WEI,
    'MIN_PRIORITY_FEE_WEI',
    100_000_000n,
  );
  const gasPriceMultiplierBps = parseIntInRange(
    env.GAS_PRICE_MULTIPLIER_BPS,
    'GAS_PRICE_MULTIPLIER_BPS',
    11_000,
    10_000,
    50_000,
  );

  const estimatedWithdrawGasOverride =
    env.ESTIMATED_WITHDRAW_GAS && env.ESTIMATED_WITHDRAW_GAS.trim() !== ''
      ? parseBigIntNonNegative(env.ESTIMATED_WITHDRAW_GAS, 'ESTIMATED_WITHDRAW_GAS', 11_500_000n)
      : null;

  const maxWithdrawGas = parseBigIntNonNegative(
    env.MAX_WITHDRAW_GAS,
    'MAX_WITHDRAW_GAS',
    14_500_000n,
  );
  if (maxWithdrawGas < 1_000_000n) {
    throw new Error('MAX_WITHDRAW_GAS must be at least 1,000,000');
  }
  if (maxWithdrawGas > EIP7825_MAX_TX_GAS) {
    throw new Error(
      `MAX_WITHDRAW_GAS must not exceed EIP-7825 per-transaction gas cap (${EIP7825_MAX_TX_GAS.toString()})`,
    );
  }

  // R3-04 / G4-01: Local <2ms WASM STARK proof pre-verification before strict quota & eth_call (default: true)
  const localProofVerify = parseBooleanFlag(
    env.LOCAL_PROOF_VERIFY,
    'LOCAL_PROOF_VERIFY',
    true,
  );

  // R2-01: Reject contract recipients & EIP-7702 delegated EOAs by default
  const allowContractRecipients = parseBooleanFlag(
    env.ALLOW_CONTRACT_RECIPIENTS,
    'ALLOW_CONTRACT_RECIPIENTS',
    false,
  );

  // R2-01: Reject proofs referencing the oldest N slots of the 100-root ring buffer (default: 5)
  const minRootFreshnessMargin = parseIntInRange(
    env.MIN_ROOT_FRESHNESS_MARGIN,
    'MIN_ROOT_FRESHNESS_MARGIN',
    5,
    0,
    99,
  );

  // R2-01: Quarantine reverted/failed nullifiers in memory (default: 1 hour)
  const failedNullifierTtlMs = parseIntInRange(
    env.FAILED_NULLIFIER_TTL_MS,
    'FAILED_NULLIFIER_TTL_MS',
    3_600_000,
    1_000,
    86_400_000,
  );

  // R2-05: In-flight nullifier hold ceiling while awaiting confirmation (default: 10 minutes)
  const inFlightNullifierTtlMs = parseIntInRange(
    env.IN_FLIGHT_NULLIFIER_TTL_MS,
    'IN_FLIGHT_NULLIFIER_TTL_MS',
    600_000,
    10_000,
    86_400_000,
  );

  // R2-06: Cache /status chain quotes in memory (default: 10 seconds)
  const statusCacheTtlMs = parseIntInRange(
    env.STATUS_CACHE_TTL_MS,
    'STATUS_CACHE_TTL_MS',
    10_000,
    0,
    300_000,
  );

  // R2-06: Dedicated rate limits for GET /status & GET /health
  const statusRateLimitGlobalMax = parseIntInRange(
    env.STATUS_RATE_LIMIT_GLOBAL_MAX,
    'STATUS_RATE_LIMIT_GLOBAL_MAX',
    120,
    1,
    100_000,
  );
  const statusRateLimitPerClientMax = parseIntInRange(
    env.STATUS_RATE_LIMIT_PER_CLIENT_MAX,
    'STATUS_RATE_LIMIT_PER_CLIENT_MAX',
    30,
    0,
    10_000,
  );

  // R2-06 / OPUS-02: Only honor X-Forwarded-For for ephemeral HMAC bucketing when explicitly enabled
  // behind trusted reverse proxy hop(s); reads rightmost untrusted hop (never leftmost spoofable value).
  const trustProxy = parseBooleanFlag(env.TRUST_PROXY, 'TRUST_PROXY', false);
  const trustProxyHops = parseIntInRange(env.TRUST_PROXY_HOPS, 'TRUST_PROXY_HOPS', 1, 1, 16);

  // B-01 / B-08: Explicit per-call RPC timeout (default: 12 seconds)
  const rpcTimeoutMs = parseIntInRange(
    env.RPC_TIMEOUT_MS,
    'RPC_TIMEOUT_MS',
    12_000,
    1_000,
    60_000,
  );

  // B-02 / R2-05: Bounded receipt confirmation timeout & nonce staleness reconciliation window
  const txConfirmTimeoutMs = parseIntInRange(
    env.TX_CONFIRM_TIMEOUT_MS,
    'TX_CONFIRM_TIMEOUT_MS',
    120_000,
    5_000,
    600_000,
  );
  const nonceStaleMs = parseIntInRange(
    env.NONCE_STALE_MS,
    'NONCE_STALE_MS',
    60_000,
    5_000,
    600_000,
  );

  // B-01 / B-07: Graceful shutdown drain window for active HTTP/broadcast work
  const shutdownGraceMs = parseIntInRange(
    env.SHUTDOWN_GRACE_MS,
    'SHUTDOWN_GRACE_MS',
    15_000,
    500,
    60_000,
  );

  const corsOrigins = parseCorsOrigins(env.CORS_ORIGINS);
  // Default 768 KiB: comfortably accommodates a full 5/7/33/20 WithdrawalCalldataPayload
  // (~498 KB including both args.proof and ABI calldata) while capping memory DoS strictly under 1 MB.
  const maxBodyBytes = parseIntInRange(
    env.MAX_BODY_BYTES,
    'MAX_BODY_BYTES',
    786_432,
    1024,
    2 * 1024 * 1024,
  );

  const rateLimitWindowMs = parseIntInRange(
    env.RATE_LIMIT_WINDOW_MS,
    'RATE_LIMIT_WINDOW_MS',
    60_000,
    1000,
    3_600_000,
  );
  const rateLimitGlobalMax = parseIntInRange(
    env.RATE_LIMIT_GLOBAL_MAX,
    'RATE_LIMIT_GLOBAL_MAX',
    60,
    1,
    100_000,
  );
  const rateLimitPerClientMax = parseIntInRange(
    env.RATE_LIMIT_PER_CLIENT_MAX,
    'RATE_LIMIT_PER_CLIENT_MAX',
    10,
    0,
    10_000,
  );

  return {
    rpcUrl,
    privateRpcUrl,
    allowPublicMempoolMainnet,
    privateKey,
    allowedPools,
    expectedChainId,
    host,
    port,
    relayerFeeBps,
    minFeeWei,
    minPriorityFeeWei,
    gasPriceMultiplierBps,
    estimatedWithdrawGasOverride,
    maxWithdrawGas,
    localProofVerify,
    allowContractRecipients,
    minRootFreshnessMargin,
    failedNullifierTtlMs,
    inFlightNullifierTtlMs,
    statusCacheTtlMs,
    statusRateLimitGlobalMax,
    statusRateLimitPerClientMax,
    trustProxy,
    trustProxyHops,
    rpcTimeoutMs,
    txConfirmTimeoutMs,
    nonceStaleMs,
    shutdownGraceMs,
    corsOrigins,
    maxBodyBytes,
    rateLimitWindowMs,
    rateLimitGlobalMax,
    rateLimitPerClientMax,
  };
}
