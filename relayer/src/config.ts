import fs from 'node:fs';
import path from 'node:path';
import { getAddress, isAddress, type Address, type Hex } from 'viem';
import { ZERO_ADDRESS } from './abi.js';

export interface RelayerConfig {
  rpcUrl: string;
  privateKey: Hex;
  allowedPools: Address[];
  expectedChainId: number | null;
  host: string;
  port: number;
  relayerFeeBps: number;
  minFeeWei: bigint;
  gasPriceMultiplierBps: number;
  estimatedWithdrawGasOverride: bigint | null;
  maxWithdrawGas: bigint;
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

  const privateKey = parsePrivateKey(env.RELAYER_PRIVATE_KEY);
  const allowedPools = parseAllowedPools(env.ALLOWED_POOLS);

  const expectedChainId =
    env.CHAIN_ID && env.CHAIN_ID.trim() !== ''
      ? parseIntInRange(env.CHAIN_ID, 'CHAIN_ID', 1, 1, Number.MAX_SAFE_INTEGER)
      : null;

  const host = env.HOST?.trim() || '127.0.0.1';
  const port = parseIntInRange(env.PORT, 'PORT', 8787, 0, 65535);
  const relayerFeeBps = parseIntInRange(env.RELAYER_FEE_BPS, 'RELAYER_FEE_BPS', 50, 0, 10_000);
  const minFeeWei = parseBigIntNonNegative(env.MIN_FEE_WEI, 'MIN_FEE_WEI', 0n);
  const gasPriceMultiplierBps = parseIntInRange(
    env.GAS_PRICE_MULTIPLIER_BPS,
    'GAS_PRICE_MULTIPLIER_BPS',
    11_000,
    10_000,
    50_000,
  );

  const estimatedWithdrawGasOverride =
    env.ESTIMATED_WITHDRAW_GAS && env.ESTIMATED_WITHDRAW_GAS.trim() !== ''
      ? parseBigIntNonNegative(env.ESTIMATED_WITHDRAW_GAS, 'ESTIMATED_WITHDRAW_GAS', 9_500_000n)
      : null;

  const maxWithdrawGas = parseBigIntNonNegative(
    env.MAX_WITHDRAW_GAS,
    'MAX_WITHDRAW_GAS',
    15_000_000n,
  );
  if (maxWithdrawGas < 1_000_000n) {
    throw new Error('MAX_WITHDRAW_GAS must be at least 1,000,000');
  }

  const corsOrigins = parseCorsOrigins(env.CORS_ORIGINS);
  // Default 768 KiB: comfortably accommodates a full 5/7/34/20 WithdrawalCalldataPayload
  // (~485 KB including both args.proof and ABI calldata) while capping memory DoS strictly under 1 MB.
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
    privateKey,
    allowedPools,
    expectedChainId,
    host,
    port,
    relayerFeeBps,
    minFeeWei,
    gasPriceMultiplierBps,
    estimatedWithdrawGasOverride,
    maxWithdrawGas,
    corsOrigins,
    maxBodyBytes,
    rateLimitWindowMs,
    rateLimitGlobalMax,
    rateLimitPerClientMax,
  };
}
