import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Address, Hex } from 'viem';
import {
  DEFAULT_PROOF_BYTES,
  MAX_L1_P2P_TX_BYTES,
  PROTOCOL_VERSION,
  RELAYER_VERSION,
} from './abi.js';
import type { GasPriceSnapshot, RelayerChainClient } from './chain.js';
import type { RelayerConfig } from './config.js';
import {
  baselineGasForProofBytes,
  checkFeeSufficiency,
  computeFeeQuote,
  computeGasLimitWithMargin,
  marginedBaselineGasForProofBytes,
} from './fees.js';
import {
  createWasmLocalVerifier,
  type LocalProofVerifier,
} from './localVerifier.js';
import type { PrivacyLogger } from './logger.js';
import {
  EphemeralNullifierGuard,
  EphemeralRecipientGuard,
  NonceQueue,
} from './queue.js';
import { normalizeClientIpForBucket, PrivacyRateLimiter } from './rateLimit.js';
import { validateRelayPayload } from './validation.js';

export interface RelayerServerDeps {
  config: RelayerConfig;
  chain: RelayerChainClient;
  logger: PrivacyLogger;
  rateLimiter?: PrivacyRateLimiter;
  malformedRateLimiter?: PrivacyRateLimiter;
  statusRateLimiter?: PrivacyRateLimiter;
  jobRateLimiter?: PrivacyRateLimiter;
  nonceQueue?: NonceQueue;
  nullifierGuard?: EphemeralNullifierGuard;
  recipientGuard?: EphemeralRecipientGuard;
  /** Optional local STARK proof verifier override (defaults to WASM `verify_proof_bytes` when `config.localProofVerify` is true). */
  localProofVerifier?: LocalProofVerifier | null;
  now?: () => number;
}

export interface RelayerServerHandle {
  server: http.Server;
  start(): Promise<{ host: string; port: number; url: string }>;
  close(): Promise<void>;
}

interface CachedStatusSnapshot {
  fetchedAt: number;
  body: Record<string, unknown>;
}

interface RecentJobRecord {
  status: 'pending' | 'confirmed' | 'reverted' | 'timeout';
  blockNumber: string | null;
  updatedAt: number;
}

const TX_HASH_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
const MAX_RECENT_JOBS = 2_048;
const RECENT_JOB_TTL_MS = 30 * 60 * 1_000;

class BodyTooLargeError extends Error {
  constructor() {
    super('Request body exceeds maximum allowed size');
  }
}

class InvalidJsonError extends Error {
  constructor() {
    super('Malformed JSON request body');
  }
}

function resolveCorsOrigin(
  requestOrigin: string | undefined,
  allowed: '*' | string[],
): string | null {
  if (allowed === '*') return '*';
  if (!requestOrigin) return null;
  const normalized = requestOrigin.trim().replace(/\/+$/, '');
  return allowed.includes(normalized) ? normalized : null;
}

/**
 * Derive an ephemeral rate-limit key without ever storing or logging raw IP addresses (R2-06 / OPUS-02).
 * Only honors `X-Forwarded-For` when `trustProxy` is explicitly enabled behind trusted reverse proxy hop(s),
 * reading the rightmost untrusted hop (`parts[max(0, len - trustProxyHops)]`) rather than the spoofable
 * leftmost value, and normalizing IPv4-mapped IPv6 and pure IPv6 `/64` prefixes.
 */
export function extractEphemeralClientKey(
  req: IncomingMessage,
  trustProxy: boolean,
  trustProxyHops = 1,
): string | undefined {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    const raw = Array.isArray(xff) ? xff.join(',') : xff;
    if (typeof raw === 'string') {
      const parts = raw
        .split(',')
        .map((part) => part.trim())
        .filter((part) => part.length > 0);
      if (parts.length > 0) {
        const hops = Math.max(1, Math.floor(trustProxyHops));
        const idx = Math.max(0, parts.length - hops);
        const selected = parts[idx];
        if (selected && selected.length <= 64) {
          return normalizeClientIpForBucket(selected);
        }
      }
    }
  }
  const remote = req.socket.remoteAddress;
  return remote ? normalizeClientIpForBucket(remote) : undefined;
}

function applySecurityAndCorsHeaders(
  req: IncomingMessage,
  res: ServerResponse,
  corsOrigins: '*' | string[],
): void {
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");

  const originHeader =
    typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
  const allowedOrigin = resolveCorsOrigin(originHeader, corsOrigins);
  if (allowedOrigin) {
    res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');
    res.setHeader('Access-Control-Max-Age', '86400');
    if (allowedOrigin !== '*') {
      res.setHeader('Vary', 'Origin');
    }
  }
}

function sendJson(
  req: IncomingMessage,
  res: ServerResponse,
  corsOrigins: '*' | string[],
  statusCode: number,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): void {
  if (res.writableEnded || res.destroyed) return;
  applySecurityAndCorsHeaders(req, res, corsOrigins);
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      res.setHeader(key, value);
    }
  }
  const payload = JSON.stringify(body);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(payload));
  res.end(payload);
}

function readJsonBodyStrict(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const contentLengthHeader = req.headers['content-length'];
    if (typeof contentLengthHeader === 'string' && /^\d+$/.test(contentLengthHeader.trim())) {
      const declared = Number(contentLengthHeader.trim());
      if (declared > maxBytes) {
        req.resume();
        reject(new BodyTooLargeError());
        return;
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        req.pause();
        req.resume();
        fail(new BodyTooLargeError());
        return;
      }
      chunks.push(chunk);
    });

    req.on('error', () => {
      fail(new InvalidJsonError());
    });

    req.on('aborted', () => {
      fail(new InvalidJsonError());
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        if (!text.trim()) {
          reject(new InvalidJsonError());
          return;
        }
        resolve(JSON.parse(text));
      } catch {
        reject(new InvalidJsonError());
      }
    });
  });
}

function normalizePath(rawUrl: string | undefined): string {
  if (!rawUrl) return '/';
  const qIdx = rawUrl.indexOf('?');
  const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  return pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
}

export function createRelayerServer(deps: RelayerServerDeps): RelayerServerHandle {
  const { config, chain, logger } = deps;
  const nowFn = deps.now ?? (() => Date.now());

  const rateLimiter =
    deps.rateLimiter ??
    new PrivacyRateLimiter({
      windowMs: config.rateLimitWindowMs,
      globalMax: config.rateLimitGlobalMax,
      perClientMax: config.rateLimitPerClientMax,
      now: nowFn,
    });

  // OPUS-02: Separate generous cheap HTTP-abuse limiter applied before body parsing so
  // malformed junk floods cannot consume the strict `/relay` RPC/simulation quota for honest users.
  const malformedRateLimiter =
    deps.malformedRateLimiter ??
    new PrivacyRateLimiter({
      windowMs: config.rateLimitWindowMs,
      globalMax: Math.max(config.rateLimitGlobalMax * 10, 600),
      perClientMax: config.rateLimitPerClientMax > 0 ? config.rateLimitPerClientMax * 4 : 0,
      now: nowFn,
    });

  const statusRateLimiter =
    deps.statusRateLimiter ??
    new PrivacyRateLimiter({
      windowMs: config.rateLimitWindowMs,
      globalMax: config.statusRateLimitGlobalMax,
      perClientMax: config.statusRateLimitPerClientMax,
      now: nowFn,
    });

  // G4-03 / OPUS2-04: Dedicated lightweight limiter for zero-RPC O(1) GET /job/:txHash lookups
  // so withdrawal polling cannot exhaust GET /status fee-quote quota.
  const jobRateLimiter =
    deps.jobRateLimiter ??
    new PrivacyRateLimiter({
      windowMs: config.rateLimitWindowMs,
      globalMax: Math.max(config.statusRateLimitGlobalMax * 5, 600),
      perClientMax:
        config.statusRateLimitPerClientMax > 0
          ? Math.max(config.statusRateLimitPerClientMax * 4, 120)
          : 0,
      now: nowFn,
    });

  const nonceQueue =
    deps.nonceQueue ??
    new NonceQueue({
      nonceStaleMs: config.nonceStaleMs,
      now: nowFn,
    });

  const nullifierGuard = deps.nullifierGuard ?? new EphemeralNullifierGuard({ now: nowFn });
  const recipientGuard = deps.recipientGuard ?? new EphemeralRecipientGuard({ now: nowFn });
  const localProofVerifier: LocalProofVerifier | null =
    deps.localProofVerifier !== undefined
      ? deps.localProofVerifier
      : config.localProofVerify
        ? createWasmLocalVerifier()
        : null;

  // OPUS-03: Ephemeral FIFO-bounded in-memory map of txHashes broadcast ONLY by this relayer
  const recentJobs = new Map<Hex, RecentJobRecord>();

  const pruneExpiredJobs = (now: number): void => {
    for (const [hash, entry] of recentJobs) {
      if (now - entry.updatedAt >= RECENT_JOB_TTL_MS) {
        recentJobs.delete(hash);
      }
    }
  };

  const recordJobStatus = (
    txHash: Hex,
    status: RecentJobRecord['status'],
    blockNumber: string | null,
  ): void => {
    const key = txHash.toLowerCase() as Hex;
    const now = nowFn();
    if (!recentJobs.has(key) && recentJobs.size >= MAX_RECENT_JOBS) {
      pruneExpiredJobs(now);
      if (recentJobs.size >= MAX_RECENT_JOBS) {
        const oldestKey = recentJobs.keys().next().value;
        if (oldestKey !== undefined) {
          recentJobs.delete(oldestKey);
        }
      }
    }
    recentJobs.delete(key);
    recentJobs.set(key, { status, blockNumber, updatedAt: now });
  };

  let statusCache: CachedStatusSnapshot | null = null;
  let statusInFlight: Promise<Record<string, unknown>> | null = null;
  let isClosing = false;
  const activeBackgroundTasks = new Set<Promise<void>>();

  const buildFreshStatusPayload = async (): Promise<Record<string, unknown>> => {
    const poolList = Array.from(chain.allowedPools.values());
    const [gasPrices, balanceWei, latestRoots] = await Promise.all([
      chain.getGasPrices(),
      chain.getRelayerBalance(),
      Promise.all(poolList.map((pool) => chain.getLastRoot(pool.address))),
    ]);

    const pools = poolList.map((pool, idx) => {
      const baselineGas = baselineGasForProofBytes(
        pool.expectedProofBytes,
        config.estimatedWithdrawGasOverride,
      );
      // R2-01: Quote against margined gasLimit so clients paying advertised minFeeWei pass exact /relay fee checks
      const quotedGasLimit = marginedBaselineGasForProofBytes(
        pool.expectedProofBytes,
        config.maxWithdrawGas,
        config.estimatedWithdrawGasOverride,
      );
      const quote = computeFeeQuote({
        denominationWei: pool.denominationWei,
        estimatedGas: quotedGasLimit,
        maxFeePerGas: gasPrices.maxFeePerGas,
        relayerFeeBps: config.relayerFeeBps,
        minFeeWeiFloor: config.minFeeWei,
        gasPriceMultiplierBps: config.gasPriceMultiplierBps,
      });
      return {
        address: pool.address,
        denominationWei: pool.denominationWei.toString(),
        verifierAddress: pool.verifierAddress,
        expectedProofBytes: pool.expectedProofBytes,
        latestRoot: latestRoots[idx],
        estimatedGas: baselineGas.toString(),
        gasLimit: quotedGasLimit.toString(),
        estimatedGasCostWei: quote.estimatedGasCostWei.toString(),
        serviceFeeWei: quote.serviceFeeWei.toString(),
        minFeeWei: quote.minFeeWei.toString(),
        // R2-08: Explicit relayability flag when L1 gas pushes minFeeWei above pool denomination
        relayable: quote.minFeeWei <= pool.denominationWei,
      };
    });

    const minGasCostForDefault =
      marginedBaselineGasForProofBytes(
        DEFAULT_PROOF_BYTES,
        config.maxWithdrawGas,
        config.estimatedWithdrawGasOverride,
      ) * gasPrices.maxFeePerGas;

    return {
      status: 'ok',
      version: RELAYER_VERSION,
      protocolVersion: PROTOCOL_VERSION,
      chainId: chain.chainId,
      relayerAddress: chain.relayerAddress,
      relayerFeeBps: config.relayerFeeBps,
      minFeeWei: config.minFeeWei.toString(),
      maxFeePerGasWei: gasPrices.maxFeePerGas.toString(),
      maxPriorityFeePerGasWei: gasPrices.maxPriorityFeePerGas.toString(),
      maxWithdrawGas: config.maxWithdrawGas.toString(),
      maxL1TxBytes: MAX_L1_P2P_TX_BYTES,
      maxBodyBytes: config.maxBodyBytes,
      localProofVerify: localProofVerifier !== null,
      allowContractRecipients: config.allowContractRecipients,
      minRootFreshnessMargin: config.minRootFreshnessMargin,
      revertProtectedBuilder: Boolean(config.privateRpcUrl),
      healthy: balanceWei >= minGasCostForDefault,
      pools,
      endpoints: {
        status: '/status',
        relay: '/relay',
        job: '/job/{txHash}',
      },
      privacy: {
        zeroIpLogging: true,
        referrerPolicy: 'no-referrer',
      },
    };
  };

  const getCachedStatusPayload = async (): Promise<Record<string, unknown>> => {
    const now = nowFn();
    if (
      config.statusCacheTtlMs > 0 &&
      statusCache !== null &&
      now - statusCache.fetchedAt < config.statusCacheTtlMs
    ) {
      return statusCache.body;
    }

    if (!statusInFlight) {
      statusInFlight = buildFreshStatusPayload()
        .then((body) => {
          if (config.statusCacheTtlMs > 0) {
            statusCache = { fetchedAt: nowFn(), body };
          }
          return body;
        })
        .finally(() => {
          statusInFlight = null;
        });
    }

    return statusInFlight;
  };

  const trackBroadcastConfirmation = (
    txHash: Hex,
    nonce: number,
    poolAddress: string,
    nullifierHash: string,
    recipient: Address,
  ): void => {
    recordJobStatus(txHash, 'pending', null);

    const task = (async () => {
      try {
        const outcome = await chain.waitForReceipt(txHash, config.txConfirmTimeoutMs);
        if (isClosing) return;

        if (outcome?.status === 'success') {
          recordJobStatus(
            txHash,
            'confirmed',
            outcome.blockNumber !== undefined ? outcome.blockNumber.toString() : null,
          );
          nonceQueue.markConfirmed(nonce);
          nullifierGuard.markConfirmed(poolAddress, nullifierHash, config.failedNullifierTtlMs);
          return;
        }

        if (outcome?.status === 'reverted') {
          recordJobStatus(
            txHash,
            'reverted',
            outcome.blockNumber !== undefined ? outcome.blockNumber.toString() : null,
          );
          nonceQueue.markConfirmed(nonce);
          nullifierGuard.quarantine(poolAddress, nullifierHash, config.failedNullifierTtlMs);
          // G4-04: Only quarantine recipient if post-revert bytecode is non-empty (proving a
          // CREATE2/EIP-7702 recipient-code TOCTOU), not innocent EOAs on unrelated reverts.
          try {
            if ((await chain.getAddressCode(recipient)) !== '0x') {
              recipientGuard.quarantine(recipient, config.failedNullifierTtlMs);
            }
          } catch {
            // Do not quarantine an innocent EOA on an inconclusive RPC lookup
          }
          logger.warn('relay_tx_reverted', {
            poolAddress,
            reason: 'onchain_revert_quarantined',
          });
          return;
        }

        // Timed out without confirmation: mark job timeout and serialize nonce reconciliation (G4-06 / G4-07)
        recordJobStatus(txHash, 'timeout', null);
        try {
          await nonceQueue.runExclusive(async () => {
            const [pending, latest] = await Promise.all([
              chain.getPendingNonce(),
              chain.getLatestNonce(),
            ]);
            await nonceQueue.markTimedOutSafe(nonce, txHash, pending, latest, (hash) =>
              chain.getTransactionByHash(hash),
            );
          });
        } catch {
          // Next submission will reconcile safely via resolveNextNonceSafe
        }
        nullifierGuard.quarantine(poolAddress, nullifierHash, config.failedNullifierTtlMs);
        logger.warn('relay_tx_unconfirmed', {
          poolAddress,
          reason: 'confirm_timeout_reconciled',
        });
      } catch {
        // B-01: Never allow background receipt tracking to emit unhandledRejection
        logger.error('relay_receipt_watch_error', {
          poolAddress,
          reason: 'receipt_watch_failed',
        });
      }
    })();

    activeBackgroundTasks.add(task);
    void task.finally(() => {
      activeBackgroundTasks.delete(task);
    });
  };

  const handleStatus = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const ephemeralClientKey =
      config.statusRateLimitPerClientMax > 0
        ? extractEphemeralClientKey(req, config.trustProxy, config.trustProxyHops)
        : undefined;
    const rateDecision = statusRateLimiter.consume(ephemeralClientKey);
    if (!rateDecision.allowed) {
      logger.warn('status_rejected', { statusCode: 429, reason: 'rate_limited' });
      sendJson(
        req,
        res,
        config.corsOrigins,
        429,
        { error: 'Status rate limit exceeded; please retry shortly' },
        { 'Retry-After': String(rateDecision.retryAfterSeconds) },
      );
      return;
    }

    try {
      const body = await getCachedStatusPayload();
      sendJson(req, res, config.corsOrigins, 200, body);
    } catch {
      logger.error('status_rpc_error', { statusCode: 503, reason: 'rpc_unavailable' });
      sendJson(req, res, config.corsOrigins, 503, {
        error: 'Relayer upstream RPC temporarily unavailable',
      });
    }
  };

  const handleJobStatus = (
    req: IncomingMessage,
    res: ServerResponse,
    rawTxHash: string,
  ): void => {
    if (!TX_HASH_HEX_RE.test(rawTxHash)) {
      sendJson(req, res, config.corsOrigins, 400, {
        error: 'Invalid transaction hash; expected 32-byte 0x-prefixed hex',
      });
      return;
    }

    const ephemeralClientKey =
      config.statusRateLimitPerClientMax > 0
        ? extractEphemeralClientKey(req, config.trustProxy, config.trustProxyHops)
        : undefined;
    const rateDecision = jobRateLimiter.consume(ephemeralClientKey);
    if (!rateDecision.allowed) {
      logger.warn('job_status_rejected', { statusCode: 429, reason: 'rate_limited' });
      sendJson(
        req,
        res,
        config.corsOrigins,
        429,
        { error: 'Job status rate limit exceeded; please retry shortly' },
        { 'Retry-After': String(rateDecision.retryAfterSeconds) },
      );
      return;
    }

    const normalizedHash = rawTxHash.toLowerCase() as Hex;
    const entry = recentJobs.get(normalizedHash);
    if (!entry || nowFn() - entry.updatedAt >= RECENT_JOB_TTL_MS) {
      if (entry) {
        recentJobs.delete(normalizedHash);
      }
      sendJson(req, res, config.corsOrigins, 200, {
        txHash: normalizedHash,
        status: 'unknown',
      });
      return;
    }

    const body: Record<string, unknown> = {
      txHash: normalizedHash,
      status: entry.status,
    };
    if (entry.blockNumber !== null) {
      body.blockNumber = entry.blockNumber;
    }
    sendJson(req, res, config.corsOrigins, 200, body);
  };

  const handleRelay = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (isClosing) {
      sendJson(req, res, config.corsOrigins, 503, {
        error: 'Relayer is shutting down; please retry on another relayer',
      });
      return;
    }

    // Ephemeral rate-limit key: normalized & hashed under a rotating random salt, never stored or logged.
    const ephemeralSocketKey =
      config.rateLimitPerClientMax > 0
        ? extractEphemeralClientKey(req, config.trustProxy, config.trustProxyHops)
        : undefined;

    // OPUS-02: Cheap pre-parse HTTP-abuse bucket (4x per-client, 10x global) protects body parsing
    // without letting malformed junk floods exhaust the strict `/relay` RPC/simulation quota.
    const preParseDecision = malformedRateLimiter.consume(ephemeralSocketKey);
    if (!preParseDecision.allowed) {
      logger.warn('relay_rejected', { statusCode: 429, reason: 'rate_limited_preparse' });
      sendJson(
        req,
        res,
        config.corsOrigins,
        429,
        { error: 'Rate limit exceeded; please retry shortly' },
        { 'Retry-After': String(preParseDecision.retryAfterSeconds) },
      );
      return;
    }

    const contentType = req.headers['content-type'] ?? '';
    if (!contentType.toLowerCase().startsWith('application/json')) {
      logger.warn('relay_rejected', { statusCode: 415, reason: 'invalid_content_type' });
      sendJson(req, res, config.corsOrigins, 415, {
        error: 'Content-Type must be application/json',
      });
      return;
    }

    let rawBody: unknown;
    try {
      rawBody = await readJsonBodyStrict(req, config.maxBodyBytes);
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        logger.warn('relay_rejected', { statusCode: 413, reason: 'body_too_large' });
        sendJson(req, res, config.corsOrigins, 413, {
          error: `Request body exceeds maximum size of ${config.maxBodyBytes} bytes`,
        });
        return;
      }
      logger.warn('relay_rejected', { statusCode: 400, reason: 'invalid_json' });
      sendJson(req, res, config.corsOrigins, 400, {
        error: 'Malformed JSON request body',
      });
      return;
    }

    // 1. Strict schema, pool allowlist, relayer binding, proof length & calldata check (0 RPC calls, R2-06 / OPUS-02)
    const validated = validateRelayPayload(rawBody, {
      chainId: chain.chainId,
      relayerAddress: chain.relayerAddress,
      allowedPools: chain.allowedPools,
    });
    if (!validated.ok) {
      logger.warn('relay_rejected', { statusCode: 400, reason: validated.reason });
      sendJson(req, res, config.corsOrigins, 400, { error: validated.error });
      return;
    }
    const relayReq = validated.data;

    // 1b. Zero-RPC static fee floor check BEFORE consuming strict `/relay` rate-limit quota (OPUS-02)
    const staticServiceFeeWei =
      (relayReq.pool.denominationWei * BigInt(config.relayerFeeBps)) / 10_000n;
    const staticMinFeeWei =
      staticServiceFeeWei > config.minFeeWei ? staticServiceFeeWei : config.minFeeWei;
    if (relayReq.feeWei < staticMinFeeWei) {
      logger.warn('relay_rejected', {
        statusCode: 400,
        reason: 'underpaid_fee_static',
        poolAddress: relayReq.poolAddress,
      });
      sendJson(req, res, config.corsOrigins, 400, {
        error: `Relayer fee too low: minimum required is ${staticMinFeeWei.toString()} wei`,
        minFeeWei: staticMinFeeWei.toString(),
      });
      return;
    }

    // 1c. R3-04 / G4-01 / G4V2-02: Local WASM STARK proof pre-verification (< 1 ms typical/junk,
    //     ~5-6 ms worst-case PoW-passing invalid) BEFORE recipient quarantine lookup (closing the
    //     unauthenticated quarantine oracle), strict `/relay` rate-limit bucket, nullifier guard,
    //     and ANY upstream RPC / eth_call simulation.
    if (localProofVerifier !== null) {
      let locallyValid = false;
      try {
        locallyValid = localProofVerifier({
          proof: relayReq.proof,
          root: relayReq.root,
          nullifierHash: relayReq.nullifierHash,
          recipient: relayReq.recipient,
          relayer: relayReq.relayer,
          feeWei: relayReq.feeWei,
          chainId: relayReq.chainId,
          poolAddress: relayReq.poolAddress,
        });
      } catch {
        locallyValid = false;
      }

      if (!locallyValid) {
        logger.warn('relay_rejected', {
          statusCode: 400,
          reason: 'invalid_proof_local',
          poolAddress: relayReq.poolAddress,
        });
        sendJson(req, res, config.corsOrigins, 400, {
          error: 'Invalid STARK proof (failed local pre-verification)',
        });
        return;
      }
    }

    // 1d. OPUS-01 / G4V2-02: Ephemeral HMAC-keyed per-recipient quarantine check AFTER local STARK
    //     proof pre-verification and BEFORE strict quota or any upstream RPC calls.
    if (recipientGuard.isQuarantined(relayReq.recipient)) {
      logger.warn('relay_rejected', {
        statusCode: 400,
        reason: 'recipient_quarantined',
        poolAddress: relayReq.poolAddress,
      });
      sendJson(req, res, config.corsOrigins, 400, {
        error: 'Recipient temporarily quarantined after a prior failed or reverted relay',
      });
      return;
    }

    // 1e. Strict `/relay` RPC/simulation rate limiter (only charged after all zero-RPC + local WASM checks pass, OPUS-02 / R3-04 / G4-01)
    const rateDecision = rateLimiter.consume(ephemeralSocketKey);
    if (!rateDecision.allowed) {
      logger.warn('relay_rejected', { statusCode: 429, reason: 'rate_limited' });
      sendJson(
        req,
        res,
        config.corsOrigins,
        429,
        { error: 'Rate limit exceeded; please retry shortly' },
        { 'Retry-After': String(rateDecision.retryAfterSeconds) },
      );
      return;
    }

    // 2. Ephemeral nullifier guard check BEFORE any RPC calls (blocks in-flight, spent, or quarantined replays)
    const acquired = nullifierGuard.tryAcquire(
      relayReq.poolAddress,
      relayReq.nullifierHash,
      config.inFlightNullifierTtlMs,
    );
    if (!acquired.ok) {
      if (acquired.reason === 'guard_capacity') {
        logger.warn('relay_rejected', {
          statusCode: 503,
          reason: 'nullifier_guard_full',
          poolAddress: relayReq.poolAddress,
        });
        sendJson(req, res, config.corsOrigins, 503, {
          error: 'Relayer busy with maximum concurrent withdrawals; please retry shortly',
        });
        return;
      }

      // If marked in-flight, check once if it has already settled on-chain to return accurate spent status
      if (acquired.reason === 'nullifier_in_flight') {
        try {
          const alreadySpent = await chain.isNullifierSpent(
            relayReq.poolAddress,
            relayReq.nullifierHash,
          );
          if (alreadySpent) {
            nullifierGuard.markConfirmed(
              relayReq.poolAddress,
              relayReq.nullifierHash,
              config.failedNullifierTtlMs,
            );
            logger.warn('relay_rejected', {
              statusCode: 400,
              reason: 'nullifier_spent',
              poolAddress: relayReq.poolAddress,
            });
            sendJson(req, res, config.corsOrigins, 400, { error: 'Nullifier already spent' });
            return;
          }
        } catch {
          // Fall through to in-flight rejection
        }
      }

      const errorMessage =
        acquired.reason === 'nullifier_spent'
          ? 'Nullifier already spent'
          : acquired.reason === 'nullifier_quarantined'
            ? 'Nullifier temporarily quarantined after a prior failed or unconfirmed relay'
            : 'Nullifier already submitted or in flight';
      logger.warn('relay_rejected', {
        statusCode: 400,
        reason: acquired.reason,
        poolAddress: relayReq.poolAddress,
      });
      sendJson(req, res, config.corsOrigins, 400, { error: errorMessage });
      return;
    }

    let keepNullifierGuard = false;
    try {
      // 3. Fast pre-simulation fee floor check (blocks obviously underpaid spam before eth_call)
      let gasPrices: GasPriceSnapshot;
      try {
        gasPrices = await chain.getGasPrices();
      } catch {
        logger.error('relay_rejected', { statusCode: 503, reason: 'gas_price_rpc_error' });
        sendJson(req, res, config.corsOrigins, 503, {
          error: 'Unable to fetch current gas prices from RPC',
        });
        return;
      }

      const preSimGas = baselineGasForProofBytes(
        relayReq.proofBytes,
        config.estimatedWithdrawGasOverride,
      );
      const preSimQuote = computeFeeQuote({
        denominationWei: relayReq.pool.denominationWei,
        estimatedGas: preSimGas,
        maxFeePerGas: gasPrices.maxFeePerGas,
        relayerFeeBps: config.relayerFeeBps,
        minFeeWeiFloor: config.minFeeWei,
        gasPriceMultiplierBps: config.gasPriceMultiplierBps,
      });
      const preSimFeeCheck = checkFeeSufficiency(relayReq.feeWei, preSimQuote);
      if (!preSimFeeCheck.ok) {
        logger.warn('relay_rejected', {
          statusCode: 400,
          reason: 'underpaid_fee',
          poolAddress: relayReq.poolAddress,
        });
        sendJson(req, res, config.corsOrigins, 400, {
          error: `Relayer fee too low: minimum required is ${preSimFeeCheck.requiredFeeWei.toString()} wei`,
          minFeeWei: preSimFeeCheck.requiredFeeWei.toString(),
        });
        return;
      }

      // 4. R2-01: Reject contract recipients & EIP-7702 delegated EOAs BEFORE simulation/broadcast
      if (!config.allowContractRecipients) {
        let recipientCode: `0x${string}`;
        try {
          recipientCode = await chain.getAddressCode(relayReq.recipient);
        } catch {
          logger.error('relay_rejected', {
            statusCode: 503,
            reason: 'recipient_code_rpc_error',
            poolAddress: relayReq.poolAddress,
          });
          sendJson(req, res, config.corsOrigins, 503, {
            error: 'Unable to verify recipient account bytecode against RPC',
          });
          return;
        }
        if (recipientCode !== '0x') {
          logger.warn('relay_rejected', {
            statusCode: 400,
            reason: 'contract_recipient_rejected',
            poolAddress: relayReq.poolAddress,
          });
          sendJson(req, res, config.corsOrigins, 400, {
            error: 'Contract recipients and delegated EOAs are rejected by default (EOA recipient required)',
          });
          return;
        }
      }

      // 5. Fast cheap view checks (spent nullifier + root existence & freshness) BEFORE expensive STARK eth_call (R2-01 / R2-06)
      try {
        const [alreadySpent, rootFreshness] = await Promise.all([
          chain.isNullifierSpent(relayReq.poolAddress, relayReq.nullifierHash),
          chain.checkRootFreshness(
            relayReq.poolAddress,
            relayReq.root,
            config.minRootFreshnessMargin,
          ),
        ]);

        if (alreadySpent) {
          keepNullifierGuard = true;
          nullifierGuard.markConfirmed(
            relayReq.poolAddress,
            relayReq.nullifierHash,
            config.failedNullifierTtlMs,
          );
          logger.warn('relay_rejected', {
            statusCode: 400,
            reason: 'nullifier_spent',
            poolAddress: relayReq.poolAddress,
          });
          sendJson(req, res, config.corsOrigins, 400, {
            error: 'Nullifier already spent',
          });
          return;
        }

        if (!rootFreshness.known) {
          logger.warn('relay_rejected', {
            statusCode: 400,
            reason: 'unknown_root',
            poolAddress: relayReq.poolAddress,
          });
          sendJson(req, res, config.corsOrigins, 400, {
            error: 'Unknown Merkle root',
          });
          return;
        }

        if (!rootFreshness.fresh) {
          logger.warn('relay_rejected', {
            statusCode: 400,
            reason: 'stale_root',
            poolAddress: relayReq.poolAddress,
          });
          sendJson(req, res, config.corsOrigins, 400, {
            error:
              'Merkle root is too close to ring-buffer expiry; please resync and re-prove against a fresher root',
          });
          return;
        }
      } catch {
        logger.error('relay_rejected', { statusCode: 503, reason: 'state_check_rpc_error' });
        sendJson(req, res, config.corsOrigins, 503, {
          error: 'Unable to verify pool root and nullifier status against RPC',
        });
        return;
      }

      // 6. Mandatory eth_call pre-simulation BEFORE signing or spending any gas
      const sim = await chain.simulateWithdraw(relayReq);
      if (!sim.ok) {
        logger.warn('relay_rejected', {
          statusCode: 400,
          reason: sim.reason,
          poolAddress: relayReq.poolAddress,
        });
        sendJson(req, res, config.corsOrigins, 400, { error: sim.error });
        return;
      }

      // 7. Exact gas estimation + gas ceiling + fee floor check priced against `gasBudget.gasLimit` (R2-01 / B-08)
      let estimatedGas: bigint;
      try {
        estimatedGas = await chain.estimateWithdrawGas(relayReq);
      } catch {
        logger.warn('relay_rejected', {
          statusCode: 400,
          reason: 'gas_estimation_failed',
          poolAddress: relayReq.poolAddress,
        });
        sendJson(req, res, config.corsOrigins, 400, {
          error: 'Gas estimation failed for withdrawal transaction',
        });
        return;
      }

      const gasBudget = computeGasLimitWithMargin(estimatedGas, config.maxWithdrawGas);
      if (!gasBudget.ok) {
        logger.warn('relay_rejected', {
          statusCode: 400,
          reason: 'gas_limit_exceeded',
          poolAddress: relayReq.poolAddress,
        });
        sendJson(req, res, config.corsOrigins, 400, { error: gasBudget.error });
        return;
      }

      const exactQuote = computeFeeQuote({
        denominationWei: relayReq.pool.denominationWei,
        estimatedGas: gasBudget.gasLimit,
        maxFeePerGas: gasPrices.maxFeePerGas,
        relayerFeeBps: config.relayerFeeBps,
        minFeeWeiFloor: config.minFeeWei,
        gasPriceMultiplierBps: config.gasPriceMultiplierBps,
      });
      const exactFeeCheck = checkFeeSufficiency(relayReq.feeWei, exactQuote);
      if (!exactFeeCheck.ok) {
        logger.warn('relay_rejected', {
          statusCode: 400,
          reason: 'underpaid_fee_exact',
          poolAddress: relayReq.poolAddress,
        });
        sendJson(req, res, config.corsOrigins, 400, {
          error: `Relayer fee too low for margined gas limit: minimum required is ${exactFeeCheck.requiredFeeWei.toString()} wei`,
          minFeeWei: exactFeeCheck.requiredFeeWei.toString(),
        });
        return;
      }

      // 8. Serialized nonce queue + fresh gas price check + atomic broadcast (B-01, B-02, R2-01, R2-05)
      const txResult = await nonceQueue.runExclusive(async () => {
        if (isClosing) {
          return {
            ok: false as const,
            statusCode: 503 as const,
            reason: 'relayer_shutting_down',
            error: 'Relayer is shutting down; please retry on another relayer',
          };
        }

        let freshGasPrices: GasPriceSnapshot;
        let balanceWei: bigint;
        let alreadySpent: boolean;
        let rootFreshness: { known: boolean; fresh: boolean };
        let rpcPendingNonce: number;
        let rpcLatestNonce: number;
        let freshRecipientCode: Hex = '0x';

        try {
          [
            freshGasPrices,
            balanceWei,
            alreadySpent,
            rootFreshness,
            rpcPendingNonce,
            rpcLatestNonce,
            freshRecipientCode,
          ] = await Promise.all([
            chain.getGasPrices(),
            chain.getRelayerBalance(),
            chain.isNullifierSpent(relayReq.poolAddress, relayReq.nullifierHash),
            chain.checkRootFreshness(
              relayReq.poolAddress,
              relayReq.root,
              config.minRootFreshnessMargin,
            ),
            chain.getPendingNonce(),
            chain.getLatestNonce(),
            !config.allowContractRecipients
              ? chain.getAddressCode(relayReq.recipient)
              : Promise.resolve('0x' as Hex),
          ]);
        } catch {
          return {
            ok: false as const,
            statusCode: 503 as const,
            reason: 'pre_broadcast_rpc_error',
            error: 'Upstream RPC error while preparing transaction broadcast',
          };
        }

        // OPUS-01: Re-check eth_getCode(recipient) inside the serialized broadcast slot right before
        // signing to close the pre-simulation -> broadcast TOCTOU window (CREATE2 / EIP-7702).
        if (!config.allowContractRecipients && freshRecipientCode !== '0x') {
          return {
            ok: false as const,
            statusCode: 400 as const,
            reason: 'contract_recipient_rejected',
            error:
              'Contract recipients and delegated EOAs are rejected by default (EOA recipient required)',
          };
        }

        if (alreadySpent) {
          keepNullifierGuard = true;
          nullifierGuard.markConfirmed(
            relayReq.poolAddress,
            relayReq.nullifierHash,
            config.failedNullifierTtlMs,
          );
          return {
            ok: false as const,
            statusCode: 400 as const,
            reason: 'nullifier_spent',
            error: 'Simulation failed: nullifier already spent',
          };
        }

        if (!rootFreshness.known) {
          return {
            ok: false as const,
            statusCode: 400 as const,
            reason: 'unknown_root',
            error: 'Unknown Merkle root',
          };
        }

        if (!rootFreshness.fresh) {
          return {
            ok: false as const,
            statusCode: 400 as const,
            reason: 'stale_root',
            error: 'Merkle root is too close to ring-buffer expiry; please resync and re-prove',
          };
        }

        // Re-verify fee sufficiency against fresh gas prices right before signing (R2-05 / R2-01)
        const freshQuote = computeFeeQuote({
          denominationWei: relayReq.pool.denominationWei,
          estimatedGas: gasBudget.gasLimit,
          maxFeePerGas: freshGasPrices.maxFeePerGas,
          relayerFeeBps: config.relayerFeeBps,
          minFeeWeiFloor: config.minFeeWei,
          gasPriceMultiplierBps: config.gasPriceMultiplierBps,
        });
        const freshFeeCheck = checkFeeSufficiency(relayReq.feeWei, freshQuote);
        if (!freshFeeCheck.ok) {
          return {
            ok: false as const,
            statusCode: 400 as const,
            reason: 'underpaid_fee_fresh',
            error: `Gas price increased; minimum required fee is now ${freshFeeCheck.requiredFeeWei.toString()} wei`,
            minFeeWei: freshFeeCheck.requiredFeeWei.toString(),
          };
        }

        const maxTxCostWei = gasBudget.gasLimit * freshGasPrices.maxFeePerGas;
        if (balanceWei < maxTxCostWei) {
          return {
            ok: false as const,
            statusCode: 503 as const,
            reason: 'insufficient_relayer_balance',
            error: 'Relayer ETH balance temporarily insufficient for gas',
          };
        }

        // OPUS-09: Verify any tracked pending txHash via eth_getTransactionByHash before reusing a stale nonce
        const nonce = await nonceQueue.resolveNextNonceSafe(
          rpcPendingNonce,
          rpcLatestNonce,
          (hash) => chain.getTransactionByHash(hash),
        );

        try {
          const txHash = await chain.broadcastWithdraw(relayReq, {
            nonce,
            gas: gasBudget.gasLimit,
            maxFeePerGas: freshGasPrices.maxFeePerGas,
            maxPriorityFeePerGas: freshGasPrices.maxPriorityFeePerGas,
          });
          nonceQueue.commitNonce(nonce, {
            txHash,
            maxFeePerGas: freshGasPrices.maxFeePerGas,
          });
          nullifierGuard.markInFlight(
            relayReq.poolAddress,
            relayReq.nullifierHash,
            config.inFlightNullifierTtlMs,
          );
          return { ok: true as const, txHash, nonce };
        } catch {
          // R2-05 / R3-01 / OPUS-01 / OPUS-09 / G4V2-02: Safely reconcile against RPC pending/latest &
          // txHash presence, quarantine the nullifier (unless already accepted as in_flight), and only
          // quarantine the recipient HMAC when the tx definitely did not enter the mempool (postPending <= nonce)
          // AND the recipient actually has bytecode — never quarantine an EOA on transient RPC errors.
          try {
            const [postPending, postLatest] = await Promise.all([
              chain.getPendingNonce(),
              chain.getLatestNonce(),
            ]);
            if (postPending > nonce) {
              nonceQueue.commitNonce(nonce, {
                maxFeePerGas: freshGasPrices.maxFeePerGas,
              });
              keepNullifierGuard = true;
              nullifierGuard.markInFlight(
                relayReq.poolAddress,
                relayReq.nullifierHash,
                config.inFlightNullifierTtlMs,
              );
            } else {
              await nonceQueue.reconcileAfterBroadcastErrorSafe(
                postPending,
                postLatest,
                (hash) => chain.getTransactionByHash(hash),
              );
              try {
                if ((await chain.getAddressCode(relayReq.recipient)) !== '0x') {
                  recipientGuard.quarantine(relayReq.recipient, config.failedNullifierTtlMs);
                }
              } catch {
                // Do not quarantine an innocent EOA on an inconclusive RPC lookup
              }
            }
          } catch {
            // Upstream nonce check failed too -> fall through to nullifier quarantine only
          }
          if (!keepNullifierGuard) {
            keepNullifierGuard = true;
            nullifierGuard.quarantine(
              relayReq.poolAddress,
              relayReq.nullifierHash,
              config.failedNullifierTtlMs,
            );
          }
          return {
            ok: false as const,
            statusCode: 502 as const,
            reason: 'broadcast_failed',
            error: 'Failed to broadcast withdrawal transaction to upstream RPC',
          };
        }
      });

      if (!txResult.ok) {
        logger.warn('relay_rejected', {
          statusCode: txResult.statusCode,
          reason: txResult.reason,
          poolAddress: relayReq.poolAddress,
        });
        const errPayload: Record<string, unknown> = { error: txResult.error };
        if ('minFeeWei' in txResult && txResult.minFeeWei) {
          errPayload.minFeeWei = txResult.minFeeWei;
        }
        sendJson(req, res, config.corsOrigins, txResult.statusCode, errPayload);
        return;
      }

      keepNullifierGuard = true;
      // Invalidate cached /status balance/quotes cleanly after a successful broadcast
      statusCache = null;

      // Track on-chain confirmation in the background (safe, bounded, zero unhandled rejections)
      trackBroadcastConfirmation(
        txResult.txHash,
        txResult.nonce,
        relayReq.poolAddress,
        relayReq.nullifierHash,
        relayReq.recipient,
      );

      logger.info('relay_accepted', {
        statusCode: 200,
        poolAddress: relayReq.poolAddress,
        proofBytes: relayReq.proofBytes,
        gasLimit: gasBudget.gasLimit.toString(),
      });

      sendJson(req, res, config.corsOrigins, 200, {
        txHash: txResult.txHash,
        chainId: relayReq.chainId,
        poolAddress: relayReq.poolAddress,
        fee: relayReq.feeWei.toString(),
      });
    } finally {
      if (!keepNullifierGuard) {
        nullifierGuard.release(relayReq.poolAddress, relayReq.nullifierHash);
      }
    }
  };

  const server = http.createServer((req, res) => {
    const pathname = normalizePath(req.url);
    const method = (req.method ?? 'GET').toUpperCase();

    if (method === 'OPTIONS') {
      applySecurityAndCorsHeaders(req, res, config.corsOrigins);
      res.statusCode = 204;
      res.end();
      return;
    }

    if (pathname === '/status' || pathname === '/health') {
      if (method !== 'GET') {
        sendJson(req, res, config.corsOrigins, 405, { error: 'Method not allowed; use GET' });
        return;
      }
      // B-01: Catch-all eliminates any possibility of unhandled promise rejection
      void handleStatus(req, res).catch(() => {
        logger.error('status_unhandled_error', { statusCode: 503, reason: 'internal_error' });
        sendJson(req, res, config.corsOrigins, 503, {
          error: 'Relayer upstream RPC temporarily unavailable',
        });
      });
      return;
    }

    if (pathname.startsWith('/job/')) {
      if (method !== 'GET') {
        sendJson(req, res, config.corsOrigins, 405, { error: 'Method not allowed; use GET' });
        return;
      }
      const rawTxHash = pathname.slice('/job/'.length);
      handleJobStatus(req, res, rawTxHash);
      return;
    }

    if (pathname === '/relay' || pathname === '/v1/withdraw') {
      if (method !== 'POST') {
        sendJson(req, res, config.corsOrigins, 405, { error: 'Method not allowed; use POST' });
        return;
      }
      // B-01: Catch-all eliminates any possibility of unhandled promise rejection
      void handleRelay(req, res).catch(() => {
        logger.error('relay_unhandled_error', { statusCode: 503, reason: 'internal_error' });
        sendJson(req, res, config.corsOrigins, 503, {
          error: 'Temporary relayer error; please retry shortly',
        });
      });
      return;
    }

    sendJson(req, res, config.corsOrigins, 404, {
      error: 'Not found; available endpoints are GET /status, GET /job/{txHash}, and POST /relay',
    });
  });

  // Protect against slowloris / hanging connections
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  return {
    server,
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(config.port, config.host, () => {
          server.off('error', reject);
          const addr = server.address() as AddressInfo;
          const url = `http://${config.host}:${addr.port}`;
          logger.info('relayer_started', {
            host: config.host,
            port: addr.port,
            chainId: chain.chainId,
            relayerAddress: chain.relayerAddress,
            poolCount: chain.allowedPools.size,
            feeBps: config.relayerFeeBps,
          });
          resolve({ host: config.host, port: addr.port, url });
        });
      });
    },
    async close() {
      // B-01 / B-07: Graceful shutdown — stop accepting new relays, drain in-flight broadcasts,
      // and only force-close sockets if the grace window expires.
      isClosing = true;
      await new Promise<void>((resolve, reject) => {
        const forceTimer = setTimeout(() => {
          server.closeAllConnections?.();
        }, config.shutdownGraceMs);
        forceTimer.unref();

        server.close((err) => {
          clearTimeout(forceTimer);
          if (err) {
            reject(err);
            return;
          }
          resolve();
        });
        server.closeIdleConnections?.();
      });

      await nonceQueue.drain();
    },
  };
}
