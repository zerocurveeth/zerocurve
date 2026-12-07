import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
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
import type { PrivacyLogger } from './logger.js';
import { EphemeralNullifierGuard, NonceQueue } from './queue.js';
import { PrivacyRateLimiter } from './rateLimit.js';
import { validateRelayPayload } from './validation.js';

export interface RelayerServerDeps {
  config: RelayerConfig;
  chain: RelayerChainClient;
  logger: PrivacyLogger;
  rateLimiter?: PrivacyRateLimiter;
  statusRateLimiter?: PrivacyRateLimiter;
  nonceQueue?: NonceQueue;
  nullifierGuard?: EphemeralNullifierGuard;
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
 * Derive an ephemeral rate-limit key without ever storing or logging raw IP addresses (R2-06).
 * Only honors `X-Forwarded-For` when `trustProxy` is explicitly enabled behind a trusted proxy.
 */
export function extractEphemeralClientKey(
  req: IncomingMessage,
  trustProxy: boolean,
): string | undefined {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    const raw = Array.isArray(xff) ? xff[0] : xff;
    if (typeof raw === 'string') {
      const first = raw.split(',')[0]?.trim();
      if (first && first.length <= 64) {
        return first;
      }
    }
  }
  return req.socket.remoteAddress ?? undefined;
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

  const statusRateLimiter =
    deps.statusRateLimiter ??
    new PrivacyRateLimiter({
      windowMs: config.rateLimitWindowMs,
      globalMax: config.statusRateLimitGlobalMax,
      perClientMax: config.statusRateLimitPerClientMax,
      now: nowFn,
    });

  const nonceQueue =
    deps.nonceQueue ??
    new NonceQueue({
      nonceStaleMs: config.nonceStaleMs,
      now: nowFn,
    });

  const nullifierGuard = deps.nullifierGuard ?? new EphemeralNullifierGuard({ now: nowFn });

  let statusCache: CachedStatusSnapshot | null = null;
  let statusInFlight: Promise<Record<string, unknown>> | null = null;
  let isClosing = false;
  const activeBackgroundTasks = new Set<Promise<void>>();

  const buildFreshStatusPayload = async (): Promise<Record<string, unknown>> => {
    const [gasPrices, balanceWei] = await Promise.all([
      chain.getGasPrices(),
      chain.getRelayerBalance(),
    ]);

    const pools = Array.from(chain.allowedPools.values()).map((pool) => {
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
      allowContractRecipients: config.allowContractRecipients,
      minRootFreshnessMargin: config.minRootFreshnessMargin,
      healthy: balanceWei >= minGasCostForDefault,
      pools,
      endpoints: {
        status: '/status',
        relay: '/relay',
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
    txHash: `0x${string}`,
    nonce: number,
    poolAddress: string,
    nullifierHash: string,
  ): void => {
    const task = (async () => {
      try {
        const outcome = await chain.waitForReceipt(txHash, config.txConfirmTimeoutMs);
        if (isClosing) return;

        if (outcome?.status === 'success') {
          nonceQueue.markConfirmed(nonce);
          nullifierGuard.markConfirmed(poolAddress, nullifierHash, config.failedNullifierTtlMs);
          return;
        }

        if (outcome?.status === 'reverted') {
          nonceQueue.markConfirmed(nonce);
          // R2-01: Quarantine reverted nullifier to prevent repeated zero-cost relayer ETH drain
          nullifierGuard.quarantine(poolAddress, nullifierHash, config.failedNullifierTtlMs);
          logger.warn('relay_tx_reverted', {
            poolAddress,
            reason: 'onchain_revert_quarantined',
          });
          return;
        }

        // Timed out without confirmation: reconcile nonce safely against pending/latest & quarantine nullifier (B-02 / R2-05)
        try {
          const [pending, latest] = await Promise.all([
            chain.getPendingNonce(),
            chain.getLatestNonce(),
          ]);
          nonceQueue.markTimedOut(nonce, pending, latest);
        } catch {
          // Next submission will reconcile against RPC pending/latest via nonceStaleMs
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
        ? extractEphemeralClientKey(req, config.trustProxy)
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

  const handleRelay = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (isClosing) {
      sendJson(req, res, config.corsOrigins, 503, {
        error: 'Relayer is shutting down; please retry on another relayer',
      });
      return;
    }

    // Ephemeral rate-limit key: hashed under a rotating random salt, never stored or logged.
    const ephemeralSocketKey =
      config.rateLimitPerClientMax > 0
        ? extractEphemeralClientKey(req, config.trustProxy)
        : undefined;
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

    // 1. Strict schema, pool allowlist, relayer binding, proof length & calldata check (0 RPC calls, R2-06)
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
              'Merkle root is too close to 30-root ring-buffer expiry; please resync and re-prove against a fresher root',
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

        try {
          [
            freshGasPrices,
            balanceWei,
            alreadySpent,
            rootFreshness,
            rpcPendingNonce,
            rpcLatestNonce,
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
          ]);
        } catch {
          return {
            ok: false as const,
            statusCode: 503 as const,
            reason: 'pre_broadcast_rpc_error',
            error: 'Upstream RPC error while preparing transaction broadcast',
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

        const nonce = nonceQueue.resolveNextNonce(rpcPendingNonce, rpcLatestNonce);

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
          // R2-05 / R3-01: Safely reconcile against RPC pending/latest rather than blind resetNonce(),
          // and hold the nullifier lock if the upstream node already accepted our nonce or its state is ambiguous
          // (prevents duplicate on-chain broadcasts after an RPC timeout on eth_sendRawTransaction).
          let ambiguousOrAccepted = true;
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
              ambiguousOrAccepted = false;
              nonceQueue.reconcileAfterBroadcastError(postPending, postLatest);
            }
          } catch {
            // Upstream nonce check failed too -> treat broadcast outcome as ambiguous and hold brief cooldown
            ambiguousOrAccepted = true;
          }
          if (ambiguousOrAccepted && !keepNullifierGuard) {
            keepNullifierGuard = true;
            nullifierGuard.quarantine(
              relayReq.poolAddress,
              relayReq.nullifierHash,
              Math.min(config.nonceStaleMs, config.failedNullifierTtlMs),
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
      error: 'Not found; available endpoints are GET /status and POST /relay',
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
