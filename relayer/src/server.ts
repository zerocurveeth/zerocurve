import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  DEFAULT_PROOF_BYTES,
  MAX_L1_P2P_TX_BYTES,
  PROTOCOL_VERSION,
  RELAYER_VERSION,
} from './abi.js';
import type { RelayerChainClient } from './chain.js';
import type { RelayerConfig } from './config.js';
import {
  baselineGasForProofBytes,
  checkFeeSufficiency,
  computeFeeQuote,
  computeGasLimitWithMargin,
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
  nonceQueue?: NonceQueue;
  nullifierGuard?: EphemeralNullifierGuard;
}

export interface RelayerServerHandle {
  server: http.Server;
  start(): Promise<{ host: string; port: number; url: string }>;
  close(): Promise<void>;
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
  if (res.writableEnded) return;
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
  const rateLimiter =
    deps.rateLimiter ??
    new PrivacyRateLimiter({
      windowMs: config.rateLimitWindowMs,
      globalMax: config.rateLimitGlobalMax,
      perClientMax: config.rateLimitPerClientMax,
    });
  const nonceQueue = deps.nonceQueue ?? new NonceQueue();
  const nullifierGuard = deps.nullifierGuard ?? new EphemeralNullifierGuard();

  const handleStatus = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      const [gasPrices, balanceWei] = await Promise.all([
        chain.getGasPrices(),
        chain.getRelayerBalance(),
      ]);

      const pools = Array.from(chain.allowedPools.values()).map((pool) => {
        const baselineGas = baselineGasForProofBytes(
          pool.expectedProofBytes,
          config.estimatedWithdrawGasOverride,
        );
        const quote = computeFeeQuote({
          denominationWei: pool.denominationWei,
          estimatedGas: baselineGas,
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
          estimatedGas: quote.estimatedGas.toString(),
          estimatedGasCostWei: quote.estimatedGasCostWei.toString(),
          serviceFeeWei: quote.serviceFeeWei.toString(),
          minFeeWei: quote.minFeeWei.toString(),
        };
      });

      const minGasCostForDefault =
        baselineGasForProofBytes(DEFAULT_PROOF_BYTES, config.estimatedWithdrawGasOverride) *
        gasPrices.maxFeePerGas;

      sendJson(req, res, config.corsOrigins, 200, {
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
      });
    } catch {
      logger.error('status_rpc_error', { statusCode: 503, reason: 'rpc_unavailable' });
      sendJson(req, res, config.corsOrigins, 503, {
        error: 'Relayer upstream RPC temporarily unavailable',
      });
    }
  };

  const handleRelay = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    // Ephemeral rate-limit key: hashed under a rotating 60s random salt, never stored or logged.
    const ephemeralSocketKey =
      config.rateLimitPerClientMax > 0 ? req.socket.remoteAddress : undefined;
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

    // 1. Strict schema, pool allowlist, relayer binding, proof length & calldata consistency check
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

    // 2. Fast pre-simulation fee floor check (blocks underpaid spam before expensive STARK eth_call)
    let gasPrices: { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint };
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

    // 3. Fast on-chain spent check (avoids running expensive STARK eth_call for spent notes)
    try {
      const alreadySpent = await chain.isNullifierSpent(
        relayReq.poolAddress,
        relayReq.nullifierHash,
      );
      if (alreadySpent) {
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
    } catch {
      logger.error('relay_rejected', { statusCode: 503, reason: 'spent_check_rpc_error' });
      sendJson(req, res, config.corsOrigins, 503, {
        error: 'Unable to verify nullifier status against RPC',
      });
      return;
    }

    // 4. Ephemeral in-flight / pre-block nullifier deduplication (zero persistence, zero logging)
    if (!nullifierGuard.tryAcquire(relayReq.poolAddress, relayReq.nullifierHash)) {
      logger.warn('relay_rejected', {
        statusCode: 400,
        reason: 'nullifier_in_flight',
        poolAddress: relayReq.poolAddress,
      });
      sendJson(req, res, config.corsOrigins, 400, {
        error: 'Nullifier already submitted or in flight',
      });
      return;
    }

    let keepNullifierGuard = false;
    try {
      // 4. Mandatory eth_call pre-simulation BEFORE signing or spending any gas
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

      // 5. Exact gas estimation + recipient gas-griefing ceiling + exact fee floor check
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
        estimatedGas,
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
          error: `Relayer fee too low for estimated gas: minimum required is ${exactFeeCheck.requiredFeeWei.toString()} wei`,
          minFeeWei: exactFeeCheck.requiredFeeWei.toString(),
        });
        return;
      }

      // 6. Verify relayer wallet has sufficient ETH to cover worst-case gas cost
      const balanceWei = await chain.getRelayerBalance();
      const maxTxCostWei = gasBudget.gasLimit * gasPrices.maxFeePerGas;
      if (balanceWei < maxTxCostWei) {
        logger.error('relay_rejected', { statusCode: 503, reason: 'insufficient_relayer_balance' });
        sendJson(req, res, config.corsOrigins, 503, {
          error: 'Relayer ETH balance temporarily insufficient for gas',
        });
        return;
      }

      // 7. Serialized nonce queue + atomic broadcast
      const txResult = await nonceQueue.runExclusive(async () => {
        const alreadySpent = await chain.isNullifierSpent(
          relayReq.poolAddress,
          relayReq.nullifierHash,
        );
        if (alreadySpent) {
          return { ok: false as const, statusCode: 400 as const, reason: 'nullifier_spent', error: 'Simulation failed: nullifier already spent' };
        }

        const rpcNonce = await chain.getPendingNonce();
        const nonce = nonceQueue.resolveNextNonce(rpcNonce);

        try {
          const txHash = await chain.broadcastWithdraw(relayReq, {
            nonce,
            gas: gasBudget.gasLimit,
            maxFeePerGas: gasPrices.maxFeePerGas,
            maxPriorityFeePerGas: gasPrices.maxPriorityFeePerGas,
          });
          nonceQueue.commitNonce(nonce);
          return { ok: true as const, txHash };
        } catch {
          nonceQueue.resetNonce();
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
        sendJson(req, res, config.corsOrigins, txResult.statusCode, {
          error: txResult.error,
        });
        return;
      }

      keepNullifierGuard = true;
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
      void handleStatus(req, res);
      return;
    }

    if (pathname === '/relay' || pathname === '/v1/withdraw') {
      if (method !== 'POST') {
        sendJson(req, res, config.corsOrigins, 405, { error: 'Method not allowed; use POST' });
        return;
      }
      void handleRelay(req, res);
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
    close() {
      return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        server.closeIdleConnections?.();
        server.closeAllConnections?.();
      });
    },
  };
}
