import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  encodeFunctionData,
  getAddress,
  parseEther,
  toFunctionSelector,
  type Address,
  type Hex,
} from 'viem';
import {
  DEFAULT_PROOF_BYTES,
  EIP7825_MAX_TX_GAS,
  MAX_L1_P2P_TX_BYTES,
  PROTOCOL_VERSION,
  STARK_POOL_ABI,
  VENDORED_WASM_VERIFIER_PROFILE,
  WITHDRAW_SIGNATURE,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from '../src/abi.js';
import {
  applyPriorityFeeFloor,
  createViemChainClient,
  type RelayerChainClient,
} from '../src/chain.js';
import { parseConfigFromEnv, type RelayerConfig } from '../src/config.js';
import { createWasmLocalVerifier } from '../src/localVerifier.js';
import { createPrivacyLogger, redactSensitiveMessage } from '../src/logger.js';
import {
  EphemeralNullifierGuard,
  EphemeralRecipientGuard,
  NonceQueue,
} from '../src/queue.js';
import { normalizeClientIpForBucket, PrivacyRateLimiter } from '../src/rateLimit.js';
import {
  createRelayerServer,
  extractEphemeralClientKey,
  type RelayerServerHandle,
} from '../src/server.js';
import { validateRelayPayload, type PoolMetadata } from '../src/validation.js';

const TEST_CHAIN_ID = 11155111;
const TEST_RELAYER: Address = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const TEST_POOL: Address = '0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0';
const DISALLOWED_POOL: Address = '0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9';
const TEST_VERIFIER: Address = '0x5FbDB2315678afecb367f032d93F642f64180aa3';
const TEST_RECIPIENT: Address = '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC';
const WRONG_RELAYER: Address = '0x90F79bf6EB2c4f870365E785982E1f101E93b906';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const E2E_VECTOR_PATH = path.join(REPO_ROOT, 'test-vectors', 'e2e_withdraw.json');

const SAMPLE_ROOT: Hex = `0x${'11'.repeat(32)}`;
const SAMPLE_NULLIFIER: Hex = `0x${'22'.repeat(32)}`;
const SAMPLE_PROOF_124124: Hex = `0x${'ab'.repeat(DEFAULT_PROOF_BYTES)}`;
const SAMPLE_TX_HASH: Hex = `0x${'ef'.repeat(32)}`;
const ALLOW_SYNTHETIC_PROOF = () => true;

const TEST_POOL_META: PoolMetadata = {
  address: TEST_POOL,
  denominationWei: parseEther('1'),
  verifierAddress: TEST_VERIFIER,
  expectedProofBytes: DEFAULT_PROOF_BYTES,
};

function makePayload(overrides?: {
  version?: unknown;
  chainId?: unknown;
  poolAddress?: unknown;
  to?: unknown;
  function?: unknown;
  proof?: Hex;
  root?: Hex;
  nullifierHash?: Hex;
  recipient?: Address;
  relayer?: Address;
  fee?: string;
  calldata?: Hex;
  omitCalldata?: boolean;
}) {
  const proof = overrides?.proof ?? SAMPLE_PROOF_124124;
  const root = overrides?.root ?? SAMPLE_ROOT;
  const nullifierHash = overrides?.nullifierHash ?? SAMPLE_NULLIFIER;
  const recipient = overrides?.recipient ?? TEST_RECIPIENT;
  const relayer = overrides?.relayer ?? TEST_RELAYER;
  const fee = overrides?.fee ?? parseEther('0.05').toString();

  const calldata =
    overrides?.calldata ??
    encodeFunctionData({
      abi: STARK_POOL_ABI,
      functionName: 'withdraw',
      args: [proof, root, nullifierHash, recipient, relayer, BigInt(fee)],
    });

  const payload: Record<string, unknown> = {
    version: overrides?.version !== undefined ? overrides.version : PROTOCOL_VERSION,
    chainId: overrides?.chainId !== undefined ? overrides.chainId : TEST_CHAIN_ID,
    poolAddress: overrides?.poolAddress !== undefined ? overrides.poolAddress : TEST_POOL,
    to: overrides?.to !== undefined ? overrides.to : TEST_POOL,
    function: overrides?.function !== undefined ? overrides.function : WITHDRAW_SIGNATURE,
    args: {
      proof,
      root,
      nullifierHash,
      recipient,
      relayer,
      fee,
    },
  };

  if (!overrides?.omitCalldata) {
    payload.calldata = calldata;
  }

  return payload;
}

function makeMockConfig(overrides?: Partial<RelayerConfig>): RelayerConfig {
  return {
    rpcUrl: 'http://127.0.0.1:8545',
    privateRpcUrl: null,
    allowPublicMempoolMainnet: false,
    // Standard dummy non-zero key for unit test config shape only (never used on-chain)
    privateKey: `0x${'1'.repeat(64)}` as Hex,
    allowedPools: [TEST_POOL],
    expectedChainId: TEST_CHAIN_ID,
    host: '127.0.0.1',
    port: 0,
    relayerFeeBps: 50,
    minFeeWei: parseEther('0.002'),
    minPriorityFeeWei: 100_000_000n,
    gasPriceMultiplierBps: 11_000,
    estimatedWithdrawGasOverride: null,
    maxWithdrawGas: 14_500_000n,
    localProofVerify: true,
    allowContractRecipients: false,
    minRootFreshnessMargin: 5,
    failedNullifierTtlMs: 3_600_000,
    inFlightNullifierTtlMs: 600_000,
    statusCacheTtlMs: 10_000,
    statusRateLimitGlobalMax: 120,
    statusRateLimitPerClientMax: 100,
    trustProxy: false,
    trustProxyHops: 1,
    rpcTimeoutMs: 12_000,
    txConfirmTimeoutMs: 5_000,
    nonceStaleMs: 60_000,
    shutdownGraceMs: 2_000,
    corsOrigins: '*',
    maxBodyBytes: 786_432,
    rateLimitWindowMs: 60_000,
    rateLimitGlobalMax: 100,
    rateLimitPerClientMax: 100,
    ...overrides,
  };
}

function makeMockChain(overrides?: Partial<RelayerChainClient>): RelayerChainClient {
  const allowedPools = new Map([[TEST_POOL.toLowerCase(), TEST_POOL_META]]);
  let nextNonce = 42;
  return {
    relayerAddress: TEST_RELAYER,
    chainId: TEST_CHAIN_ID,
    allowedPools,
    async init() {},
    async getGasPrices() {
      return {
        maxFeePerGas: 2_000_000_000n, // 2 gwei
        maxPriorityFeePerGas: 1_000_000_000n,
      };
    },
    async getRelayerBalance() {
      return parseEther('5');
    },
    async getLastRoot() {
      return SAMPLE_ROOT;
    },
    async getAddressCode() {
      return '0x';
    },
    async isNullifierSpent() {
      return false;
    },
    async checkRootFreshness() {
      return { known: true, fresh: true };
    },
    async simulateWithdraw() {
      return { ok: true };
    },
    async estimateWithdrawGas() {
      return 11_220_000n;
    },
    async getPendingNonce() {
      return nextNonce;
    },
    async getLatestNonce() {
      return nextNonce;
    },
    async getTransactionByHash() {
      return { found: false };
    },
    async broadcastWithdraw(_req, params) {
      nextNonce = params.nonce + 1;
      return SAMPLE_TX_HASH;
    },
    async waitForReceipt() {
      return { status: 'success', blockNumber: 100n };
    },
    ...overrides,
  };
}

describe('Schema & Protocol Validation', () => {
  const ctx = {
    chainId: TEST_CHAIN_ID,
    relayerAddress: TEST_RELAYER,
    allowedPools: new Map([[TEST_POOL.toLowerCase(), TEST_POOL_META]]),
  };

  it('accepts a valid v0.2 Ext6 5/7/33/20 WithdrawalCalldataPayload under the 128 KiB L1 P2P cap', () => {
    const res = validateRelayPayload(makePayload(), ctx);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.data.poolAddress, TEST_POOL);
      assert.equal(res.data.proofBytes, 124_124);
      assert.ok(
        res.data.estimatedRlpTxBytes <= MAX_L1_P2P_TX_BYTES,
        `Expected RLP tx size (${res.data.estimatedRlpTxBytes}) <= ${MAX_L1_P2P_TX_BYTES}`,
      );
      assert.equal(res.data.feeWei, parseEther('0.05'));
    }
  });

  it('rejects disallowed pool address', () => {
    const res = validateRelayPayload(
      makePayload({ poolAddress: DISALLOWED_POOL, to: DISALLOWED_POOL }),
      ctx,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.reason, 'pool_not_allowed');
  });

  it('rejects wrong relayer address', () => {
    const res = validateRelayPayload(makePayload({ relayer: WRONG_RELAYER }), ctx);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.reason, 'wrong_relayer');
  });

  it('rejects zero recipient, zero root, and zero nullifierHash', () => {
    const r1 = validateRelayPayload(makePayload({ recipient: ZERO_ADDRESS }), ctx);
    assert.equal(r1.ok, false);
    if (!r1.ok) assert.equal(r1.reason, 'invalid_recipient');

    const r2 = validateRelayPayload(makePayload({ root: ZERO_BYTES32 }), ctx);
    assert.equal(r2.ok, false);
    if (!r2.ok) assert.equal(r2.reason, 'invalid_bytes32');

    const r3 = validateRelayPayload(makePayload({ nullifierHash: ZERO_BYTES32 }), ctx);
    assert.equal(r3.ok, false);
    if (!r3.ok) assert.equal(r3.reason, 'invalid_bytes32');
  });

  it('rejects invalid proof byte lengths and enforces the hard <= 131,072 B L1 P2P tx cap', () => {
    const shortProof = `0x${'aa'.repeat(1024)}` as Hex;
    const res = validateRelayPayload(makePayload({ proof: shortProof }), ctx);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.reason, 'invalid_proof');

    // Legacy 4/8/40/20 (140,516 B) exceeds L1 P2P cap even if a pool's verifier reports 140,516 B
    const legacyPoolMeta: PoolMetadata = {
      ...TEST_POOL_META,
      expectedProofBytes: 140_516,
    };
    const legacyCtx = {
      ...ctx,
      allowedPools: new Map([[TEST_POOL.toLowerCase(), legacyPoolMeta]]),
    };
    const legacyProof = `0x${'cd'.repeat(140_516)}` as Hex;
    const legacyRes = validateRelayPayload(makePayload({ proof: legacyProof }), legacyCtx);
    assert.equal(legacyRes.ok, false);
    if (!legacyRes.ok) {
      assert.equal(legacyRes.reason, 'tx_exceeds_p2p_limit');
      assert.match(legacyRes.error, /131072/);
    }

    // Borderline proof (< 131,072 B raw, but calldata + EIP-1559 RLP envelope > 131,072 B)
    const borderlinePoolMeta: PoolMetadata = {
      ...TEST_POOL_META,
      expectedProofBytes: 130_800,
    };
    const borderlineCtx = {
      ...ctx,
      allowedPools: new Map([[TEST_POOL.toLowerCase(), borderlinePoolMeta]]),
    };
    const borderlineProof = `0x${'ef'.repeat(130_800)}` as Hex;
    const borderlineRes = validateRelayPayload(
      makePayload({ proof: borderlineProof }),
      borderlineCtx,
    );
    assert.equal(borderlineRes.ok, false);
    if (!borderlineRes.ok) assert.equal(borderlineRes.reason, 'tx_exceeds_p2p_limit');
  });

  it('rejects fee exceeding pool denomination and malformed fee strings', () => {
    const tooHigh = validateRelayPayload(
      makePayload({ fee: (parseEther('1') + 1n).toString() }),
      ctx,
    );
    assert.equal(tooHigh.ok, false);
    if (!tooHigh.ok) assert.equal(tooHigh.reason, 'fee_exceeds_denomination');

    const badFormat = validateRelayPayload(
      { ...makePayload({ omitCalldata: true }), args: { ...makePayload().args as object, fee: '-10' } },
      ctx,
    );
    assert.equal(badFormat.ok, false);
    if (!badFormat.ok) assert.equal(badFormat.reason, 'invalid_fee');
  });

  it('rejects mismatched calldata vs args', () => {
    const tamperedCalldata = encodeFunctionData({
      abi: STARK_POOL_ABI,
      functionName: 'withdraw',
      args: [
        SAMPLE_PROOF_124124,
        SAMPLE_ROOT,
        SAMPLE_NULLIFIER,
        WRONG_RELAYER, // differs from args.recipient
        TEST_RELAYER,
        parseEther('0.05'),
      ],
    });
    const res = validateRelayPayload(makePayload({ calldata: tamperedCalldata }), ctx);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.reason, 'calldata_mismatch');
  });

  it('rejects chainId mismatch and unsupported payload version', () => {
    const badChain = validateRelayPayload(makePayload({ chainId: 1 }), ctx);
    assert.equal(badChain.ok, false);
    if (!badChain.ok) assert.equal(badChain.reason, 'chain_mismatch');

    const badVer = validateRelayPayload(makePayload({ version: 'zerocurve-withdraw-v9.9' }), ctx);
    assert.equal(badVer.ok, false);
    if (!badVer.ok) assert.equal(badVer.reason, 'unsupported_version');
  });
});

describe('Privacy Rate Limiter & Nonce Queue', () => {
  it('enforces per-client and global token buckets and wipes ephemeral buckets on epoch rotation', () => {
    let fakeNow = 1_000_000;
    const limiter = new PrivacyRateLimiter({
      windowMs: 60_000,
      globalMax: 5,
      perClientMax: 2,
      now: () => fakeNow,
    });

    assert.equal(limiter.consume('198.51.100.10').allowed, true);
    assert.equal(limiter.consume('198.51.100.10').allowed, true);
    const blocked = limiter.consume('198.51.100.10');
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSeconds >= 1);
    assert.equal(limiter.activeEphemeralBucketCount, 1);

    // Advance past windowMs -> epoch rotates and wipes all ephemeral client buckets
    fakeNow += 60_001;
    assert.equal(limiter.consume('198.51.100.10').allowed, true);
    assert.equal(limiter.activeEphemeralBucketCount, 1);
  });

  it('serializes concurrent broadcasts strictly in FIFO order with monotonic nonces', async () => {
    const queue = new NonceQueue();
    const assignedNonces: number[] = [];
    const order: number[] = [];

    const submit = (id: number, delayMs: number) =>
      queue.runExclusive(async () => {
        // Simulate stale RPC returning 7 even after tx 1 was sent
        const nonce = queue.resolveNextNonce(7);
        await new Promise((r) => setTimeout(r, delayMs));
        assignedNonces.push(nonce);
        order.push(id);
        queue.commitNonce(nonce);
        return nonce;
      });

    await Promise.all([submit(1, 25), submit(2, 10), submit(3, 5)]);
    assert.deepEqual(order, [1, 2, 3]);
    assert.deepEqual(assignedNonces, [7, 8, 9]);
  });
});

describe('HTTP Server Security, Fee Floor & Zero-IP Logging', () => {
  const capturedLogs: string[] = [];
  let handle: RelayerServerHandle;
  let baseUrl: string;
  let simulateCalls = 0;
  let broadcastCalls = 0;
  let nextNonce = 42;

  before(async () => {
    const mockChain = makeMockChain({
      async simulateWithdraw() {
        simulateCalls += 1;
        return { ok: true };
      },
      async getPendingNonce() {
        return nextNonce;
      },
      async getLatestNonce() {
        return nextNonce;
      },
      async broadcastWithdraw(_req, params) {
        broadcastCalls += 1;
        nextNonce = params.nonce + 1;
        return SAMPLE_TX_HASH;
      },
    });

    const logger = createPrivacyLogger((line) => capturedLogs.push(line));
    handle = createRelayerServer({
      config: makeMockConfig(),
      chain: mockChain,
      logger,
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const started = await handle.start();
    baseUrl = started.url;
  });

  after(async () => {
    await handle.close();
  });

  it('serves GET /status with security headers and live per-pool fee quotes', async () => {
    const res = await fetch(`${baseUrl}/status`, {
      headers: {
        'X-Forwarded-For': '203.0.113.42',
        'User-Agent': 'ZeroCurveTestUA/1.0',
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.equal(res.headers.get('access-control-allow-credentials'), null);

    const body = (await res.json()) as {
      status: string;
      chainId: number;
      relayerAddress: string;
      maxL1TxBytes: number;
      pools: Array<{ address: string; minFeeWei: string; expectedProofBytes: number }>;
      privacy: { zeroIpLogging: boolean };
    };
    assert.equal(body.status, 'ok');
    assert.equal(body.chainId, TEST_CHAIN_ID);
    assert.equal(body.relayerAddress, TEST_RELAYER);
    assert.equal(body.maxL1TxBytes, MAX_L1_P2P_TX_BYTES);
    assert.equal(body.privacy.zeroIpLogging, true);
    assert.equal(body.pools.length, 1);
    assert.equal(body.pools[0]?.address, TEST_POOL);
    assert.equal(body.pools[0]?.expectedProofBytes, DEFAULT_PROOF_BYTES);
    assert.ok(BigInt(body.pools[0]?.minFeeWei ?? '0') > 0n);
  });

  it('handles CORS preflight OPTIONS without credentials', async () => {
    const res = await fetch(`${baseUrl}/relay`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://alpha.zerocurve.cash' },
    });
    assert.equal(res.status, 204);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    assert.equal(res.headers.get('access-control-allow-credentials'), null);
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  });

  it('rejects oversized body with HTTP 413 without simulating or broadcasting', async () => {
    const beforeSim = simulateCalls;
    const beforeTx = broadcastCalls;
    const hugeBody = JSON.stringify({ junk: 'a'.repeat(800_000) });

    const res = await fetch(`${baseUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: hugeBody,
    });
    assert.equal(res.status, 413);
    assert.equal(simulateCalls, beforeSim);
    assert.equal(broadcastCalls, beforeTx);
  });

  it('rejects disallowed pool and wrong relayer with HTTP 400 and 0 RPC calls', async () => {
    const beforeSim = simulateCalls;
    const rPool = await fetch(`${baseUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(makePayload({ poolAddress: DISALLOWED_POOL, to: DISALLOWED_POOL })),
    });
    assert.equal(rPool.status, 400);

    const rRelayer = await fetch(`${baseUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(makePayload({ relayer: WRONG_RELAYER })),
    });
    assert.equal(rRelayer.status, 400);
    assert.equal(simulateCalls, beforeSim);
  });

  it('rejects underpaid fee with HTTP 400 BEFORE simulation or broadcast', async () => {
    const beforeSim = simulateCalls;
    const beforeTx = broadcastCalls;

    const res = await fetch(`${baseUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(makePayload({ fee: '1000' })),
    });
    assert.equal(res.status, 400);
    const body = (await res.json()) as { error: string; minFeeWei?: string };
    assert.match(body.error, /fee too low/i);
    assert.ok(body.minFeeWei && BigInt(body.minFeeWei) > 1000n);
    assert.equal(simulateCalls, beforeSim);
    assert.equal(broadcastCalls, beforeTx);
  });

  it('accepts valid payload on POST /relay and NEVER logs client IPs, headers, recipient, nullifier, or proof', async () => {
    const secretRecipient: Address = '0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65';
    const secretNullifier: Hex = `0x${'77'.repeat(32)}`;
    const payload = makePayload({
      recipient: secretRecipient,
      nullifierHash: secretNullifier,
      fee: parseEther('0.05').toString(),
    });

    const res = await fetch(`${baseUrl}/relay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '203.0.113.42, 198.51.100.7',
        'X-Real-IP': '198.51.100.7',
        'User-Agent': 'DistinctSecretBrowser/99.1',
        Referer: 'https://private-origin.invalid/secret-note',
      },
      body: JSON.stringify(payload),
    });

    assert.equal(res.status, 200);
    const body = (await res.json()) as { txHash: Hex };
    assert.equal(body.txHash, SAMPLE_TX_HASH);

    const allLogsLower = capturedLogs.join('\n').toLowerCase();
    assert.ok(capturedLogs.length >= 2, 'Expected operational startup and relay logs');

    // Strict Zero-IP and Zero-PII log assertions
    const forbiddenSubstrings = [
      '203.0.113.42',
      '198.51.100.7',
      'distinctsecretbrowser',
      'private-origin.invalid',
      secretRecipient.toLowerCase(),
      secretNullifier.toLowerCase(),
      SAMPLE_ROOT.toLowerCase(),
      'abababababababababab',
    ];
    for (const forbidden of forbiddenSubstrings) {
      assert.equal(
        allLogsLower.includes(forbidden),
        false,
        `Log output leaked forbidden sensitive token: ${forbidden}`,
      );
    }

    // Ensure no client IP field exists in any JSON log line (excluding the bind host in relayer_started)
    for (const line of capturedLogs) {
      const parsed = JSON.parse(line) as Record<string, unknown>;
      assert.equal('ip' in parsed, false);
      assert.equal('remoteAddress' in parsed, false);
      assert.equal('userAgent' in parsed, false);
      assert.equal('recipient' in parsed, false);
      assert.equal('proof' in parsed, false);
      assert.equal('nullifierHash' in parsed, false);
      if (parsed.event !== 'relayer_started') {
        assert.equal(line.includes('127.0.0.1'), false);
        assert.equal(line.includes('::1'), false);
      }
    }
  });
});

describe('Hardening Regression Suite (R2-01, R2-05, R2-06, R2-08, B-01, B-02, B-07, B-08)', () => {
  it('R2-01: rejects contract recipients and EIP-7702 delegated EOAs BEFORE simulation/broadcast (0 gas)', async () => {
    const CONTRACT_RECIPIENT: Address = '0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc';
    const DELEGATED_EOA: Address = '0x976EA74026E726554dB657fA54763abd0C3a0aa9';
    let simCalls = 0;
    let txCalls = 0;

    const chain = makeMockChain({
      async getAddressCode(addr) {
        if (addr.toLowerCase() === CONTRACT_RECIPIENT.toLowerCase()) return '0x60006000fd';
        if (addr.toLowerCase() === DELEGATED_EOA.toLowerCase()) {
          return `0xef0100${'11'.repeat(20)}` as Hex;
        }
        return '0x';
      },
      async simulateWithdraw() {
        simCalls += 1;
        return { ok: true };
      },
      async broadcastWithdraw() {
        txCalls += 1;
        return SAMPLE_TX_HASH;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ allowContractRecipients: false }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: CONTRACT_RECIPIENT, nullifierHash: `0x${'a1'.repeat(32)}` }),
        ),
      });
      assert.equal(r1.status, 400);
      const b1 = (await r1.json()) as { error: string };
      assert.match(b1.error, /contract recipients|eoa recipient required/i);

      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: DELEGATED_EOA, nullifierHash: `0x${'a2'.repeat(32)}` }),
        ),
      });
      assert.equal(r2.status, 400);
      assert.equal(simCalls, 0, 'Contract/delegated recipient must never trigger simulation');
      assert.equal(txCalls, 0, 'Contract/delegated recipient must never broadcast');
    } finally {
      await srv.close();
    }
  });

  it('R2-01 / B-08: prices exact fee against margined gasLimit (not unmargined estimatedGas)', async () => {
    let simCalls = 0;
    let txCalls = 0;
    const chain = makeMockChain({
      async getGasPrices() {
        return { maxFeePerGas: 10_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n }; // 10 gwei
      },
      async simulateWithdraw() {
        simCalls += 1;
        return { ok: true };
      },
      async estimateWithdrawGas() {
        return 11_200_000n; // gasLimit (+15%) = 12,880,000
      },
      async broadcastWithdraw() {
        txCalls += 1;
        return SAMPLE_TX_HASH;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ relayerFeeBps: 50, gasPriceMultiplierBps: 11_000, minFeeWei: 0n }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      // Pre-sim baseline (11.5M * 11 gwei + 0.005) = 0.1315 ETH; unmargined exact (11.2M) = 0.1282 ETH.
      // 0.135 ETH passes BOTH pre-sim and old unmargined exact, but MUST fail margined gasLimit (12.88M -> 0.14668 ETH)!
      const underMarginedFee = parseEther('0.135').toString();
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ fee: underMarginedFee, nullifierHash: `0x${'b1'.repeat(32)}` }),
        ),
      });
      assert.equal(r1.status, 400);
      const b1 = (await r1.json()) as { error: string; minFeeWei?: string };
      assert.match(b1.error, /margined gas limit/i);
      assert.equal(b1.minFeeWei, parseEther('0.14668').toString());
      assert.equal(simCalls, 1);
      assert.equal(txCalls, 0);

      // Exact margined fee (0.14668 ETH) succeeds
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            fee: parseEther('0.14668').toString(),
            nullifierHash: `0x${'b2'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(r2.status, 200);
      assert.equal(txCalls, 1);
    } finally {
      await srv.close();
    }
  });

  it('R2-01 / R2-06: rejects unknown and near-expiry roots BEFORE simulateWithdraw and quarantines reverted nullifiers', async () => {
    let simCalls = 0;
    let txCalls = 0;
    let rootState: { known: boolean; fresh: boolean } = { known: false, fresh: false };

    const chain = makeMockChain({
      async checkRootFreshness() {
        return rootState;
      },
      async simulateWithdraw() {
        simCalls += 1;
        return { ok: true };
      },
      async broadcastWithdraw() {
        txCalls += 1;
        return SAMPLE_TX_HASH;
      },
      async waitForReceipt() {
        return { status: 'reverted' };
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ failedNullifierTtlMs: 3_600_000 }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      // 1. Unknown root rejected before eth_call simulation
      const rUnknown = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'c1'.repeat(32)}` })),
      });
      assert.equal(rUnknown.status, 400);
      assert.equal(simCalls, 0);

      // 2. Near-expiry root rejected before eth_call simulation
      rootState = { known: true, fresh: false };
      const rStale = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'c2'.repeat(32)}` })),
      });
      assert.equal(rStale.status, 400);
      const bStale = (await rStale.json()) as { error: string };
      assert.match(bStale.error, /ring-buffer expiry|fresher root/i);
      assert.equal(simCalls, 0);

      // 3. Fresh root broadcasts, reverts on-chain, and quarantines nullifier against retries
      rootState = { known: true, fresh: true };
      const revertedNullifier: Hex = `0x${'c3'.repeat(32)}`;
      const rOk = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: revertedNullifier })),
      });
      assert.equal(rOk.status, 200);
      assert.equal(txCalls, 1);

      // Wait briefly for background receipt monitor to quarantine the reverted nullifier
      await new Promise((r) => setTimeout(r, 30));

      const simBeforeRetry = simCalls;
      const rRetry = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: revertedNullifier })),
      });
      assert.equal(rRetry.status, 400);
      const bRetry = (await rRetry.json()) as { error: string };
      assert.match(bRetry.error, /quarantined/i);
      assert.equal(simCalls, simBeforeRetry, 'Quarantined nullifier must not re-invoke RPC simulation');
      assert.equal(txCalls, 1);
    } finally {
      await srv.close();
    }
  });

  it('B-01: handles transient RPC failures inside broadcast slot with HTTP 503 and zero unhandled rejections', async () => {
    let failNonce = true;
    const chain = makeMockChain({
      async getPendingNonce() {
        if (failNonce) throw new Error('RPC upstream 502 https://secret-key@rpc.example.invalid/v2/abc');
        return 10;
      },
      async getLatestNonce() {
        return 10;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig(),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'d1'.repeat(32)}` })),
      });
      assert.equal(r1.status, 503);

      // Server remains healthy and processes subsequent requests once RPC recovers
      failNonce = false;
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'d1'.repeat(32)}` })),
      });
      assert.equal(r2.status, 200);

      // Verify redactSensitiveMessage strips URLs and long hex secrets
      const redacted = redactSensitiveMessage(
        'Failed https://user:pass@rpc.example.invalid/v2/key with 0x' + 'ab'.repeat(32),
      );
      assert.equal(redacted.includes('rpc.example.invalid'), false);
      assert.equal(redacted.includes('abababab'), false);
    } finally {
      await srv.close();
    }
  });

  it('B-02 / R2-05: NonceQueue recovers from dropped mempool txs, avoids blind resetNonce collision, and re-fetches fresh gas prices before signing', async () => {
    // 1. Unit check NonceQueue stale mempool-drop recovery & safe broadcast-error reconciliation
    let fakeNow = 100_000;
    const queue = new NonceQueue({ nonceStaleMs: 60_000, now: () => fakeNow });
    assert.equal(queue.resolveNextNonce(10, 10), 10);
    queue.commitNonce(10, { txHash: SAMPLE_TX_HASH });
    // Immediate next request pipelines at 11 even if pending RPC lags at 10
    assert.equal(queue.resolveNextNonce(10, 10), 11);
    // Broadcast error on tx 11 must NOT blindly wipe committed nonce 10 when RPC lags at 10
    queue.reconcileAfterBroadcastError(10, 10);
    assert.equal(queue.resolveNextNonce(10, 10), 11);
    // After nonceStaleMs elapses with RPC still at 10 (tx 10 evicted from mempool), safely reclaim nonce 10!
    fakeNow += 60_001;
    assert.equal(queue.resolveNextNonce(10, 10), 10);
    // Explicit timeout reconciliation reclaims dropped nonce immediately
    queue.commitNonce(10, { txHash: SAMPLE_TX_HASH });
    queue.markTimedOut(10, 10, 10);
    assert.equal(queue.resolveNextNonce(10, 10), 10);

    // 2. Fresh gas price re-check inside serialized broadcast slot rejects stale-gas spikes
    let gasCallCount = 0;
    let txCalls = 0;
    const chain = makeMockChain({
      async getGasPrices() {
        gasCallCount += 1;
        // 1st call (pre-sim): 2 gwei; 2nd call (inside nonceQueue right before signing): 30 gwei spike!
        return gasCallCount === 1
          ? { maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n }
          : { maxFeePerGas: 30_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n };
      },
      async broadcastWithdraw() {
        txCalls += 1;
        return SAMPLE_TX_HASH;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig(),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const rSpike = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ fee: parseEther('0.05').toString(), nullifierHash: `0x${'e1'.repeat(32)}` }),
        ),
      });
      assert.equal(rSpike.status, 400);
      const bSpike = (await rSpike.json()) as { error: string };
      assert.match(bSpike.error, /gas price increased/i);
      assert.equal(txCalls, 0);
    } finally {
      await srv.close();
    }
  });

  it('R2-06 / B-07 / R2-08: caches /status RPC calls, rate-limits /status, honors TRUST_PROXY safely, and uses FIFO eviction', async () => {
    // 1. FIFO eviction on PrivacyRateLimiter and EphemeralNullifierGuard (no full-map .clear() wipe)
    const limiter = new PrivacyRateLimiter({
      windowMs: 60_000,
      globalMax: 100,
      perClientMax: 1,
      maxClientBuckets: 2,
    });
    assert.equal(limiter.consume('client-a').allowed, true);
    assert.equal(limiter.consume('client-b').allowed, true);
    assert.equal(limiter.consume('client-b').allowed, false);
    // Inserting client-c evicts oldest (client-a), keeping client-b throttled!
    assert.equal(limiter.consume('client-c').allowed, true);
    assert.equal(limiter.activeEphemeralBucketCount, 2);
    assert.equal(limiter.consume('client-b').allowed, false);

    const guard = new EphemeralNullifierGuard({ maxEntries: 2 });
    assert.equal(guard.tryAcquire(TEST_POOL, `0x${'01'.repeat(32)}`).ok, true);
    assert.equal(guard.tryAcquire(TEST_POOL, `0x${'02'.repeat(32)}`).ok, true);
    // All 2 slots are actively in_flight -> fails closed instead of clearing active locks!
    const fullRes = guard.tryAcquire(TEST_POOL, `0x${'03'.repeat(32)}`);
    assert.equal(fullRes.ok, false);
    if (!fullRes.ok) assert.equal(fullRes.reason, 'guard_capacity');
    // Existing in-flight lock is still intact!
    const dupRes = guard.tryAcquire(TEST_POOL, `0x${'01'.repeat(32)}`);
    assert.equal(dupRes.ok, false);
    if (!dupRes.ok) assert.equal(dupRes.reason, 'nullifier_in_flight');

    // 2. /status caching + rate-limiting + TRUST_PROXY + R2-08 relayable flag
    let fakeNow = 500_000;
    let gasRpcCalls = 0;
    let balRpcCalls = 0;
    const chain = makeMockChain({
      async getGasPrices() {
        gasRpcCalls += 1;
        // 200 gwei -> minFeeWei (~2.07 ETH) > 1 ETH denomination -> relayable: false (R2-08)
        return { maxFeePerGas: 200_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n };
      },
      async getRelayerBalance() {
        balRpcCalls += 1;
        return parseEther('5');
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({
        statusCacheTtlMs: 10_000,
        statusRateLimitGlobalMax: 20,
        statusRateLimitPerClientMax: 3,
        trustProxy: false,
      }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
      now: () => fakeNow,
    });
    const { url } = await srv.start();
    try {
      // 3 rapid requests (with spoofed rotating X-Forwarded-For while TRUST_PROXY=false)
      const [s1, s2, s3] = await Promise.all([
        fetch(`${url}/status`, { headers: { 'X-Forwarded-For': '198.51.100.1' } }),
        fetch(`${url}/status`, { headers: { 'X-Forwarded-For': '198.51.100.2' } }),
        fetch(`${url}/status`, { headers: { 'X-Forwarded-For': '198.51.100.3' } }),
      ]);
      assert.equal(s1.status, 200);
      assert.equal(s2.status, 200);
      assert.equal(s3.status, 200);
      assert.equal(gasRpcCalls, 1, 'Concurrent /status requests must coalesce into 1 RPC call');
      assert.equal(balRpcCalls, 1);

      const statusBody = (await s1.json()) as {
        allowContractRecipients: boolean;
        pools: Array<{ relayable: boolean; gasLimit: string }>;
      };
      assert.equal(statusBody.allowContractRecipients, false);
      assert.equal(statusBody.pools[0]?.relayable, false, 'R2-08: unrelayable pool must report relayable=false');
      assert.ok(BigInt(statusBody.pools[0]?.gasLimit ?? '0') > 11_500_000n);

      // 4th request exceeds per-client limit (3) even with a spoofed X-Forwarded-For because TRUST_PROXY=false
      const s4 = await fetch(`${url}/status`, { headers: { 'X-Forwarded-For': '198.51.100.4' } });
      assert.equal(s4.status, 429);
      assert.ok(Number(s4.headers.get('retry-after')) >= 1);

      // Advance past both cache TTL and rate-limit window -> refreshes RPC cleanly
      fakeNow += 61_000;
      const s5 = await fetch(`${url}/status`);
      assert.equal(s5.status, 200);
      assert.equal(gasRpcCalls, 2);
    } finally {
      await srv.close();
    }

    // 3. TRUST_PROXY=true separates X-Forwarded-For clients into distinct ephemeral HMAC buckets without logging IPs
    const proxyLogs: string[] = [];
    const proxySrv = createRelayerServer({
      config: makeMockConfig({
        statusRateLimitGlobalMax: 20,
        statusRateLimitPerClientMax: 1,
        trustProxy: true,
      }),
      chain: makeMockChain(),
      logger: createPrivacyLogger((line) => proxyLogs.push(line)),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const proxyStarted = await proxySrv.start();
    try {
      const p1 = await fetch(`${proxyStarted.url}/status`, {
        headers: { 'X-Forwarded-For': '203.0.113.10' },
      });
      assert.equal(p1.status, 200);
      // Same proxied client hits 429
      const p1Again = await fetch(`${proxyStarted.url}/status`, {
        headers: { 'X-Forwarded-For': '203.0.113.10' },
      });
      assert.equal(p1Again.status, 429);
      // Distinct proxied client succeeds in its own ephemeral bucket
      const p2 = await fetch(`${proxyStarted.url}/status`, {
        headers: { 'X-Forwarded-For': '203.0.113.20' },
      });
      assert.equal(p2.status, 200);

      const joinedProxyLogs = proxyLogs.join('\n');
      assert.equal(joinedProxyLogs.includes('203.0.113.10'), false);
      assert.equal(joinedProxyLogs.includes('203.0.113.20'), false);
    } finally {
      await proxySrv.close();
    }
  });
});

describe('Round 3 Adversarial Relayer Hardening (100 ETH Pool, Concurrency & Ambiguous Broadcast)', () => {
  const POOL_100_ETH: Address = '0x5F8bD49CD9F0cB2bD5Bb9D4320DFe9B61023249D';
  const POOL_100_META: PoolMetadata = {
    address: POOL_100_ETH,
    denominationWei: parseEther('100'),
    verifierAddress: TEST_VERIFIER,
    expectedProofBytes: DEFAULT_PROOF_BYTES,
    rootHistorySize: 100,
  };

  it('R3: handles 100 ETH pool economics cleanly across 10..1000 gwei and 99.99 / 100 ETH fee boundaries', async () => {
    const chain = makeMockChain({
      allowedPools: new Map([[POOL_100_ETH.toLowerCase(), POOL_100_META]]),
      async getGasPrices() {
        // 1000 gwei extreme spike: gasLimit (~9.43M) * 1100 gwei = ~10.373 ETH + 0.5 ETH = ~10.873 ETH <= 100 ETH
        return { maxFeePerGas: 1_000_000_000_000n, maxPriorityFeePerGas: 50_000_000_000n };
      },
      async getRelayerBalance() {
        return parseEther('50');
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({
        allowedPools: [POOL_100_ETH],
        relayerFeeBps: 50,
        gasPriceMultiplierBps: 11_000,
        minFeeWei: 0n,
      }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const statusRes = await fetch(`${url}/status`);
      assert.equal(statusRes.status, 200);
      const statusBody = (await statusRes.json()) as {
        healthy: boolean;
        pools: Array<{
          denominationWei: string;
          serviceFeeWei: string;
          minFeeWei: string;
          relayable: boolean;
        }>;
      };
      assert.equal(statusBody.healthy, true);
      assert.equal(statusBody.pools[0]?.denominationWei, parseEther('100').toString());
      assert.equal(statusBody.pools[0]?.serviceFeeWei, parseEther('0.5').toString());
      assert.equal(statusBody.pools[0]?.relayable, true);

      // fee > 100 ETH MUST reject with HTTP 400
      const rOver = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            poolAddress: POOL_100_ETH,
            to: POOL_100_ETH,
            fee: (parseEther('100') + 1n).toString(),
            nullifierHash: `0x${'f1'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(rOver.status, 400);

      // fee == 99.99 ETH MUST succeed on 100 ETH pool
      const r9999 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            poolAddress: POOL_100_ETH,
            to: POOL_100_ETH,
            fee: parseEther('99.99').toString(),
            nullifierHash: `0x${'f2'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(r9999.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('R3: blocks concurrent same-nullifier flood (strictly 1 broadcast out of 8 parallel requests)', async () => {
    let txCalls = 0;
    const chain = makeMockChain({
      async simulateWithdraw() {
        await new Promise((r) => setTimeout(r, 20));
        return { ok: true };
      },
      async broadcastWithdraw() {
        txCalls += 1;
        await new Promise((r) => setTimeout(r, 20));
        return SAMPLE_TX_HASH;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ rateLimitGlobalMax: 100, rateLimitPerClientMax: 100 }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const sharedNf: Hex = `0x${'e9'.repeat(32)}`;
      const body = JSON.stringify(
        makePayload({ fee: parseEther('0.05').toString(), nullifierHash: sharedNf }),
      );
      const responses = await Promise.all(
        Array.from({ length: 8 }, () =>
          fetch(`${url}/relay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body,
          }),
        ),
      );
      const okCount = responses.filter((r) => r.status === 200).length;
      const errCount = responses.filter((r) => r.status === 400).length;
      assert.equal(okCount, 1, 'Exactly one concurrent request may broadcast');
      assert.equal(errCount, 7, 'All 7 duplicate concurrent requests must be rejected with 400');
      assert.equal(txCalls, 1);
    } finally {
      await srv.close();
    }
  });

  it('R3-01: holds nullifier lock when broadcastWithdraw throws after upstream mempool accepted nonce', async () => {
    let pendingNonce = 20;
    let txCalls = 0;
    const chain = makeMockChain({
      async getPendingNonce() {
        return pendingNonce;
      },
      async getLatestNonce() {
        return 20;
      },
      async broadcastWithdraw() {
        txCalls += 1;
        // Upstream node accepts tx at nonce 20 (bumping pendingNonce -> 21) but times out before HTTP response
        pendingNonce = 21;
        throw new Error('Upstream RPC response timeout after submission');
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig(),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const nf: Hex = `0x${'d9'.repeat(32)}`;
      const payload = JSON.stringify(
        makePayload({ fee: parseEther('0.05').toString(), nullifierHash: nf }),
      );

      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
      });
      assert.equal(r1.status, 502);
      assert.equal(txCalls, 1);

      // Immediate retry MUST be blocked by nullifierGuard (in_flight), NOT broadcast a duplicate tx at nonce 21!
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: payload,
      });
      assert.equal(r2.status, 400);
      assert.equal(txCalls, 1, 'Must NOT rebroadcast duplicate withdrawal on ambiguous timeout');
    } finally {
      await srv.close();
    }
  });

  it('enforces MIN_PRIORITY_FEE_WEI floor in config parsing and getGasPrices() (prevents Sepolia 2 wei stall)', async () => {
    const baseEnv = {
      RPC_URL: 'http://127.0.0.1:8545',
      RELAYER_PRIVATE_KEY: `0x${'1'.repeat(64)}`,
      ALLOWED_POOLS: TEST_POOL,
    };

    // Default MIN_PRIORITY_FEE_WEI = 100_000_000n (0.1 gwei)
    const defaultCfg = parseConfigFromEnv(baseEnv);
    assert.equal(defaultCfg.minPriorityFeeWei, 100_000_000n);

    // Explicit 0n override allowed for tests
    const zeroCfg = parseConfigFromEnv({ ...baseEnv, MIN_PRIORITY_FEE_WEI: '0' });
    assert.equal(zeroCfg.minPriorityFeeWei, 0n);

    // Custom positive value parsed cleanly
    const customCfg = parseConfigFromEnv({ ...baseEnv, MIN_PRIORITY_FEE_WEI: '250000000' });
    assert.equal(customCfg.minPriorityFeeWei, 250_000_000n);

    // Negative value rejected
    assert.throws(
      () => parseConfigFromEnv({ ...baseEnv, MIN_PRIORITY_FEE_WEI: '-1' }),
      /MIN_PRIORITY_FEE_WEI/,
    );

    // Pure floor logic: 2 wei Sepolia tip -> bumped to 0.1 gwei tip and 0.2 gwei maxFee
    const floored = applyPriorityFeeFloor(50_000_000n, 2n, 100_000_000n);
    assert.equal(floored.maxPriorityFeePerGas, 100_000_000n);
    assert.equal(floored.maxFeePerGas, 200_000_000n);

    // Higher RPC fee passes through untouched (and maxFee >= 2 * priorityFee)
    const highRpc = applyPriorityFeeFloor(20_000_000_000n, 2_000_000_000n, 100_000_000n);
    assert.equal(highRpc.maxPriorityFeePerGas, 2_000_000_000n);
    assert.equal(highRpc.maxFeePerGas, 20_000_000_000n);

    // Live viem getGasPrices() against mock JSON-RPC returning 2 wei priority fee & tiny baseFee
    const mockRpc = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          id: number;
          method: string;
        };
        let result: unknown = null;
        if (body.method === 'eth_getBlockByNumber') {
          result = {
            number: '0xbb8000',
            baseFeePerGas: '0x10', // 16 wei
            gasLimit: '0x1c9c380',
            gasUsed: '0x5208',
            timestamp: '0x69350000',
            transactions: [],
          };
        } else if (body.method === 'eth_maxPriorityFeePerGas') {
          result = '0x2'; // 2 wei (Sepolia mempool stall value)
        } else if (body.method === 'eth_gasPrice') {
          result = '0x12';
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
      });
    });

    await new Promise<void>((resolve) => mockRpc.listen(0, '127.0.0.1', resolve));
    const addr = mockRpc.address();
    assert.ok(addr && typeof addr === 'object');
    const mockRpcUrl = `http://127.0.0.1:${addr.port}`;
    try {
      const client = createViemChainClient(
        makeMockConfig({ rpcUrl: mockRpcUrl, minPriorityFeeWei: 100_000_000n }),
      );
      const prices = await client.getGasPrices();
      assert.equal(prices.maxPriorityFeePerGas, 100_000_000n);
      assert.equal(prices.maxFeePerGas, 200_000_000n);
      assert.ok(prices.maxFeePerGas >= prices.maxPriorityFeePerGas);

      // With explicit 0n floor, low RPC tip is not bumped
      const zeroFloorClient = createViemChainClient(
        makeMockConfig({ rpcUrl: mockRpcUrl, minPriorityFeeWei: 0n }),
      );
      const unfloored = await zeroFloorClient.getGasPrices();
      assert.equal(unfloored.maxPriorityFeePerGas, 2n);
      assert.ok(unfloored.maxFeePerGas >= unfloored.maxPriorityFeePerGas * 2n);
    } finally {
      await new Promise<void>((resolve) => mockRpc.close(() => resolve()));
    }
  });
});

describe('OPUS Security Hardening Suite (OPUS-01, OPUS-02, OPUS-03, OPUS-05, OPUS-09)', () => {
  it('OPUS-01: re-checks eth_getCode(recipient) inside nonceQueue right before broadcast (blocks CREATE2/7702 TOCTOU)', async () => {
    const toctouRecipient: Address = '0x8626f6940E2eb28930eFb4CeF49B2d1F2C9C1199';
    let codeCallCount = 0;
    let simCalls = 0;
    let txCalls = 0;

    const chain = makeMockChain({
      async getAddressCode(addr) {
        if (addr.toLowerCase() === toctouRecipient.toLowerCase()) {
          codeCallCount += 1;
          // 1st call (pre-sim): looks like a clean EOA
          // 2nd call (inside nonceQueue right before broadcast): EIP-7702 delegation bytecode appears!
          return codeCallCount === 1 ? '0x' : (`0xef0100${'22'.repeat(20)}` as Hex);
        }
        return '0x';
      },
      async simulateWithdraw() {
        simCalls += 1;
        return { ok: true };
      },
      async broadcastWithdraw() {
        txCalls += 1;
        return SAMPLE_TX_HASH;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ allowContractRecipients: false }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const res = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: toctouRecipient, nullifierHash: `0x${'1a'.repeat(32)}` }),
        ),
      });
      assert.equal(res.status, 400);
      const body = (await res.json()) as { error: string };
      assert.match(body.error, /contract recipients|eoa recipient required/i);
      assert.equal(simCalls, 1, 'Pre-sim should have run when first getCode returned 0x');
      assert.equal(codeCallCount, 2, 'getAddressCode MUST be re-checked inside nonceQueue before broadcast');
      assert.equal(txCalls, 0, 'TOCTOU contract recipient MUST never be broadcast');
    } finally {
      await srv.close();
    }
  });

  it('OPUS-01: EphemeralRecipientGuard quarantines recipient HMAC on revert & broadcast failure (0 RPC calls, FIFO-bounded, zero PII)', async () => {
    // 1. Direct unit check of EphemeralRecipientGuard FIFO eviction, TTL expiry, and zero raw address storage
    let fakeNow = 100_000;
    const guard = new EphemeralRecipientGuard({ now: () => fakeNow, maxEntries: 2 });
    const addrA: Address = '0x1111111111111111111111111111111111111111';
    const addrB: Address = '0x2222222222222222222222222222222222222222';
    const addrC: Address = '0x3333333333333333333333333333333333333333';

    guard.quarantine(addrA, 3_600_000);
    assert.equal(guard.isQuarantined(addrA.toLowerCase()), true);
    assert.equal(guard.isQuarantined(addrA.toUpperCase().replace('0X', '0x')), true);

    // Ensure raw recipient address is NOT stored anywhere inside guard's internal map keys
    const internalEntries = (guard as unknown as { entries: Map<string, number> }).entries;
    for (const storedKey of internalEntries.keys()) {
      assert.equal(storedKey.includes('1111111111111111'), false);
      assert.match(storedKey, /^[0-9a-f]{64}$/);
    }

    guard.quarantine(addrB, 3_600_000);
    guard.quarantine(addrC, 3_600_000); // FIFO-evicts addrA
    assert.equal(guard.activeEntryCount, 2);
    assert.equal(guard.isQuarantined(addrA), false);
    assert.equal(guard.isQuarantined(addrB), true);
    assert.equal(guard.isQuarantined(addrC), true);

    fakeNow += 3_600_001;
    assert.equal(guard.isQuarantined(addrB), false);
    assert.equal(guard.activeEntryCount, 0);

    // 2. On-chain revert quarantines BOTH nullifier AND recipient HMAC (rejecting brand-new nullifier to same recipient with 0 RPC calls)
    const badRecipient: Address = '0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f';
    const cleanRecipient: Address = '0xa0Ee7A142d267C1f36714E4a8F75612F20a79720';
    const broadcastFailRecipient: Address = '0xBcd4042DE499D14e55001CcbB24a551F3b954096';
    let gasRpcCalls = 0;
    let simCalls = 0;
    let txCalls = 0;
    let badRecipientDeployedAfterBroadcast = false;
    let broadcastFailRecipientDeployedAfterBroadcast = false;
    let mode: 'revert' | 'success' | 'broadcast_fail' = 'revert';
    const logs: string[] = [];

    const chain = makeMockChain({
      async getAddressCode(addr) {
        if (addr.toLowerCase() === badRecipient.toLowerCase() && badRecipientDeployedAfterBroadcast) {
          return '0x60006000fd'; // CREATE2 / EIP-7702 TOCTOU code present after revert
        }
        if (
          addr.toLowerCase() === broadcastFailRecipient.toLowerCase() &&
          broadcastFailRecipientDeployedAfterBroadcast
        ) {
          return '0x60006000fd'; // CREATE2 / EIP-7702 TOCTOU code present after broadcast failure
        }
        return '0x';
      },
      async getGasPrices() {
        gasRpcCalls += 1;
        return { maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n };
      },
      async simulateWithdraw() {
        simCalls += 1;
        return { ok: true };
      },
      async broadcastWithdraw() {
        txCalls += 1;
        if (mode === 'broadcast_fail') {
          broadcastFailRecipientDeployedAfterBroadcast = true;
          throw new Error('RPC rejected broadcast after simulation');
        }
        if (mode === 'revert') {
          badRecipientDeployedAfterBroadcast = true;
        }
        return `0x${String(txCalls).padStart(64, '0')}` as Hex;
      },
      async waitForReceipt() {
        return mode === 'revert'
          ? { status: 'reverted', blockNumber: 500n }
          : { status: 'success', blockNumber: 501n };
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ failedNullifierTtlMs: 3_600_000 }),
      chain,
      logger: createPrivacyLogger((line) => logs.push(line)),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      // First relay to badRecipient broadcasts and reverts on-chain
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: badRecipient, nullifierHash: `0x${'2a'.repeat(32)}` }),
        ),
      });
      assert.equal(r1.status, 200);
      await new Promise((r) => setTimeout(r, 30));

      // Second relay to SAME badRecipient with a BRAND-NEW nullifier must be rejected BEFORE any RPC calls!
      const gasBefore = gasRpcCalls;
      const simBefore = simCalls;
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: badRecipient, nullifierHash: `0x${'2b'.repeat(32)}` }),
        ),
      });
      assert.equal(r2.status, 400);
      const b2 = (await r2.json()) as { error: string };
      assert.match(b2.error, /Recipient temporarily quarantined/);
      assert.equal(gasRpcCalls, gasBefore, 'Quarantined recipient must trigger 0 gas RPC calls');
      assert.equal(simCalls, simBefore, 'Quarantined recipient must trigger 0 simulation calls');

      // Relay to an unrelated cleanRecipient still succeeds
      mode = 'success';
      const r3 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: cleanRecipient, nullifierHash: `0x${'2c'.repeat(32)}` }),
        ),
      });
      assert.equal(r3.status, 200);

      // Post-simulation broadcast failure also quarantines BOTH nullifier and recipient
      mode = 'broadcast_fail';
      const failedNf: Hex = `0x${'2d'.repeat(32)}`;
      const r4 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: broadcastFailRecipient, nullifierHash: failedNf }),
        ),
      });
      assert.equal(r4.status, 502);

      const gasBefore5 = gasRpcCalls;
      const r5 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: broadcastFailRecipient, nullifierHash: `0x${'2e'.repeat(32)}` }),
        ),
      });
      assert.equal(r5.status, 400);
      const b5 = (await r5.json()) as { error: string };
      assert.match(b5.error, /Recipient temporarily quarantined/);
      assert.equal(gasRpcCalls, gasBefore5, 'Broadcast-fail quarantined recipient must trigger 0 RPC calls');

      // Same nullifier to a different recipient is also quarantined
      const r6 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: cleanRecipient, nullifierHash: failedNf }),
        ),
      });
      assert.equal(r6.status, 400);
      const b6 = (await r6.json()) as { error: string };
      assert.match(b6.error, /quarantined/i);

      // Zero PII leak check
      const joinedLogs = logs.join('\n').toLowerCase();
      assert.equal(joinedLogs.includes(badRecipient.toLowerCase()), false);
      assert.equal(joinedLogs.includes(broadcastFailRecipient.toLowerCase()), false);
    } finally {
      await srv.close();
    }
  });

  it('OPUS-02: parses rightmost X-Forwarded-For hop, buckets IPv6 by /64 & strips ::ffff:, and isolates malformed junk from global /relay quota', async () => {
    // 1. Config parsing for TRUST_PROXY_HOPS
    const baseEnv = {
      RPC_URL: 'http://127.0.0.1:8545',
      RELAYER_PRIVATE_KEY: `0x${'1'.repeat(64)}`,
      ALLOWED_POOLS: TEST_POOL,
    };
    assert.equal(parseConfigFromEnv(baseEnv).trustProxyHops, 1);
    assert.equal(parseConfigFromEnv({ ...baseEnv, TRUST_PROXY_HOPS: '2' }).trustProxyHops, 2);
    assert.throws(() => parseConfigFromEnv({ ...baseEnv, TRUST_PROXY_HOPS: '0' }), /TRUST_PROXY_HOPS/);
    assert.throws(() => parseConfigFromEnv({ ...baseEnv, TRUST_PROXY_HOPS: '17' }), /TRUST_PROXY_HOPS/);

    // 2. IPv6 /64 bucketing and IPv4-mapped ::ffff: normalization
    assert.equal(normalizeClientIpForBucket('::ffff:198.51.100.10'), '198.51.100.10');
    assert.equal(normalizeClientIpForBucket('::FFFF:c633:640a'), '198.51.100.10');
    assert.equal(normalizeClientIpForBucket('0:0:0:0:0:ffff:198.51.100.10'), '198.51.100.10');
    assert.equal(
      normalizeClientIpForBucket('2001:db8:abcd:12::1'),
      '2001:0db8:abcd:0012::/64',
    );
    assert.equal(
      normalizeClientIpForBucket('2001:0DB8:ABCD:0012:ffff:eeee:dddd:cccc'),
      '2001:0db8:abcd:0012::/64',
    );
    assert.equal(
      normalizeClientIpForBucket('[2001:db8:abcd:12::99]:443'),
      '2001:0db8:abcd:0012::/64',
    );
    assert.equal(
      normalizeClientIpForBucket('2001:db8:abcd:13::1'),
      '2001:0db8:abcd:0013::/64',
    );

    // Rate limiter shares one bucket across rotating /128 suffixes in the same /64 and across IPv4 + ::ffff:
    const v6Limiter = new PrivacyRateLimiter({ windowMs: 60_000, globalMax: 100, perClientMax: 1 });
    assert.equal(v6Limiter.consume('2001:db8:abcd:12::1').allowed, true);
    assert.equal(v6Limiter.consume('2001:db8:abcd:12:aaaa:bbbb:cccc:dddd').allowed, false);
    assert.equal(v6Limiter.consume('2001:db8:abcd:13::1').allowed, true);
    assert.equal(v6Limiter.consume('198.51.100.77').allowed, true);
    assert.equal(v6Limiter.consume('::ffff:198.51.100.77').allowed, false);

    // 3. extractEphemeralClientKey reads rightmost untrusted hop (never spoofable leftmost)
    const fakeReq = (xff: string) =>
      ({
        headers: { 'x-forwarded-for': xff },
        socket: { remoteAddress: '127.0.0.1' },
      }) as unknown as http.IncomingMessage;
    assert.equal(extractEphemeralClientKey(fakeReq('1.1.1.1, 2.2.2.2, 203.0.113.9'), true, 1), '203.0.113.9');
    assert.equal(extractEphemeralClientKey(fakeReq('1.1.1.1, 203.0.113.50, 10.0.0.2'), true, 2), '203.0.113.50');
    assert.equal(extractEphemeralClientKey(fakeReq('203.0.113.50'), true, 3), '203.0.113.50');
    assert.equal(extractEphemeralClientKey(fakeReq('1.1.1.1, 203.0.113.9'), false, 1), '127.0.0.1');

    // 4. HTTP server: spoofed leftmost XFF cannot bypass limit when TRUST_PROXY=true, AND malformed junk
    //    cannot consume the strict global 2/min `/relay` quota!
    const srv = createRelayerServer({
      config: makeMockConfig({
        trustProxy: true,
        trustProxyHops: 1,
        statusRateLimitGlobalMax: 20,
        statusRateLimitPerClientMax: 1,
        rateLimitGlobalMax: 2,
        rateLimitPerClientMax: 2,
      }),
      chain: makeMockChain(),
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      // Spoofed leftmost IP rotation with same rightmost Caddy-appended IP hits 429 on 2nd request
      const s1 = await fetch(`${url}/status`, {
        headers: { 'X-Forwarded-For': '198.51.100.1, 203.0.113.88' },
      });
      assert.equal(s1.status, 200);
      const s2 = await fetch(`${url}/status`, {
        headers: { 'X-Forwarded-For': '198.51.100.2, 203.0.113.88' },
      });
      assert.equal(s2.status, 429, 'Rotating spoofed leftmost XFF must NOT bypass rightmost-hop limit');

      // Rotating IPv6 /128 suffixes under same /64 also share one bucket
      const s3 = await fetch(`${url}/status`, {
        headers: { 'X-Forwarded-For': '2001:db8:beef:1::1' },
      });
      assert.equal(s3.status, 200);
      const s4 = await fetch(`${url}/status`, {
        headers: { 'X-Forwarded-For': '2001:db8:beef:1:dead:beef:cafe:1234' },
      });
      assert.equal(s4.status, 429, 'Rotating IPv6 /128 suffix must NOT bypass /64 bucket');

      // Flood 6 malformed /relay requests (all zero-RPC failures) — MUST NOT consume global 2-token relay quota!
      const junkReqs = [
        fetch(`${url}/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain', 'X-Forwarded-For': '203.0.113.101' },
          body: 'not json',
        }),
        fetch(`${url}/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.102' },
          body: '{broken-json',
        }),
        fetch(`${url}/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.103' },
          body: JSON.stringify(makePayload({ relayer: WRONG_RELAYER })),
        }),
        fetch(`${url}/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.104' },
          body: JSON.stringify(makePayload({ poolAddress: DISALLOWED_POOL, to: DISALLOWED_POOL })),
        }),
        fetch(`${url}/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.105' },
          body: JSON.stringify(makePayload({ fee: '1' })), // static fee floor fail
        }),
        fetch(`${url}/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.106' },
          body: JSON.stringify({ junk: 'a'.repeat(800_000) }), // 413 oversized
        }),
      ];
      const junkRes = await Promise.all(junkReqs);
      assert.deepEqual(
        junkRes.map((r) => r.status),
        [415, 400, 400, 400, 400, 413],
      );

      // Now 2 valid /relay requests MUST still both succeed (proving global quota=2 was untouched by junk!)
      const v1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.201' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'3a'.repeat(32)}` })),
      });
      assert.equal(v1.status, 200);

      const v2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.202' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'3b'.repeat(32)}` })),
      });
      assert.equal(v2.status, 200);

      // 3rd valid /relay request hits strict global limit (429)
      const v3 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.203' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'3c'.repeat(32)}` })),
      });
      assert.equal(v3.status, 429);

      // Single IP flooding > 4 * perClientMax (8) malformed requests hits pre-parse 429
      for (let i = 0; i < 8; i++) {
        const j = await fetch(`${url}/relay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.250' },
          body: '{bad',
        });
        assert.equal(j.status, 400);
      }
      const jBlocked = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.250' },
        body: '{bad',
      });
      assert.equal(jBlocked.status, 429);
    } finally {
      await srv.close();
    }
  });

  it('OPUS-03: GET /job/:txHash tracks pending -> confirmed and pending -> reverted with TTL, clean headers, and zero logging', async () => {
    let fakeNow = 1_000_000;
    const txHash1: Hex = `0x${'aa'.repeat(32)}`;
    const txHash2: Hex = `0x${'bb'.repeat(32)}`;
    const unknownHash: Hex = `0x${'cc'.repeat(32)}`;
    const logs: string[] = [];

    const resolvers = new Map<Hex, (outcome: { status: 'success' | 'reverted'; blockNumber?: bigint } | null) => void>();
    let broadcastIdx = 0;

    const chain = makeMockChain({
      async broadcastWithdraw() {
        broadcastIdx += 1;
        return broadcastIdx === 1 ? txHash1 : txHash2;
      },
      waitForReceipt(hash) {
        return new Promise((resolve) => {
          resolvers.set(hash.toLowerCase() as Hex, resolve);
        });
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig(),
      chain,
      logger: createPrivacyLogger((line) => logs.push(line)),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
      now: () => fakeNow,
    });
    const { url } = await srv.start();
    try {
      // /status advertises endpoints.job
      const st = (await (await fetch(`${url}/status`)).json()) as {
        endpoints: { status: string; relay: string; job: string };
      };
      assert.equal(st.endpoints.job, '/job/{txHash}');

      // Invalid txHash returns 400
      const bad = await fetch(`${url}/job/0x1234`);
      assert.equal(bad.status, 400);

      // Unknown valid txHash returns 200 unknown with Cache-Control: no-store
      const unk = await fetch(`${url}/job/${unknownHash}`, {
        headers: { 'X-Forwarded-For': '198.51.100.77' },
      });
      assert.equal(unk.status, 200);
      assert.equal(unk.headers.get('cache-control'), 'no-store');
      assert.equal(unk.headers.get('access-control-allow-origin'), '*');
      assert.deepEqual(await unk.json(), { txHash: unknownHash, status: 'unknown' });

      // Broadcast tx1 -> immediately pending
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'4a'.repeat(32)}` })),
      });
      assert.equal(r1.status, 200);

      const j1Pending = await fetch(`${url}/job/${txHash1}`);
      assert.equal(j1Pending.status, 200);
      assert.deepEqual(await j1Pending.json(), { txHash: txHash1, status: 'pending' });

      // Resolve tx1 as confirmed at block 9876543
      resolvers.get(txHash1)?.({ status: 'success', blockNumber: 9876543n });
      await new Promise((r) => setTimeout(r, 20));

      // Uppercase hex lookup resolves to normalized confirmed status + blockNumber
      const j1Confirmed = await fetch(`${url}/job/${txHash1.toUpperCase().replace('0X', '0x')}`);
      assert.equal(j1Confirmed.status, 200);
      assert.deepEqual(await j1Confirmed.json(), {
        txHash: txHash1,
        status: 'confirmed',
        blockNumber: '9876543',
      });

      // Broadcast tx2 -> pending -> reverted
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            recipient: '0xa0Ee7A142d267C1f36714E4a8F75612F20a79720',
            nullifierHash: `0x${'4b'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(r2.status, 200);
      assert.deepEqual(await (await fetch(`${url}/job/${txHash2}`)).json(), {
        txHash: txHash2,
        status: 'pending',
      });

      resolvers.get(txHash2)?.({ status: 'reverted', blockNumber: 9876544n });
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(await (await fetch(`${url}/job/${txHash2}`)).json(), {
        txHash: txHash2,
        status: 'reverted',
        blockNumber: '9876544',
      });

      // Advance past 30-minute TTL -> expires cleanly to 'unknown'
      fakeNow += 30 * 60 * 1_000 + 1;
      assert.deepEqual(await (await fetch(`${url}/job/${txHash1}`)).json(), {
        txHash: txHash1,
        status: 'unknown',
      });

      // Zero IP and zero txHash logging check
      const joined = logs.join('\n').toLowerCase();
      assert.equal(joined.includes(txHash1.toLowerCase()), false);
      assert.equal(joined.includes(txHash2.toLowerCase()), false);
      assert.equal(joined.includes(unknownHash.toLowerCase()), false);
      assert.equal(joined.includes('198.51.100.77'), false);
    } finally {
      await srv.close();
    }
  });

  it('OPUS-05: exposes latestRoot per pool inside cached GET /status without per-request RPC amplification', async () => {
    const poolA: Address = TEST_POOL;
    const poolB: Address = '0x5F8bD49CD9F0cB2bD5Bb9D4320DFe9B61023249D';
    const rootA: Hex = `0x${'51'.repeat(32)}`;
    const rootB: Hex = `0x${'52'.repeat(32)}`;
    let rootRpcCalls = 0;

    const allowedPools = new Map<string, PoolMetadata>([
      [poolA.toLowerCase(), TEST_POOL_META],
      [
        poolB.toLowerCase(),
        {
          address: poolB,
          denominationWei: parseEther('10'),
          verifierAddress: TEST_VERIFIER,
          expectedProofBytes: DEFAULT_PROOF_BYTES,
          rootHistorySize: 100,
        },
      ],
    ]);

    const chain = makeMockChain({
      allowedPools,
      async getLastRoot(poolAddress) {
        rootRpcCalls += 1;
        return poolAddress.toLowerCase() === poolA.toLowerCase() ? rootA : rootB;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ allowedPools: [poolA, poolB], statusCacheTtlMs: 10_000 }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const [r1, r2, r3] = await Promise.all([
        fetch(`${url}/status`),
        fetch(`${url}/status`),
        fetch(`${url}/status`),
      ]);
      assert.equal(r1.status, 200);
      assert.equal(r2.status, 200);
      assert.equal(r3.status, 200);
      // Exactly 1 getLastRoot call per pool (2 total) across 3 concurrent /status requests
      assert.equal(rootRpcCalls, 2);

      const body = (await r1.json()) as {
        pools: Array<{ address: Address; latestRoot: Hex }>;
      };
      assert.equal(body.pools.length, 2);
      assert.equal(body.pools[0]?.latestRoot, rootA);
      assert.equal(body.pools[1]?.latestRoot, rootB);
    } finally {
      await srv.close();
    }
  });

  it('OPUS-09: checks eth_getTransactionByHash on tracked pending txHash before reusing stale/timed-out nonces', async () => {
    // 1. Direct NonceQueue unit checks
    let fakeNow = 200_000;
    const queue = new NonceQueue({ nonceStaleMs: 60_000, now: () => fakeNow });
    const txHash10: Hex = `0x${'9a'.repeat(32)}`;
    assert.equal(queue.resolveNextNonce(10, 10), 10);
    queue.commitNonce(10, { txHash: txHash10 });
    assert.deepEqual(queue.getLastBroadcast(), { nonce: 10, txHash: txHash10 });

    // Advance past nonceStaleMs while RPC lags at pending=10, latest=10
    fakeNow += 60_001;

    // 1a. Tx is STILL present in mempool at nonce 10 -> MUST NOT roll back onto 10!
    const keptNonce = await queue.resolveNextNonceSafe(10, 10, async (h) => {
      assert.equal(h, txHash10);
      return { found: true, nonce: 10, blockNumber: null };
    });
    assert.equal(keptNonce, 11);

    // 1b. Advance past nonceStaleMs again; RPC throws during getTransactionByHash -> fail closed (keep 11!)
    fakeNow += 60_001;
    const failClosedNonce = await queue.resolveNextNonceSafe(10, 10, async () => {
      throw new Error('RPC timeout');
    });
    assert.equal(failClosedNonce, 11);

    // 1c. markTimedOutSafe while tx is still present -> MUST NOT roll back onto 10!
    await queue.markTimedOutSafe(10, txHash10, 10, 10, async () => ({
      found: true,
      nonce: 10,
      blockNumber: null,
    }));
    assert.equal(queue.resolveNextNonce(10, 10), 11);

    // 1d. Once tx is genuinely absent from mempool ({ found: false }), stale reclaim safely reuses 10
    fakeNow += 60_001;
    const reclaimedNonce = await queue.resolveNextNonceSafe(10, 10, async () => ({
      found: false,
    }));
    assert.equal(reclaimedNonce, 10);

    // 2. End-to-end server test: stale RPC pending nonce does NOT collide when txHash is still in mempool
    let serverNow = 500_000;
    const seenNonces: number[] = [];
    let txLookupCalls = 0;
    const tx1: Hex = `0x${'91'.repeat(32)}`;
    const tx2: Hex = `0x${'92'.repeat(32)}`;

    const chain = makeMockChain({
      async getPendingNonce() {
        return 42; // Lags behind at 42 even after tx1 was sent at 42
      },
      async getLatestNonce() {
        return 42;
      },
      async getTransactionByHash(hash) {
        txLookupCalls += 1;
        if (hash.toLowerCase() === tx1.toLowerCase()) {
          return { found: true, nonce: 42, blockNumber: null };
        }
        return { found: false };
      },
      async broadcastWithdraw(_req, params) {
        seenNonces.push(params.nonce);
        return seenNonces.length === 1 ? tx1 : tx2;
      },
      waitForReceipt() {
        // Never resolves during this test (tx stays pending in mempool)
        return new Promise(() => {});
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({ nonceStaleMs: 10_000, txConfirmTimeoutMs: 600_000 }),
      chain,
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
      now: () => serverNow,
    });
    const { url } = await srv.start();
    try {
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'6a'.repeat(32)}` })),
      });
      assert.equal(r1.status, 200);

      // Advance past nonceStaleMs; RPC still returns pending=42, but tx1 is present via getTransactionByHash
      serverNow += 15_000;
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'6b'.repeat(32)}` })),
      });
      assert.equal(r2.status, 200);
      assert.ok(txLookupCalls >= 1, 'Expected getTransactionByHash check before stale nonce reuse');
      assert.deepEqual(seenNonces, [42, 43], 'Must NOT reuse nonce 42 while tx1 is still in mempool');
    } finally {
      await srv.close();
    }

    // 3. Live viem createViemChainClient().getTransactionByHash() against mock JSON-RPC
    const mockRpc = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          id: number;
          method: string;
          params?: unknown[];
        };
        let result: unknown = null;
        if (body.method === 'eth_getTransactionByHash' && body.params?.[0] === tx1) {
          result = {
            hash: tx1,
            nonce: '0x2a',
            blockHash: null,
            blockNumber: null,
            transactionIndex: null,
            from: TEST_RELAYER,
            to: TEST_POOL,
            value: '0x0',
            gas: '0x900000',
            gasPrice: '0x3b9aca00',
            input: '0x',
            type: '0x2',
            chainId: '0xaa36a7',
            v: '0x0',
            r: `0x${'1'.repeat(64)}`,
            s: `0x${'2'.repeat(64)}`,
          };
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
      });
    });

    await new Promise<void>((resolve) => mockRpc.listen(0, '127.0.0.1', resolve));
    const addr = mockRpc.address();
    assert.ok(addr && typeof addr === 'object');
    try {
      const viemClient = createViemChainClient(
        makeMockConfig({ rpcUrl: `http://127.0.0.1:${addr.port}` }),
      );
      const found = await viemClient.getTransactionByHash(tx1);
      assert.equal(found.found, true);
      assert.equal(found.nonce, 42);
      assert.equal(found.blockNumber, null);

      const missing = await viemClient.getTransactionByHash(tx2);
      assert.deepEqual(missing, { found: false });
    } finally {
      await new Promise<void>((resolve) => mockRpc.close(() => resolve()));
    }
  });

  it('G4-03: isolates GET /job/:txHash into its own rate-limit bucket so polling cannot 429 GET /status', async () => {
    const srv = createRelayerServer({
      config: makeMockConfig({
        statusRateLimitGlobalMax: 2,
        statusRateLimitPerClientMax: 2,
      }),
      chain: makeMockChain(),
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      // Poll /job/:txHash 10 times (far exceeding /status limit of 2)
      const hash: Hex = `0x${'ab'.repeat(32)}`;
      for (let i = 0; i < 10; i++) {
        const j = await fetch(`${url}/job/${hash}`);
        assert.equal(j.status, 200);
      }
      // GET /status quota (2) MUST remain completely untouched!
      assert.equal((await fetch(`${url}/status`)).status, 200);
      assert.equal((await fetch(`${url}/status`)).status, 200);
      assert.equal((await fetch(`${url}/status`)).status, 429);
      // And /job/:txHash STILL returns 200 after /status is 429!
      assert.equal((await fetch(`${url}/job/${hash}`)).status, 200);
    } finally {
      await srv.close();
    }
  });

  it('G4-04 & G4-06: does not quarantine innocent EOA on non-code revert, and NonceQueue skips pending nonces on gap fill', async () => {
    // 1. G4-06: Gap fill at nonce 10 while nonce 11 is still pending MUST advance to 12 (never collide on 11)
    const queue = new NonceQueue({ nonceStaleMs: 60_000 });
    assert.equal(queue.resolveNextNonce(10, 10), 10);
    queue.commitNonce(10, { txHash: `0x${'10'.repeat(32)}` });
    assert.equal(queue.resolveNextNonce(10, 10), 11);
    queue.commitNonce(11, { txHash: `0x${'11'.repeat(32)}` });
    // Nonce 10 drops and is reclaimed while nonce 11 stays pending
    queue.markTimedOut(10, 10, 10);
    assert.equal(queue.resolveNextNonce(10, 10), 10);
    queue.commitNonce(10, { txHash: `0x${'12'.repeat(32)}` });
    assert.equal(queue.resolveNextNonce(10, 10), 12);

    // 2. G4-04: Innocent EOA recipient (getAddressCode === '0x' after revert) is NOT quarantined
    const innocentEoa: Address = '0x14dC79964da2C08b23698B3D3cc7Ca32193d9955';
    let receiptStatus: 'reverted' | 'success' = 'reverted';
    const srv = createRelayerServer({
      config: makeMockConfig({ failedNullifierTtlMs: 3_600_000 }),
      chain: makeMockChain({
        async getAddressCode() {
          return '0x';
        },
        async waitForReceipt() {
          return { status: receiptStatus, blockNumber: 600n };
        },
      }),
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const { url } = await srv.start();
    try {
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: innocentEoa, nullifierHash: `0x${'7a'.repeat(32)}` }),
        ),
      });
      assert.equal(r1.status, 200);
      await new Promise((r) => setTimeout(r, 30));

      // Reverted nullifier IS quarantined, but innocent EOA with a new note MUST still succeed!
      receiptStatus = 'success';
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({ recipient: innocentEoa, nullifierHash: `0x${'7b'.repeat(32)}` }),
        ),
      });
      assert.equal(r2.status, 200);
    } finally {
      await srv.close();
    }
  });
});

interface E2eVectorFile {
  proof_size_bytes: number;
  root: Hex;
  nullifier_hash: Hex;
  recipient: Address;
  relayer: Address;
  fee: string;
  chain_id: number;
  pool_address: Address;
  proof: Hex;
}

function flipHexByte(hex: Hex, byteOffset: number): Hex {
  const buf = Buffer.from(hex.slice(2), 'hex');
  buf[byteOffset] = (buf[byteOffset] ?? 0) ^ 0x01;
  return `0x${buf.toString('hex')}`;
}

describe('ZeroCurve v0.2 & R3-04 / G4-01: Local <2ms WASM STARK Proof Pre-Verification', () => {
  it('parses v0.2 defaults (LOCAL_PROOF_VERIFY=true, MAX_WITHDRAW_GAS=14.5M <= EIP-7825, 100-root margin)', () => {
    const baseEnv = {
      RPC_URL: 'http://127.0.0.1:8545',
      RELAYER_PRIVATE_KEY: `0x${'1'.repeat(64)}`,
      ALLOWED_POOLS: TEST_POOL,
    };
    const cfg = parseConfigFromEnv(baseEnv);
    assert.equal(cfg.localProofVerify, true);
    assert.equal(cfg.maxWithdrawGas, 14_500_000n);
    assert.ok(cfg.maxWithdrawGas <= EIP7825_MAX_TX_GAS);
    assert.equal(cfg.minRootFreshnessMargin, 5);

    assert.equal(parseConfigFromEnv({ ...baseEnv, LOCAL_PROOF_VERIFY: 'false' }).localProofVerify, false);
    assert.throws(
      () => parseConfigFromEnv({ ...baseEnv, LOCAL_PROOF_VERIFY: 'maybe' }),
      /LOCAL_PROOF_VERIFY/,
    );
    assert.equal(
      parseConfigFromEnv({ ...baseEnv, MAX_WITHDRAW_GAS: EIP7825_MAX_TX_GAS.toString() }).maxWithdrawGas,
      EIP7825_MAX_TX_GAS,
    );
    assert.throws(
      () => parseConfigFromEnv({ ...baseEnv, MAX_WITHDRAW_GAS: (EIP7825_MAX_TX_GAS + 1n).toString() }),
      /EIP-7825/,
    );
    assert.equal(
      parseConfigFromEnv({ ...baseEnv, MIN_ROOT_FRESHNESS_MARGIN: '99' }).minRootFreshnessMargin,
      99,
    );
    assert.throws(
      () => parseConfigFromEnv({ ...baseEnv, MIN_ROOT_FRESHNESS_MARGIN: '100' }),
      /MIN_ROOT_FRESHNESS_MARGIN/,
    );
  });

  it('R3-04 / G4-01: rejects mutated/fake 124,124 B v0.2 proofs locally in <20 ms with 0 RPC calls and 0 global /relay quota consumed', async () => {
    assert.ok(fs.existsSync(E2E_VECTOR_PATH), `Expected v0.2 vector at ${E2E_VECTOR_PATH}`);
    const vec = JSON.parse(fs.readFileSync(E2E_VECTOR_PATH, 'utf8')) as E2eVectorFile;
    assert.equal(vec.proof_size_bytes, DEFAULT_PROOF_BYTES);
    assert.equal((vec.proof.length - 2) / 2, 124_124);

    const poolAddr = getAddress(vec.pool_address);
    const relayerAddr = getAddress(vec.relayer);
    const recipientAddr = getAddress(vec.recipient);

    // 1. Direct WASM verifier sanity & timing check
    const wasmVerify = createWasmLocalVerifier();
    const validInput = {
      proof: vec.proof,
      root: vec.root,
      nullifierHash: vec.nullifier_hash,
      recipient: recipientAddr,
      relayer: relayerAddr,
      feeWei: BigInt(vec.fee),
      chainId: vec.chain_id,
      poolAddress: poolAddr,
    };
    assert.equal(wasmVerify(validInput), true, 'Real v0.2 124,124 B proof must verify locally');

    const mutatedProof = flipHexByte(vec.proof, 64);
    const tMut0 = performance.now();
    const mutatedOk = wasmVerify({ ...validInput, proof: mutatedProof });
    const tMutMs = performance.now() - tMut0;
    assert.equal(mutatedOk, false, 'Mutated 124,124 B proof must fail local verification');
    assert.ok(
      tMutMs < 20,
      `Local mutated proof rejection took ${tMutMs.toFixed(2)} ms; expected < 20 ms`,
    );

    const fakeZeroProof = `0x${'00'.repeat(DEFAULT_PROOF_BYTES)}` as Hex;
    const tZero0 = performance.now();
    const zeroOk = wasmVerify({ ...validInput, proof: fakeZeroProof });
    const tZeroMs = performance.now() - tZero0;
    assert.equal(zeroOk, false, 'All-zero 124,124 B proof must fail local verification');
    assert.ok(
      tZeroMs < 20,
      `Local fake proof rejection took ${tZeroMs.toFixed(2)} ms; expected < 20 ms`,
    );

    // 2. Full HTTP /relay server using REAL WASM pre-verifier (no mock override!) with strict global quota = 1
    let gasRpcCalls = 0;
    let codeRpcCalls = 0;
    let spentRpcCalls = 0;
    let simCalls = 0;
    let broadcastCalls = 0;

    const poolMeta: PoolMetadata = {
      address: poolAddr,
      denominationWei: parseEther('1'),
      verifierAddress: TEST_VERIFIER,
      expectedProofBytes: DEFAULT_PROOF_BYTES,
      rootHistorySize: 100,
    };

    const chain = makeMockChain({
      chainId: vec.chain_id,
      relayerAddress: relayerAddr,
      allowedPools: new Map([[poolAddr.toLowerCase(), poolMeta]]),
      async getGasPrices() {
        gasRpcCalls += 1;
        // Keep dynamic fee well below vec.fee (0.01 ETH): 0.2 gwei * 13.225M * 1.1 = ~0.00291 ETH + 0.005 = ~0.00791 ETH <= 0.01 ETH
        return { maxFeePerGas: 200_000_000n, maxPriorityFeePerGas: 100_000_000n };
      },
      async getAddressCode() {
        codeRpcCalls += 1;
        return '0x';
      },
      async isNullifierSpent() {
        spentRpcCalls += 1;
        return false;
      },
      async simulateWithdraw() {
        simCalls += 1;
        return { ok: true };
      },
      async broadcastWithdraw() {
        broadcastCalls += 1;
        return SAMPLE_TX_HASH;
      },
    });

    const srv = createRelayerServer({
      config: makeMockConfig({
        allowedPools: [poolAddr],
        expectedChainId: vec.chain_id,
        relayerFeeBps: 50,
        minFeeWei: 0n,
        localProofVerify: true,
        trustProxy: true,
        trustProxyHops: 1,
        rateLimitGlobalMax: 1,
        rateLimitPerClientMax: 1,
      }),
      chain,
      logger: createPrivacyLogger(() => {}),
      // Intentionally omit `localProofVerifier` so the server uses the REAL bundled WASM verifier!
    });
    const { url } = await srv.start();
    try {
      const statusBody = (await (await fetch(`${url}/status`)).json()) as {
        localProofVerify: boolean;
        pools: Array<{ expectedProofBytes: number }>;
      };
      assert.equal(statusBody.localProofVerify, true);
      assert.equal(statusBody.pools[0]?.expectedProofBytes, DEFAULT_PROOF_BYTES);
      gasRpcCalls = 0;

      const buildVecPayload = (overrides?: Partial<{
        proof: Hex;
        root: Hex;
        nullifierHash: Hex;
        recipient: Address;
        fee: string;
      }>) =>
        makePayload({
          chainId: vec.chain_id,
          poolAddress: poolAddr,
          to: poolAddr,
          proof: overrides?.proof ?? vec.proof,
          root: overrides?.root ?? vec.root,
          nullifierHash: overrides?.nullifierHash ?? vec.nullifier_hash,
          recipient: overrides?.recipient ?? recipientAddr,
          relayer: relayerAddr,
          fee: overrides?.fee ?? vec.fee,
        });

      // Flood 5 distinct invalid 124,124 B proofs from rotating attacker IPs -> ALL must reject locally
      // with HTTP 400, 0 RPC calls, and 0 impact on the strict global /relay quota (globalMax = 1)!
      const invalidBodies = [
        JSON.stringify(buildVecPayload({ proof: mutatedProof })),
        JSON.stringify(buildVecPayload({ proof: fakeZeroProof })),
        JSON.stringify(buildVecPayload({ proof: `0x${'ff'.repeat(DEFAULT_PROOF_BYTES)}` as Hex })),
        JSON.stringify(buildVecPayload({ recipient: TEST_RECIPIENT })),
        JSON.stringify(buildVecPayload({ fee: (BigInt(vec.fee) + 1n).toString() })),
      ];

      const httpTimingsMs: number[] = [];
      for (let i = 0; i < invalidBodies.length; i++) {
        const bodyStr = invalidBodies[i]!;
        const t0 = performance.now();
        const res = await fetch(`${url}/relay`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': `203.0.113.${10 + i}`,
          },
          body: bodyStr,
        });
        httpTimingsMs.push(performance.now() - t0);
        assert.equal(res.status, 400);
        const body = (await res.json()) as { error: string };
        assert.match(body.error, /invalid stark proof.*local pre-verification/i);
      }

      // Median steady-state HTTP local rejection (including 500 KB JSON parse + ABI check + WASM verify) must be < 100 ms
      const sortedHttpMs = [...httpTimingsMs].sort((a, b) => a - b);
      const medianHttpMs = sortedHttpMs[Math.floor(sortedHttpMs.length / 2)]!;
      assert.ok(
        medianHttpMs < 100,
        `Median HTTP local invalid-proof rejection took ${medianHttpMs.toFixed(2)} ms (all: ${httpTimingsMs.map((n) => n.toFixed(1)).join(', ')} ms); expected < 100 ms`,
      );

      assert.equal(simCalls, 0, 'Invalid proofs must trigger 0 simulateWithdraw RPC calls');
      assert.equal(gasRpcCalls, 0, 'Invalid proofs must trigger 0 getGasPrices RPC calls');
      assert.equal(codeRpcCalls, 0, 'Invalid proofs must trigger 0 getAddressCode RPC calls');
      assert.equal(spentRpcCalls, 0, 'Invalid proofs must trigger 0 isNullifierSpent RPC calls');
      assert.equal(broadcastCalls, 0, 'Invalid proofs must trigger 0 broadcasts');

      // Now submit the REAL valid 124,124 B proof from an honest user -> MUST return 200 (proving global quota=1 was untouched!)
      const validRes = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-For': '203.0.113.200',
        },
        body: JSON.stringify(buildVecPayload()),
      });
      assert.equal(validRes.status, 200);
      assert.equal(simCalls, 1);
      assert.equal(broadcastCalls, 1);

      // A second valid proof now hits strict global quota=1 (HTTP 429)
      const rateLimitedRes = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-For': '203.0.113.201',
        },
        body: JSON.stringify(buildVecPayload()),
      });
      assert.equal(rateLimitedRes.status, 429);
    } finally {
      await srv.close();
    }
  });

  it('R3-04: custom injected localProofVerifier fails closed on false or thrown error with 0 RPC calls', async () => {
    let simCalls = 0;
    let shouldThrow = false;
    const srv = createRelayerServer({
      config: makeMockConfig({ rateLimitGlobalMax: 1, rateLimitPerClientMax: 1 }),
      chain: makeMockChain({
        async simulateWithdraw() {
          simCalls += 1;
          return { ok: true };
        },
      }),
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: () => {
        if (shouldThrow) throw new Error('simulated verifier panic');
        return false;
      },
    });
    const { url } = await srv.start();
    try {
      const r1 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'8a'.repeat(32)}` })),
      });
      assert.equal(r1.status, 400);

      shouldThrow = true;
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(makePayload({ nullifierHash: `0x${'8b'.repeat(32)}` })),
      });
      assert.equal(r2.status, 400);
      assert.equal(simCalls, 0);
    } finally {
      await srv.close();
    }
  });

  it('G4V2-02: closes quarantine oracle behind local proof verify and never quarantines EOA on generic RPC broadcast error', async () => {
    const quarantinedRecipient: Address = '0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f';
    const innocentEoa: Address = '0x14dC79964da2C08b23698B3D3cc7Ca32193d9955';
    const validProof: Hex = `0x${'aa'.repeat(DEFAULT_PROOF_BYTES)}`;
    const junkProof: Hex = `0x${'bb'.repeat(DEFAULT_PROOF_BYTES)}`;

    const recipientGuard = new EphemeralRecipientGuard();
    recipientGuard.quarantine(quarantinedRecipient, 3_600_000);

    let failBroadcast = true;
    let simCalls = 0;

    const srv = createRelayerServer({
      config: makeMockConfig({ failedNullifierTtlMs: 3_600_000 }),
      chain: makeMockChain({
        async getAddressCode() {
          return '0x';
        },
        async simulateWithdraw() {
          simCalls += 1;
          return { ok: true };
        },
        async broadcastWithdraw(_req, params) {
          if (failBroadcast) {
            throw new Error('transient upstream RPC 502 error');
          }
          return `0x${String(params.nonce).padStart(64, '0')}` as Hex;
        },
      }),
      logger: createPrivacyLogger(() => {}),
      recipientGuard,
      localProofVerifier: (input) => input.proof === validProof,
    });

    const { url } = await srv.start();
    try {
      // 1. Junk-proof probe targeting a quarantined recipient MUST return local proof error (NOT quarantine message)
      const probeRes = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            proof: junkProof,
            recipient: quarantinedRecipient,
            nullifierHash: `0x${'9a'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(probeRes.status, 400);
      const probeBody = (await probeRes.json()) as { error: string };
      assert.equal(probeBody.error, 'Invalid STARK proof (failed local pre-verification)');
      assert.equal(simCalls, 0);

      // Valid proof targeting the quarantined recipient still hits quarantine with 0 RPC calls
      const validQuarantinedRes = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            proof: validProof,
            recipient: quarantinedRecipient,
            nullifierHash: `0x${'9b'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(validQuarantinedRes.status, 400);
      const validQuarantinedBody = (await validQuarantinedRes.json()) as { error: string };
      assert.match(validQuarantinedBody.error, /Recipient temporarily quarantined/);
      assert.equal(simCalls, 0);

      // 2. Generic RPC broadcast failure for an EOA recipient MUST NOT quarantine that EOA
      const failRes = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            proof: validProof,
            recipient: innocentEoa,
            nullifierHash: `0x${'9c'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(failRes.status, 502);
      assert.equal(recipientGuard.isQuarantined(innocentEoa), false);

      // Subsequent relay to the SAME EOA with a new nullifier succeeds once RPC recovers
      failBroadcast = false;
      const retryRes = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            proof: validProof,
            recipient: innocentEoa,
            nullifierHash: `0x${'9d'.repeat(32)}`,
          }),
        ),
      });
      assert.equal(retryRes.status, 200);
    } finally {
      await srv.close();
    }
  });

  it('G4V2-03 / OPUSV2-07: chain.init() enforces on-chain StarkVerifier config parity when localProofVerify is enabled', async () => {
    const encodeUint256 = (n: bigint): Hex => `0x${n.toString(16).padStart(64, '0')}`;
    const encodeAddress = (addr: Address): Hex =>
      `0x${addr.slice(2).toLowerCase().padStart(64, '0')}`;

    const sel = {
      DENOMINATION: toFunctionSelector('DENOMINATION()'),
      VERIFIER: toFunctionSelector('VERIFIER()'),
      ROOT_HISTORY_SIZE: toFunctionSelector('ROOT_HISTORY_SIZE()'),
      EXPECTED_PROOF_LEN: toFunctionSelector('EXPECTED_PROOF_LEN()'),
      LOG_TRACE_LEN: toFunctionSelector('LOG_TRACE_LEN()'),
      LOG_BLOWUP: toFunctionSelector('LOG_BLOWUP()'),
      FRI_NUM_ROUNDS: toFunctionSelector('FRI_NUM_ROUNDS()'),
      FRI_NUM_QUERIES: toFunctionSelector('FRI_NUM_QUERIES()'),
      FRI_POW_BITS: toFunctionSelector('FRI_POW_BITS()'),
      EFFECTIVE_DIGEST_BYTES: toFunctionSelector('EFFECTIVE_DIGEST_BYTES()'),
      DOMAIN_SHIFT: toFunctionSelector('DOMAIN_SHIFT()'),
      EXT_DEGREE: toFunctionSelector('EXT_DEGREE()'),
    };

    const verifierParams: Record<string, bigint> = {
      EXPECTED_PROOF_LEN: VENDORED_WASM_VERIFIER_PROFILE.EXPECTED_PROOF_LEN,
      LOG_TRACE_LEN: VENDORED_WASM_VERIFIER_PROFILE.LOG_TRACE_LEN,
      LOG_BLOWUP: VENDORED_WASM_VERIFIER_PROFILE.LOG_BLOWUP,
      FRI_NUM_ROUNDS: VENDORED_WASM_VERIFIER_PROFILE.FRI_NUM_ROUNDS,
      FRI_NUM_QUERIES: VENDORED_WASM_VERIFIER_PROFILE.FRI_NUM_QUERIES,
      FRI_POW_BITS: VENDORED_WASM_VERIFIER_PROFILE.FRI_POW_BITS,
      EFFECTIVE_DIGEST_BYTES: VENDORED_WASM_VERIFIER_PROFILE.EFFECTIVE_DIGEST_BYTES,
      DOMAIN_SHIFT: VENDORED_WASM_VERIFIER_PROFILE.DOMAIN_SHIFT,
      EXT_DEGREE: VENDORED_WASM_VERIFIER_PROFILE.EXT_DEGREE,
    };

    const mockRpc = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          id: number;
          method: string;
          params?: Array<{ to?: string; data?: string }>;
        };
        let result: unknown = '0x';
        if (body.method === 'eth_chainId') {
          result = `0x${TEST_CHAIN_ID.toString(16)}`;
        } else if (body.method === 'eth_getCode') {
          result = '0x6000';
        } else if (body.method === 'eth_call') {
          const data = (body.params?.[0]?.data ?? '').slice(0, 10).toLowerCase();
          if (data === sel.DENOMINATION) result = encodeUint256(parseEther('1'));
          else if (data === sel.VERIFIER) result = encodeAddress(TEST_VERIFIER);
          else if (data === sel.ROOT_HISTORY_SIZE) result = encodeUint256(100n);
          else if (data === sel.EXPECTED_PROOF_LEN) result = encodeUint256(verifierParams.EXPECTED_PROOF_LEN!);
          else if (data === sel.LOG_TRACE_LEN) result = encodeUint256(verifierParams.LOG_TRACE_LEN!);
          else if (data === sel.LOG_BLOWUP) result = encodeUint256(verifierParams.LOG_BLOWUP!);
          else if (data === sel.FRI_NUM_ROUNDS) result = encodeUint256(verifierParams.FRI_NUM_ROUNDS!);
          else if (data === sel.FRI_NUM_QUERIES) result = encodeUint256(verifierParams.FRI_NUM_QUERIES!);
          else if (data === sel.FRI_POW_BITS) result = encodeUint256(verifierParams.FRI_POW_BITS!);
          else if (data === sel.EFFECTIVE_DIGEST_BYTES)
            result = encodeUint256(verifierParams.EFFECTIVE_DIGEST_BYTES!);
          else if (data === sel.DOMAIN_SHIFT) result = encodeUint256(verifierParams.DOMAIN_SHIFT!);
          else if (data === sel.EXT_DEGREE) result = encodeUint256(verifierParams.EXT_DEGREE!);
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
      });
    });

    await new Promise<void>((resolve) => mockRpc.listen(0, '127.0.0.1', resolve));
    const addr = mockRpc.address();
    assert.ok(addr && typeof addr === 'object');
    const rpcUrl = `http://127.0.0.1:${addr.port}`;
    try {
      // 1. Exact matching profile succeeds with localProofVerify=true
      const okClient = createViemChainClient(makeMockConfig({ rpcUrl, localProofVerify: true }));
      await okClient.init();
      assert.equal(okClient.allowedPools.get(TEST_POOL.toLowerCase())?.expectedProofBytes, DEFAULT_PROOF_BYTES);

      // 2. Mismatched on-chain immutable (e.g. DOMAIN_SHIFT=5 instead of 3) fails fast at startup
      verifierParams.DOMAIN_SHIFT = 5n;
      const badClient = createViemChainClient(makeMockConfig({ rpcUrl, localProofVerify: true }));
      await assert.rejects(
        () => badClient.init(),
        /DOMAIN_SHIFT=5 \(expected 3\)/,
      );

      // 3. Disabling localProofVerify allows custom verifier profile
      const customClient = createViemChainClient(makeMockConfig({ rpcUrl, localProofVerify: false }));
      await customClient.init();
    } finally {
      await new Promise<void>((resolve) => mockRpc.close(() => resolve()));
    }
  });
});

describe('OPUS2-03: Mainnet Revert-Protected Private Builder Enforcement', () => {
  const baseEnv: Record<string, string> = {
    RPC_URL: 'https://eth-mainnet.example.invalid',
    RELAYER_PRIVATE_KEY: `0x${'1'.repeat(64)}`,
    ALLOWED_POOLS: TEST_POOL,
  };

  it('throws fail-closed when CHAIN_ID=1 without PRIVATE_RPC_URL', () => {
    assert.throws(
      () => parseConfigFromEnv({ ...baseEnv, CHAIN_ID: '1' }),
      /Mainnet \(chainId=1\) requires PRIVATE_RPC_URL.*OPUS2-03/,
    );
  });

  it('succeeds on CHAIN_ID=1 when PRIVATE_RPC_URL is configured and rejects invalid private URLs without leaking secrets', () => {
    const cfg = parseConfigFromEnv({
      ...baseEnv,
      CHAIN_ID: '1',
      PRIVATE_RPC_URL: 'https://rpc.flashbots.net/fast',
    });
    assert.equal(cfg.expectedChainId, 1);
    assert.equal(cfg.privateRpcUrl, 'https://rpc.flashbots.net/fast');
    assert.equal(cfg.allowPublicMempoolMainnet, false);

    // Invalid URL or non-HTTP(S) scheme must throw without echoing secret token in error message
    const secretToken = 'super-secret-builder-key-999';
    assert.throws(
      () =>
        parseConfigFromEnv({
          ...baseEnv,
          CHAIN_ID: '1',
          PRIVATE_RPC_URL: `wss://builder.invalid/${secretToken}`,
        }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /PRIVATE_RPC_URL must start with http:\/\/ or https:\/\//);
        assert.equal(err.message.includes(secretToken), false);
        return true;
      },
    );
  });

  it('succeeds on CHAIN_ID=1 when ALLOW_PUBLIC_MEMPOOL_MAINNET=true is explicitly set', () => {
    const cfg = parseConfigFromEnv({
      ...baseEnv,
      CHAIN_ID: '1',
      ALLOW_PUBLIC_MEMPOOL_MAINNET: 'true',
    });
    assert.equal(cfg.expectedChainId, 1);
    assert.equal(cfg.privateRpcUrl, null);
    assert.equal(cfg.allowPublicMempoolMainnet, true);
  });

  it('allows Sepolia (CHAIN_ID=11155111) without PRIVATE_RPC_URL', () => {
    const cfg = parseConfigFromEnv({
      ...baseEnv,
      CHAIN_ID: '11155111',
    });
    assert.equal(cfg.expectedChainId, 11155111);
    assert.equal(cfg.privateRpcUrl, null);
    assert.equal(cfg.allowPublicMempoolMainnet, false);
  });

  it('exposes revertProtectedBuilder boolean on GET /status without leaking PRIVATE_RPC_URL', async () => {
    const secretPrivateRpc = 'https://rpc.flashbots.net/fast?token=topsecret-builder-api-key';
    const capturedLogs: string[] = [];

    const srvProtected = createRelayerServer({
      config: makeMockConfig({ privateRpcUrl: secretPrivateRpc }),
      chain: makeMockChain(),
      logger: createPrivacyLogger((line) => capturedLogs.push(line)),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });
    const srvPublic = createRelayerServer({
      config: makeMockConfig({ privateRpcUrl: null }),
      chain: makeMockChain(),
      logger: createPrivacyLogger(() => {}),
      localProofVerifier: ALLOW_SYNTHETIC_PROOF,
    });

    const [{ url: protectedUrl }, { url: publicUrl }] = await Promise.all([
      srvProtected.start(),
      srvPublic.start(),
    ]);
    try {
      const protectedRes = await fetch(`${protectedUrl}/status`);
      assert.equal(protectedRes.status, 200);
      const protectedText = await protectedRes.text();
      const protectedBody = JSON.parse(protectedText) as { revertProtectedBuilder: boolean };
      assert.equal(protectedBody.revertProtectedBuilder, true);
      assert.equal(protectedText.includes('flashbots'), false);
      assert.equal(protectedText.includes('topsecret-builder-api-key'), false);

      const allLogs = capturedLogs.join('\n');
      assert.equal(allLogs.includes('flashbots'), false);
      assert.equal(allLogs.includes('topsecret-builder-api-key'), false);

      const publicRes = await fetch(`${publicUrl}/status`);
      assert.equal(publicRes.status, 200);
      const publicBody = (await publicRes.json()) as { revertProtectedBuilder: boolean };
      assert.equal(publicBody.revertProtectedBuilder, false);
    } finally {
      await Promise.all([srvProtected.close(), srvPublic.close()]);
    }
  });

  it('double-enforces OPUS2-03 in chain.init() on actual chainId=1 and routes broadcastWithdraw strictly to PRIVATE_RPC_URL', async () => {
    const encodeUint256 = (n: bigint): Hex => `0x${n.toString(16).padStart(64, '0')}`;
    const encodeAddress = (addr: Address): Hex =>
      `0x${addr.slice(2).toLowerCase().padStart(64, '0')}`;
    const sel = {
      DENOMINATION: toFunctionSelector('DENOMINATION()'),
      VERIFIER: toFunctionSelector('VERIFIER()'),
      ROOT_HISTORY_SIZE: toFunctionSelector('ROOT_HISTORY_SIZE()'),
      EXPECTED_PROOF_LEN: toFunctionSelector('EXPECTED_PROOF_LEN()'),
    };

    const publicMethods: string[] = [];
    const privateMethods: string[] = [];

    const mockPublicRpc = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          id: number;
          method: string;
          params?: Array<{ data?: string }>;
        };
        publicMethods.push(body.method);
        let result: unknown = '0x';
        if (body.method === 'eth_chainId') {
          result = '0x1';
        } else if (body.method === 'eth_getCode') {
          result = '0x6000';
        } else if (body.method === 'eth_call') {
          const data = (body.params?.[0]?.data ?? '').slice(0, 10).toLowerCase();
          if (data === sel.DENOMINATION) result = encodeUint256(parseEther('1'));
          else if (data === sel.VERIFIER) result = encodeAddress(TEST_VERIFIER);
          else if (data === sel.ROOT_HISTORY_SIZE) result = encodeUint256(100n);
          else if (data === sel.EXPECTED_PROOF_LEN) result = encodeUint256(BigInt(DEFAULT_PROOF_BYTES));
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
      });
    });

    const mockPrivateBuilderRpc = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          id: number;
          method: string;
        };
        privateMethods.push(body.method);
        const result = body.method === 'eth_sendRawTransaction' ? SAMPLE_TX_HASH : '0x1';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
      });
    });

    await Promise.all([
      new Promise<void>((resolve) => mockPublicRpc.listen(0, '127.0.0.1', resolve)),
      new Promise<void>((resolve) => mockPrivateBuilderRpc.listen(0, '127.0.0.1', resolve)),
    ]);
    const pubAddr = mockPublicRpc.address();
    const privAddr = mockPrivateBuilderRpc.address();
    assert.ok(pubAddr && typeof pubAddr === 'object');
    assert.ok(privAddr && typeof privAddr === 'object');
    const rpcUrl = `http://127.0.0.1:${pubAddr.port}`;
    const privateRpcUrl = `http://127.0.0.1:${privAddr.port}`;

    try {
      // 1. Even if expectedChainId was omitted (null), chain.init() refuses Mainnet without PRIVATE_RPC_URL
      const unsafeMainnetClient = createViemChainClient(
        makeMockConfig({
          rpcUrl,
          privateRpcUrl: null,
          allowPublicMempoolMainnet: false,
          expectedChainId: null,
          localProofVerify: false,
        }),
      );
      await assert.rejects(
        () => unsafeMainnetClient.init(),
        /Mainnet \(chainId=1\) requires PRIVATE_RPC_URL.*OPUS2-03/,
      );

      // 2. With PRIVATE_RPC_URL configured, init() reads from RPC_URL and broadcastWithdraw() sends ONLY to PRIVATE_RPC_URL
      publicMethods.length = 0;
      privateMethods.length = 0;
      const safeMainnetClient = createViemChainClient(
        makeMockConfig({
          rpcUrl,
          privateRpcUrl,
          allowPublicMempoolMainnet: false,
          expectedChainId: 1,
          localProofVerify: false,
        }),
      );
      await safeMainnetClient.init();
      assert.equal(safeMainnetClient.chainId, 1);
      assert.ok(publicMethods.includes('eth_chainId'));
      assert.equal(privateMethods.length, 0, 'init() must keep all reads on RPC_URL');

      const validated = validateRelayPayload(
        makePayload({ chainId: 1, relayer: safeMainnetClient.relayerAddress }),
        {
          chainId: 1,
          relayerAddress: safeMainnetClient.relayerAddress,
          allowedPools: safeMainnetClient.allowedPools,
        },
      );
      assert.equal(validated.ok, true);
      if (validated.ok) {
        const txHash = await safeMainnetClient.broadcastWithdraw(validated.data, {
          nonce: 0,
          gas: 12_000_000n,
          maxFeePerGas: 2_000_000_000n,
          maxPriorityFeePerGas: 100_000_000n,
        });
        assert.equal(txHash, SAMPLE_TX_HASH);
      }

      assert.equal(
        publicMethods.includes('eth_sendRawTransaction'),
        false,
        'Signed withdrawal must NEVER be sent to public RPC_URL when PRIVATE_RPC_URL is configured',
      );
      assert.deepEqual(
        privateMethods,
        ['eth_sendRawTransaction'],
        'Signed withdrawal must be routed strictly to PRIVATE_RPC_URL',
      );
    } finally {
      await Promise.all([
        new Promise<void>((resolve) => mockPublicRpc.close(() => resolve())),
        new Promise<void>((resolve) => mockPrivateBuilderRpc.close(() => resolve())),
      ]);
    }
  });
});
