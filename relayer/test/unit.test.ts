import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import { encodeFunctionData, parseEther, type Address, type Hex } from 'viem';
import {
  DEFAULT_PROOF_BYTES,
  MAX_L1_P2P_TX_BYTES,
  PROTOCOL_VERSION,
  STARK_POOL_ABI,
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
import { createPrivacyLogger, redactSensitiveMessage } from '../src/logger.js';
import { EphemeralNullifierGuard, NonceQueue } from '../src/queue.js';
import { PrivacyRateLimiter } from '../src/rateLimit.js';
import {
  createRelayerServer,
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

const SAMPLE_ROOT: Hex = `0x${'11'.repeat(32)}`;
const SAMPLE_NULLIFIER: Hex = `0x${'22'.repeat(32)}`;
const SAMPLE_PROOF_120756: Hex = `0x${'ab'.repeat(DEFAULT_PROOF_BYTES)}`;
const SAMPLE_TX_HASH: Hex = `0x${'ef'.repeat(32)}`;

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
  const proof = overrides?.proof ?? SAMPLE_PROOF_120756;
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
    maxWithdrawGas: 10_500_000n,
    allowContractRecipients: false,
    minRootFreshnessMargin: 5,
    failedNullifierTtlMs: 3_600_000,
    inFlightNullifierTtlMs: 600_000,
    statusCacheTtlMs: 10_000,
    statusRateLimitGlobalMax: 120,
    statusRateLimitPerClientMax: 100,
    trustProxy: false,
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
      return 7_900_000n;
    },
    async getPendingNonce() {
      return nextNonce;
    },
    async getLatestNonce() {
      return nextNonce;
    },
    async broadcastWithdraw(_req, params) {
      nextNonce = params.nonce + 1;
      return SAMPLE_TX_HASH;
    },
    async waitForReceipt() {
      return { status: 'success' };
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

  it('accepts a valid 5/7/34/20 WithdrawalCalldataPayload under the 128 KiB L1 P2P cap', () => {
    const res = validateRelayPayload(makePayload(), ctx);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.data.poolAddress, TEST_POOL);
      assert.equal(res.data.proofBytes, 120_756);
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
        SAMPLE_PROOF_120756,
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
        return 8_000_000n; // gasLimit (+15%) = 9,200,000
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
    });
    const { url } = await srv.start();
    try {
      // Pre-sim baseline (8.2M * 11 gwei + 0.005) = 0.0952 ETH; unmargined exact (8M) = 0.093 ETH.
      // 0.100 ETH passes BOTH pre-sim and old unmargined exact, but MUST fail margined gasLimit (9.2M -> 0.1062 ETH)!
      const underMarginedFee = parseEther('0.100').toString();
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
      assert.equal(b1.minFeeWei, parseEther('0.1062').toString());
      assert.equal(simCalls, 1);
      assert.equal(txCalls, 0);

      // Exact margined fee (0.1062 ETH) succeeds
      const r2 = await fetch(`${url}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          makePayload({
            fee: parseEther('0.1062').toString(),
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
      assert.ok(BigInt(statusBody.pools[0]?.gasLimit ?? '0') > 8_200_000n);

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
    rootHistorySize: 30,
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
