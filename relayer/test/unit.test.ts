import assert from 'node:assert/strict';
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
import type { RelayerChainClient } from '../src/chain.js';
import type { RelayerConfig } from '../src/config.js';
import { createPrivacyLogger } from '../src/logger.js';
import { NonceQueue } from '../src/queue.js';
import { PrivacyRateLimiter } from '../src/rateLimit.js';
import { createRelayerServer, type RelayerServerHandle } from '../src/server.js';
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
    gasPriceMultiplierBps: 11_000,
    estimatedWithdrawGasOverride: null,
    maxWithdrawGas: 15_000_000n,
    corsOrigins: '*',
    maxBodyBytes: 786_432,
    rateLimitWindowMs: 60_000,
    rateLimitGlobalMax: 100,
    rateLimitPerClientMax: 100,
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
    const allowedPools = new Map([[TEST_POOL.toLowerCase(), TEST_POOL_META]]);
    const mockChain: RelayerChainClient = {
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
      async isNullifierSpent() {
        return false;
      },
      async simulateWithdraw() {
        simulateCalls += 1;
        return { ok: true };
      },
      async estimateWithdrawGas() {
        return 7_900_000n;
      },
      async getPendingNonce() {
        return nextNonce;
      },
      async broadcastWithdraw(_req, params) {
        broadcastCalls += 1;
        nextNonce = params.nonce + 1;
        return SAMPLE_TX_HASH;
      },
    };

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
