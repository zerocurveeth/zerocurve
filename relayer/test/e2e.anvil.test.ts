import assert from 'node:assert/strict';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  http,
  parseEther,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  DEFAULT_PROOF_BYTES,
  EIP1559_TX_ENVELOPE_BYTES,
  MAX_L1_P2P_TX_BYTES,
  PROTOCOL_VERSION,
  STARK_POOL_ABI,
  WITHDRAW_SIGNATURE,
} from '../src/abi.js';
import { createViemChainClient } from '../src/chain.js';
import type { RelayerConfig } from '../src/config.js';
import { createPrivacyLogger } from '../src/logger.js';
import { createRelayerServer, type RelayerServerHandle } from '../src/server.js';

const execFileAsync = promisify(execFile);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// Compiled test runs from `relayer/dist-test/test/e2e.anvil.test.js` -> repo root is 3 levels up
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const CONTRACTS_OUT_DIR = path.join(REPO_ROOT, 'contracts', 'out');
const PROVER_BIN = path.join(
  REPO_ROOT,
  'prover-zk',
  'target',
  'release',
  'stark-eth-pool-prover',
);

const CHAIN_ID = 31337;

// Standard Foundry Anvil well-known deterministic local test keys (NEVER real mainnet keys)
const DEPLOYER_PK: Hex =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const DEPOSITOR_PK: Hex =
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const RELAYER_PK: Hex =
  '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';

interface CompiledArtifact {
  abi: Abi;
  bytecode: { object: Hex };
}

interface ProverVector {
  proof_size_bytes: number;
  proving_time_ms: number;
  commitment: Hex;
  root: Hex;
  nullifier_hash: Hex;
  recipient: Address;
  relayer: Address;
  fee: string;
  chain_id: number;
  pool_address: Address;
  proof: Hex;
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Could not acquire free port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function resolveAnvilBinary(): string {
  const foundryBin = path.join(os.homedir(), '.foundry', 'bin', 'anvil');
  if (fs.existsSync(foundryBin)) return foundryBin;
  return 'anvil';
}

async function waitForRpc(rpcUrl: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for Anvil RPC at ${rpcUrl}`);
}

function loadArtifact(contractName: string): CompiledArtifact {
  const filePath = path.join(
    CONTRACTS_OUT_DIR,
    `${contractName}.sol`,
    `${contractName}.json`,
  );
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as CompiledArtifact;
  if (!raw.bytecode?.object || !raw.abi) {
    throw new Error(`Invalid Foundry artifact at ${filePath}`);
  }
  return raw;
}

function flipBitInHex(hex: Hex, byteIndex: number): Hex {
  const raw = Buffer.from(hex.slice(2), 'hex');
  raw[byteIndex] = (raw[byteIndex] ?? 0) ^ 0x01;
  return `0x${raw.toString('hex')}`;
}

function buildWebCompatiblePayload(params: {
  chainId: number;
  poolAddress: Address;
  proof: Hex;
  root: Hex;
  nullifierHash: Hex;
  recipient: Address;
  relayer: Address;
  feeWei: bigint;
}) {
  const calldata = encodeFunctionData({
    abi: STARK_POOL_ABI,
    functionName: 'withdraw',
    args: [
      params.proof,
      params.root,
      params.nullifierHash,
      params.recipient,
      params.relayer,
      params.feeWei,
    ],
  });

  return {
    version: PROTOCOL_VERSION,
    chainId: params.chainId,
    poolAddress: params.poolAddress,
    to: params.poolAddress,
    function: WITHDRAW_SIGNATURE,
    calldata,
    args: {
      proof: params.proof,
      root: params.root,
      nullifierHash: params.nullifierHash,
      recipient: params.recipient,
      relayer: params.relayer,
      fee: params.feeWei.toString(),
    },
    meta: {
      profile: 'alpha_default',
      proofBytes: (params.proof.length - 2) / 2,
      conjecturedSecurityBits: 111,
      johnsonSecurityBits: 105,
      bciks20SecurityBits: 69.47,
      locallyVerified: true,
    },
  };
}

describe('Live Anvil End-to-End Relayer Test (Real 5/7/34/20 STARK Proof)', { timeout: 120_000 }, () => {
  let anvilProc: ChildProcess | null = null;
  let relayerHandle: RelayerServerHandle | null = null;
  let tmpDir: string | null = null;

  let rpcUrl: string;
  let relayerUrl: string;
  let poolAddress: Address;
  let verifierAddress: Address;
  let feeWei: bigint;
  let vector: ProverVector;

  const deployerAccount = privateKeyToAccount(DEPLOYER_PK);
  const depositorAccount = privateKeyToAccount(DEPOSITOR_PK);
  const relayerAccount = privateKeyToAccount(RELAYER_PK);
  // Brand-new recipient with zero prior balance and zero on-chain link to depositor or relayer
  const freshRecipientAccount = privateKeyToAccount(generatePrivateKey());

  const capturedLogs: string[] = [];

  before(async () => {
    assert.ok(
      fs.existsSync(PROVER_BIN),
      `Expected compiled prover-zk release binary at ${PROVER_BIN}`,
    );

    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zerocurve-relayer-e2e-'));
    const anvilPort = await getFreePort();
    rpcUrl = `http://127.0.0.1:${anvilPort}`;

    anvilProc = spawn(
      resolveAnvilBinary(),
      [
        '--port',
        String(anvilPort),
        '--chain-id',
        String(CHAIN_ID),
        '--hardfork',
        'prague',
        '--accounts',
        '5',
        '--balance',
        '1000',
        '--gas-limit',
        '30000000',
        '--silent',
      ],
      { stdio: 'ignore' },
    );

    await waitForRpc(rpcUrl);

    const anvilChain = defineChain({
      id: CHAIN_ID,
      name: 'Local Anvil',
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl] } },
    });

    const publicClient = createPublicClient({
      chain: anvilChain,
      transport: http(rpcUrl),
    });
    const deployerClient = createWalletClient({
      account: deployerAccount,
      chain: anvilChain,
      transport: http(rpcUrl),
    });
    const depositorClient = createWalletClient({
      account: depositorAccount,
      chain: anvilChain,
      transport: http(rpcUrl),
    });

    // 1. Deploy StarkVerifier(10, 5, 7, 34, 20, 32, 3) (Alpha default 5/7/34/20) and StarkPool(1 ETH, depth 20)
    const verifierArtifact = loadArtifact('StarkVerifier');
    const poolArtifact = loadArtifact('StarkPool');

    const verifierTx = await deployerClient.deployContract({
      abi: verifierArtifact.abi,
      bytecode: verifierArtifact.bytecode.object,
      args: [10n, 5n, 7n, 34n, 20n, 32n, 3n],
    });
    const verifierReceipt = await publicClient.waitForTransactionReceipt({ hash: verifierTx });
    if (!verifierReceipt.contractAddress) {
      throw new Error('StarkVerifier deployment failed');
    }
    verifierAddress = verifierReceipt.contractAddress;

    const poolTx = await deployerClient.deployContract({
      abi: poolArtifact.abi,
      bytecode: poolArtifact.bytecode.object,
      args: [verifierAddress, parseEther('1'), 20],
    });
    const poolReceipt = await publicClient.waitForTransactionReceipt({ hash: poolTx });
    if (!poolReceipt.contractAddress) {
      throw new Error('StarkPool deployment failed');
    }
    poolAddress = poolReceipt.contractAddress;

    // 2. Start the live ZeroCurve reference relayer HTTP server
    const config: RelayerConfig = {
      rpcUrl,
      privateKey: RELAYER_PK,
      allowedPools: [poolAddress],
      expectedChainId: CHAIN_ID,
      host: '127.0.0.1',
      port: 0,
      relayerFeeBps: 50, // 0.50%
      minFeeWei: parseEther('0.005'),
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
      trustProxyHops: 1,
      rpcTimeoutMs: 12_000,
      txConfirmTimeoutMs: 30_000,
      nonceStaleMs: 60_000,
      shutdownGraceMs: 5_000,
      corsOrigins: '*',
      maxBodyBytes: 786_432,
      rateLimitWindowMs: 60_000,
      rateLimitGlobalMax: 100,
      rateLimitPerClientMax: 100,
    };

    const logger = createPrivacyLogger((line) => capturedLogs.push(line));
    const chainClient = createViemChainClient(config);
    await chainClient.init();

    relayerHandle = createRelayerServer({ config, chain: chainClient, logger });
    const started = await relayerHandle.start();
    relayerUrl = started.url;

    // 3. Query GET /status to get live minimum fee quote, then add a small safety buffer
    const statusRes = await fetch(`${relayerUrl}/status`);
    assert.equal(statusRes.status, 200);
    const statusJson = (await statusRes.json()) as {
      status: string;
      chainId: number;
      relayerAddress: Address;
      maxL1TxBytes: number;
      allowContractRecipients: boolean;
      healthy: boolean;
      pools: Array<{
        address: Address;
        denominationWei: string;
        expectedProofBytes: number;
        latestRoot: Hex;
        minFeeWei: string;
        relayable: boolean;
      }>;
      endpoints: {
        status: string;
        relay: string;
        job: string;
      };
    };
    assert.equal(statusJson.status, 'ok');
    assert.equal(statusJson.chainId, CHAIN_ID);
    assert.equal(
      statusJson.relayerAddress.toLowerCase(),
      relayerAccount.address.toLowerCase(),
    );
    assert.equal(statusJson.maxL1TxBytes, MAX_L1_P2P_TX_BYTES);
    assert.equal(statusJson.allowContractRecipients, false);
    assert.equal(statusJson.healthy, true);
    assert.equal(statusJson.endpoints.job, '/job/{txHash}');
    assert.equal(statusJson.pools.length, 1);
    assert.equal(statusJson.pools[0]?.expectedProofBytes, DEFAULT_PROOF_BYTES);
    assert.equal(statusJson.pools[0]?.denominationWei, parseEther('1').toString());
    assert.match(statusJson.pools[0]?.latestRoot ?? '', /^0x[0-9a-fA-F]{64}$/);
    assert.equal(statusJson.pools[0]?.relayable, true);

    const quotedMinFee = BigInt(statusJson.pools[0]?.minFeeWei ?? '0');
    assert.ok(quotedMinFee > 0n);
    feeWei = quotedMinFee + parseEther('0.005');
    assert.ok(feeWei < parseEther('0.2'), 'Unexpectedly high local Anvil fee quote');

    // 4. Generate a REAL 5/7/34/20 STARK proof via prover-zk bound to freshRecipient + relayer + feeWei
    const vectorPath = path.join(tmpDir, 'withdraw_vector.json');
    await execFileAsync(PROVER_BIN, [
      'prove',
      '--recipient',
      freshRecipientAccount.address,
      '--relayer',
      relayerAccount.address,
      '--fee',
      feeWei.toString(),
      '--chain-id',
      String(CHAIN_ID),
      '--pool-address',
      poolAddress,
      '--log-blowup',
      '5',
      '--fri-rounds',
      '7',
      '--fri-queries',
      '34',
      '--fri-pow-bits',
      '20',
      '--out',
      vectorPath,
    ]);

    vector = JSON.parse(fs.readFileSync(vectorPath, 'utf8')) as ProverVector;
    assert.equal(vector.proof_size_bytes, DEFAULT_PROOF_BYTES);

    // 5. Depositor (Anvil #1) deposits 1 ETH with `vector.commitment`
    const depositTx = await depositorClient.writeContract({
      address: poolAddress,
      abi: poolArtifact.abi,
      functionName: 'deposit',
      args: [vector.commitment],
      value: parseEther('1'),
    });
    const depositReceipt = await publicClient.waitForTransactionReceipt({ hash: depositTx });
    assert.equal(depositReceipt.status, 'success');

    const onChainRoot = (await publicClient.readContract({
      address: poolAddress,
      abi: poolArtifact.abi,
      functionName: 'getLastRoot',
    })) as Hex;
    assert.equal(onChainRoot.toLowerCase(), vector.root.toLowerCase());
  });

  after(async () => {
    if (relayerHandle) {
      await relayerHandle.close();
    }
    if (anvilProc && !anvilProc.killed) {
      anvilProc.kill('SIGTERM');
    }
    if (tmpDir) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('R2-01: rejects contract recipient (deployed bytecode) with HTTP 400 and 0 gas spent', async () => {
    const publicClient = createPublicClient({ transport: http(rpcUrl) });
    const nonceBefore = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceBefore = await publicClient.getBalance({ address: relayerAccount.address });

    // Target a real deployed contract address on Anvil (non-empty bytecode)
    const contractRecipientPayload = buildWebCompatiblePayload({
      chainId: CHAIN_ID,
      poolAddress,
      proof: vector.proof,
      root: vector.root,
      nullifierHash: vector.nullifier_hash,
      recipient: verifierAddress,
      relayer: relayerAccount.address,
      feeWei,
    });

    const res = await fetch(`${relayerUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(contractRecipientPayload),
    });

    assert.equal(res.status, 400);
    const body = (await res.json()) as { error: string };
    assert.match(body.error, /contract recipients|eoa recipient required/i);

    const nonceAfter = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceAfter = await publicClient.getBalance({ address: relayerAccount.address });
    assert.equal(nonceAfter, nonceBefore, 'Contract recipient rejection must spend 0 gas');
    assert.equal(balanceAfter, balanceBefore, 'Contract recipient rejection must spend 0 wei');
  });

  it('rejects tampered proof via eth_call simulation with HTTP 400 and 0 gas spent', async () => {
    const publicClient = createPublicClient({ transport: http(rpcUrl) });
    const nonceBefore = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceBefore = await publicClient.getBalance({ address: relayerAccount.address });

    const tamperedProof = flipBitInHex(vector.proof, 64);
    const payload = buildWebCompatiblePayload({
      chainId: CHAIN_ID,
      poolAddress,
      proof: tamperedProof,
      root: vector.root,
      nullifierHash: vector.nullifier_hash,
      recipient: freshRecipientAccount.address,
      relayer: relayerAccount.address,
      feeWei,
    });

    const res = await fetch(`${relayerUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    assert.equal(res.status, 400);
    const body = (await res.json()) as { error: string };
    assert.match(body.error, /invalid stark proof|simulation failed/i);

    const nonceAfter = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceAfter = await publicClient.getBalance({ address: relayerAccount.address });
    assert.equal(nonceAfter, nonceBefore, 'Tampered proof must spend 0 gas (nonce unchanged)');
    assert.equal(balanceAfter, balanceBefore, 'Tampered proof must spend 0 wei');
  });

  it('rejects underpaid fee with HTTP 400 and 0 gas spent', async () => {
    const publicClient = createPublicClient({ transport: http(rpcUrl) });
    const nonceBefore = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceBefore = await publicClient.getBalance({ address: relayerAccount.address });

    const underpaidPayload = buildWebCompatiblePayload({
      chainId: CHAIN_ID,
      poolAddress,
      proof: vector.proof,
      root: vector.root,
      nullifierHash: vector.nullifier_hash,
      recipient: freshRecipientAccount.address,
      relayer: relayerAccount.address,
      feeWei: 1n,
    });

    const res = await fetch(`${relayerUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(underpaidPayload),
    });

    assert.equal(res.status, 400);
    const body = (await res.json()) as { error: string; minFeeWei?: string };
    assert.match(body.error, /fee too low/i);
    assert.ok(body.minFeeWei && BigInt(body.minFeeWei) > 1n);

    const nonceAfter = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceAfter = await publicClient.getBalance({ address: relayerAccount.address });
    assert.equal(nonceAfter, nonceBefore, 'Underpaid request must spend 0 gas (nonce unchanged)');
    assert.equal(balanceAfter, balanceBefore, 'Underpaid request must spend 0 wei');
  });

  it('relays valid withdrawal via POST /relay, pays fresh recipient and relayer, then rejects replay with 0 gas spent', async () => {
    const publicClient = createPublicClient({ transport: http(rpcUrl) });
    const recipientBefore = await publicClient.getBalance({
      address: freshRecipientAccount.address,
    });
    assert.equal(recipientBefore, 0n);

    const relayerBefore = await publicClient.getBalance({ address: relayerAccount.address });

    const validPayload = buildWebCompatiblePayload({
      chainId: CHAIN_ID,
      poolAddress,
      proof: vector.proof,
      root: vector.root,
      nullifierHash: vector.nullifier_hash,
      recipient: freshRecipientAccount.address,
      relayer: relayerAccount.address,
      feeWei,
    });

    // Submit valid withdrawal (with spoofed privacy-sensitive headers to verify zero logging)
    const res = await fetch(`${relayerUrl}/relay`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.99',
        'User-Agent': 'TorBrowser-Test/14.0',
      },
      body: JSON.stringify(validPayload),
    });

    assert.equal(res.status, 200);
    const body = (await res.json()) as { txHash: Hex; chainId: number; poolAddress: Address };
    assert.match(body.txHash, /^0x[0-9a-fA-F]{64}$/);
    assert.equal(body.chainId, CHAIN_ID);
    assert.equal(body.poolAddress.toLowerCase(), poolAddress.toLowerCase());

    const [tx, receipt] = await Promise.all([
      publicClient.getTransaction({ hash: body.txHash }),
      publicClient.waitForTransactionReceipt({ hash: body.txHash }),
    ]);

    assert.equal(receipt.status, 'success');
    const calldataBytes = (tx.input.length - 2) / 2;
    assert.ok(
      calldataBytes + EIP1559_TX_ENVELOPE_BYTES <= MAX_L1_P2P_TX_BYTES,
      `On-chain withdrawal tx size (${calldataBytes + EIP1559_TX_ENVELOPE_BYTES} B) must fit under Ethereum L1 128 KiB (${MAX_L1_P2P_TX_BYTES} B) P2P cap`,
    );
    assert.equal(
      tx.from.toLowerCase(),
      relayerAccount.address.toLowerCase(),
      'Transaction sender must be relayer EOA (zero link to depositor)',
    );
    assert.notEqual(
      tx.from.toLowerCase(),
      depositorAccount.address.toLowerCase(),
      'Relayer must not equal depositor',
    );

    const recipientAfter = await publicClient.getBalance({
      address: freshRecipientAccount.address,
    });
    const relayerAfter = await publicClient.getBalance({ address: relayerAccount.address });
    const gasPaid = receipt.gasUsed * receipt.effectiveGasPrice;

    assert.equal(
      recipientAfter,
      parseEther('1') - feeWei,
      'Fresh recipient must receive exactly 1 ETH - fee',
    );
    assert.equal(
      relayerAfter,
      relayerBefore - gasPaid + feeWei,
      'Relayer balance delta must equal feeWei - gasPaid',
    );
    assert.ok(
      relayerAfter > relayerBefore,
      'Relayer must earn positive net profit after gas',
    );

    const isSpent = await publicClient.readContract({
      address: poolAddress,
      abi: STARK_POOL_ABI,
      functionName: 'isSpent',
      args: [vector.nullifier_hash],
    });
    assert.equal(isSpent, true);

    // OPUS-03: Verify ephemeral GET /job/:txHash confirms our broadcast tx on live Anvil
    let jobJson: { txHash: Hex; status: string; blockNumber?: string } | null = null;
    for (let attempt = 0; attempt < 20; attempt++) {
      const jobRes = await fetch(`${relayerUrl}/job/${body.txHash}`);
      assert.equal(jobRes.status, 200);
      assert.equal(jobRes.headers.get('cache-control'), 'no-store');
      jobJson = (await jobRes.json()) as { txHash: Hex; status: string; blockNumber?: string };
      if (jobJson.status === 'confirmed') break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(jobJson?.status, 'confirmed');
    assert.equal(jobJson?.blockNumber, receipt.blockNumber.toString());

    // Replay the exact same request -> must return HTTP 400 and spend ZERO gas!
    const nonceAfterSuccess = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceAfterSuccess = await publicClient.getBalance({
      address: relayerAccount.address,
    });

    const replayRes = await fetch(`${relayerUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(validPayload),
    });

    assert.equal(replayRes.status, 400);
    const replayBody = (await replayRes.json()) as { error: string };
    assert.match(replayBody.error, /nullifier already spent/i);

    const nonceAfterReplay = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceAfterReplay = await publicClient.getBalance({
      address: relayerAccount.address,
    });
    assert.equal(nonceAfterReplay, nonceAfterSuccess, 'Replay must spend 0 gas');
    assert.equal(balanceAfterReplay, balanceAfterSuccess, 'Replay must spend 0 wei');

    // Verify zero-IP and zero-PII logging across the entire live E2E run
    const logsLower = capturedLogs.join('\n').toLowerCase();
    assert.equal(logsLower.includes('198.51.100.99'), false);
    assert.equal(logsLower.includes('torbrowser-test'), false);
    assert.equal(logsLower.includes(freshRecipientAccount.address.toLowerCase()), false);
    assert.equal(logsLower.includes(vector.nullifier_hash.toLowerCase()), false);
    assert.equal(logsLower.includes(vector.proof.slice(0, 48).toLowerCase()), false);
  });
});
