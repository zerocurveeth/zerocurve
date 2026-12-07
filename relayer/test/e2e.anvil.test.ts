import assert from 'node:assert/strict';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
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
  getAddress,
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
  EIP7825_MAX_TX_GAS,
  MAX_L1_P2P_TX_BYTES,
  PROTOCOL_VERSION,
  STARK_POOL_ABI,
  WITHDRAW_SIGNATURE,
} from '../src/abi.js';
import { createViemChainClient } from '../src/chain.js';
import type { RelayerConfig } from '../src/config.js';
import {
  createWasmLocalVerifier,
  resolveWasmModulePath,
  type LocalProofVerifier,
} from '../src/localVerifier.js';
import { createPrivacyLogger } from '../src/logger.js';
import { createRelayerServer, type RelayerServerHandle } from '../src/server.js';

const execFileAsync = promisify(execFile);
const requireFromHere = createRequire(import.meta.url);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// Compiled test runs from `relayer/dist-test/test/e2e.anvil.test.js` -> repo root is 3 levels up
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const CONTRACTS_OUT_DIR = path.join(REPO_ROOT, 'contracts', 'out');
const E2E_VECTOR_PATH = path.join(REPO_ROOT, 'test-vectors', 'e2e_withdraw.json');
const PROVER_BIN = path.join(
  REPO_ROOT,
  'prover-zk',
  'target',
  'release',
  'stark-eth-pool-prover',
);

// Initcode deploying 4-byte runtime `0x5b600056` (JUMPDEST; PUSH1 0; JUMP):
// burns all forwarded gas until OOG revert, exercising StarkPool v0.2's 100k-gas-bounded pull-payment fallback.
const REVERTING_GAS_GRIEF_INITCODE: Hex = '0x6004600c60003960046000f35b600056';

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
      profile: 'v0_2_default',
      proofBytes: (params.proof.length - 2) / 2,
      conjecturedSecurityBits: 173,
      johnsonSecurityBits: 102.5,
      bciks20SecurityBits: 101.87,
      locallyVerified: true,
    },
  };
}

describe('Live Anvil End-to-End Relayer Test (Real v0.2 Ext6 5/7/33/20 STARK Proofs + Pull-Payment Pool)', { timeout: 120_000 }, () => {
  let anvilProc: ChildProcess | null = null;
  let relayerHandle: RelayerServerHandle | null = null;
  let pullPaymentRelayerHandle: RelayerServerHandle | null = null;
  let tmpDir: string | null = null;

  let rpcUrl: string;
  let relayerUrl: string;
  let poolAddress: Address;
  let verifierAddress: Address;
  let revertingRecipientAddress: Address;
  let feeWei: bigint;
  let vector: ProverVector;
  let revertingVector: ProverVector;
  let simulateWithdrawCalls = 0;
  let eoaWithdrawGasUsed = 0n;
  const localVerifyDurationsMs: number[] = [];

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
    assert.ok(
      fs.existsSync(E2E_VECTOR_PATH),
      `Expected v0.2 test vector at ${E2E_VECTOR_PATH}`,
    );

    // Sanity check committed v0.2 124,124 B vector directly against bundled Node WASM verifier
    const committedVec = JSON.parse(fs.readFileSync(E2E_VECTOR_PATH, 'utf8')) as ProverVector;
    assert.equal(committedVec.proof_size_bytes, DEFAULT_PROOF_BYTES);
    const localVerify = createWasmLocalVerifier();
    assert.equal(
      localVerify({
        proof: committedVec.proof,
        root: committedVec.root,
        nullifierHash: committedVec.nullifier_hash,
        recipient: getAddress(committedVec.recipient),
        relayer: getAddress(committedVec.relayer),
        feeWei: BigInt(committedVec.fee),
        chainId: committedVec.chain_id,
        poolAddress: getAddress(committedVec.pool_address),
      }),
      true,
      'Committed test-vectors/e2e_withdraw.json must verify via bundled Node WASM verifier',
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

    // 1. Deploy v0.2 StarkVerifier(10, 5, 7, 33, 20, 32, 3) (Ext6 5/7/33/20, 124,124 B) and pull-payment StarkPool(1 ETH, depth 20)
    const verifierArtifact = loadArtifact('StarkVerifier');
    const poolArtifact = loadArtifact('StarkPool');

    const verifierTx = await deployerClient.deployContract({
      abi: verifierArtifact.abi,
      bytecode: verifierArtifact.bytecode.object,
      args: [10n, 5n, 7n, 33n, 20n, 32n, 3n],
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

    // Verify v0.2 StarkPool reports ROOT_HISTORY_SIZE === 100
    const rootHistorySize = await publicClient.readContract({
      address: poolAddress,
      abi: STARK_POOL_ABI,
      functionName: 'ROOT_HISTORY_SIZE',
    });
    assert.equal(rootHistorySize, 100);

    // Deploy reverting / gas-griefing contract recipient (infinite loop OOG on ETH receive)
    const revDeployTx = await deployerClient.sendTransaction({
      data: REVERTING_GAS_GRIEF_INITCODE,
    });
    const revDeployReceipt = await publicClient.waitForTransactionReceipt({ hash: revDeployTx });
    if (!revDeployReceipt.contractAddress) {
      throw new Error('Reverting contract recipient deployment failed');
    }
    revertingRecipientAddress = revDeployReceipt.contractAddress;

    // 2. Start the live ZeroCurve v0.2 reference relayer HTTP server with REAL WASM local pre-verification
    const config: RelayerConfig = {
      rpcUrl,
      privateRpcUrl: null,
      allowPublicMempoolMainnet: false,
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
      txConfirmTimeoutMs: 30_000,
      nonceStaleMs: 60_000,
      shutdownGraceMs: 5_000,
      corsOrigins: '*',
      maxBodyBytes: 786_432,
      rateLimitWindowMs: 60_000,
      // Tight global quota = 3 so flooding 6 mutated proofs proves 0 quota burn!
      rateLimitGlobalMax: 3,
      rateLimitPerClientMax: 3,
    };

    const logger = createPrivacyLogger((line) => capturedLogs.push(line));
    const rawChainClient = createViemChainClient(config);
    await rawChainClient.init();

    // Wrap simulateWithdraw with a spy counter to assert 0 RPC eth_call on locally rejected proofs
    const chainClient = {
      get relayerAddress() {
        return rawChainClient.relayerAddress;
      },
      get chainId() {
        return rawChainClient.chainId;
      },
      get allowedPools() {
        return rawChainClient.allowedPools;
      },
      init: () => rawChainClient.init(),
      getGasPrices: () => rawChainClient.getGasPrices(),
      getRelayerBalance: () => rawChainClient.getRelayerBalance(),
      getLastRoot: (p: Address) => rawChainClient.getLastRoot(p),
      getAddressCode: (a: Address) => rawChainClient.getAddressCode(a),
      isNullifierSpent: (p: Address, nf: Hex) => rawChainClient.isNullifierSpent(p, nf),
      checkRootFreshness: (p: Address, r: Hex, m: number) =>
        rawChainClient.checkRootFreshness(p, r, m),
      simulateWithdraw: (req: Parameters<typeof rawChainClient.simulateWithdraw>[0]) => {
        simulateWithdrawCalls += 1;
        return rawChainClient.simulateWithdraw(req);
      },
      estimateWithdrawGas: (req: Parameters<typeof rawChainClient.estimateWithdrawGas>[0]) =>
        rawChainClient.estimateWithdrawGas(req),
      getPendingNonce: () => rawChainClient.getPendingNonce(),
      getLatestNonce: () => rawChainClient.getLatestNonce(),
      getTransactionByHash: (h: Hex) => rawChainClient.getTransactionByHash(h),
      broadcastWithdraw: (
        req: Parameters<typeof rawChainClient.broadcastWithdraw>[0],
        params: Parameters<typeof rawChainClient.broadcastWithdraw>[1],
      ) => rawChainClient.broadcastWithdraw(req, params),
      waitForReceipt: (h: Hex, t: number) => rawChainClient.waitForReceipt(h, t),
    };

    const realWasmVerify = createWasmLocalVerifier();
    const timedRealWasmVerify: LocalProofVerifier = (input) => {
      const t0 = performance.now();
      const ok = realWasmVerify(input);
      localVerifyDurationsMs.push(performance.now() - t0);
      return ok;
    };

    relayerHandle = createRelayerServer({
      config,
      chain: chainClient,
      logger,
      localProofVerifier: timedRealWasmVerify,
    });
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
      maxWithdrawGas: string;
      localProofVerify: boolean;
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
    assert.ok(BigInt(statusJson.maxWithdrawGas) <= EIP7825_MAX_TX_GAS);
    assert.equal(statusJson.localProofVerify, true);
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

    // 4. Generate REAL v0.2 Ext6 5/7/33/20 (124,124 B) proof for leaf 0 (fresh EOA recipient)
    const vectorPath = path.join(tmpDir, 'withdraw_vector_eoa.json');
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
      '33',
      '--fri-pow-bits',
      '20',
      '--out',
      vectorPath,
    ]);

    vector = JSON.parse(fs.readFileSync(vectorPath, 'utf8')) as ProverVector;
    assert.equal(vector.proof_size_bytes, DEFAULT_PROOF_BYTES);

    // 5. Depositor (Anvil #1) deposits leaf 0 (1 ETH) with `vector.commitment`
    const deposit0Tx = await depositorClient.writeContract({
      address: poolAddress,
      abi: poolArtifact.abi,
      functionName: 'deposit',
      args: [vector.commitment],
      value: parseEther('1'),
    });
    const deposit0Receipt = await publicClient.waitForTransactionReceipt({ hash: deposit0Tx });
    assert.equal(deposit0Receipt.status, 'success');

    const onChainRoot0 = (await publicClient.readContract({
      address: poolAddress,
      abi: poolArtifact.abi,
      functionName: 'getLastRoot',
    })) as Hex;
    assert.equal(onChainRoot0.toLowerCase(), vector.root.toLowerCase());

    // 6. Generate a second note & REAL v0.2 Ext6 5/7/33/20 (124,124 B) proof for leaf 1 (reverting contract recipient)
    const wasmMod = requireFromHere(resolveWasmModulePath()) as {
      generate_note(denom: string): {
        secretHex: Hex;
        nullifierHex: Hex;
        commitmentHex: Hex;
      };
    };
    const note1 = wasmMod.generate_note('1');

    const deposit1Tx = await depositorClient.writeContract({
      address: poolAddress,
      abi: poolArtifact.abi,
      functionName: 'deposit',
      args: [note1.commitmentHex],
      value: parseEther('1'),
    });
    const deposit1Receipt = await publicClient.waitForTransactionReceipt({ hash: deposit1Tx });
    assert.equal(deposit1Receipt.status, 'success');

    const revertingVectorPath = path.join(tmpDir, 'withdraw_vector_reverting.json');
    await execFileAsync(PROVER_BIN, [
      'prove',
      '--secret',
      note1.secretHex,
      '--nullifier',
      note1.nullifierHex,
      '--commitments',
      `${vector.commitment},${note1.commitmentHex}`,
      '--leaf-index',
      '1',
      '--recipient',
      revertingRecipientAddress,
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
      '33',
      '--fri-pow-bits',
      '20',
      '--out',
      revertingVectorPath,
    ]);

    revertingVector = JSON.parse(fs.readFileSync(revertingVectorPath, 'utf8')) as ProverVector;
    assert.equal(revertingVector.proof_size_bytes, DEFAULT_PROOF_BYTES);

    const onChainRoot1 = (await publicClient.readContract({
      address: poolAddress,
      abi: poolArtifact.abi,
      functionName: 'getLastRoot',
    })) as Hex;
    assert.equal(onChainRoot1.toLowerCase(), revertingVector.root.toLowerCase());
  });

  after(async () => {
    if (pullPaymentRelayerHandle) {
      await pullPaymentRelayerHandle.close();
    }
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

  it('R3-04 / G4-01: rejects mutated/fake 124,124 B proofs locally in <20 ms with 0 simulateWithdraw RPC calls, 0 gas, and 0 global quota consumed', async () => {
    const publicClient = createPublicClient({ transport: http(rpcUrl) });
    const nonceBefore = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceBefore = await publicClient.getBalance({ address: relayerAccount.address });
    const simBefore = simulateWithdrawCalls;

    // Pre-serialize 6 mutated/fake 124,124 B proofs (2x the strict global /relay quota of 3!)
    const fakeBodies = [
      buildWebCompatiblePayload({
        chainId: CHAIN_ID,
        poolAddress,
        proof: flipBitInHex(vector.proof, 64),
        root: vector.root,
        nullifierHash: vector.nullifier_hash,
        recipient: freshRecipientAccount.address,
        relayer: relayerAccount.address,
        feeWei,
      }),
      buildWebCompatiblePayload({
        chainId: CHAIN_ID,
        poolAddress,
        proof: `0x${'00'.repeat(DEFAULT_PROOF_BYTES)}` as Hex,
        root: vector.root,
        nullifierHash: vector.nullifier_hash,
        recipient: freshRecipientAccount.address,
        relayer: relayerAccount.address,
        feeWei,
      }),
      buildWebCompatiblePayload({
        chainId: CHAIN_ID,
        poolAddress,
        proof: flipBitInHex(vector.proof, 1024),
        root: vector.root,
        nullifierHash: vector.nullifier_hash,
        recipient: freshRecipientAccount.address,
        relayer: relayerAccount.address,
        feeWei,
      }),
      buildWebCompatiblePayload({
        chainId: CHAIN_ID,
        poolAddress,
        proof: flipBitInHex(vector.proof, 4096),
        root: vector.root,
        nullifierHash: vector.nullifier_hash,
        recipient: freshRecipientAccount.address,
        relayer: relayerAccount.address,
        feeWei,
      }),
      buildWebCompatiblePayload({
        chainId: CHAIN_ID,
        poolAddress,
        proof: flipBitInHex(vector.proof, 8192),
        root: vector.root,
        nullifierHash: vector.nullifier_hash,
        recipient: freshRecipientAccount.address,
        relayer: relayerAccount.address,
        feeWei,
      }),
      buildWebCompatiblePayload({
        chainId: CHAIN_ID,
        poolAddress,
        proof: `0x${'ff'.repeat(DEFAULT_PROOF_BYTES)}` as Hex,
        root: vector.root,
        nullifierHash: vector.nullifier_hash,
        recipient: freshRecipientAccount.address,
        relayer: relayerAccount.address,
        feeWei,
      }),
    ].map((payload) => JSON.stringify(payload));

    const verifyCountBefore = localVerifyDurationsMs.length;
    const httpTimingsMs: number[] = [];
    for (const bodyStr of fakeBodies) {
      const t0 = performance.now();
      const res = await fetch(`${relayerUrl}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: bodyStr,
      });
      httpTimingsMs.push(performance.now() - t0);

      assert.equal(res.status, 400);
      const body = (await res.json()) as { error: string };
      assert.match(body.error, /invalid stark proof.*local pre-verification/i);
    }

    const thisTestVerifyMs = localVerifyDurationsMs.slice(verifyCountBefore);
    assert.equal(thisTestVerifyMs.length, fakeBodies.length);
    const maxLocalVerifyMs = Math.max(...thisTestVerifyMs);
    assert.ok(
      maxLocalVerifyMs < 20,
      `Local WASM verify_proof_bytes took up to ${maxLocalVerifyMs.toFixed(2)} ms (all: ${thisTestVerifyMs.map((n) => n.toFixed(2)).join(', ')} ms); expected < 20 ms`,
    );
    const sortedHttpMs = [...httpTimingsMs].sort((a, b) => a - b);
    const medianHttpMs = sortedHttpMs[Math.floor(sortedHttpMs.length / 2)]!;
    assert.ok(
      medianHttpMs < 100,
      `Median HTTP local invalid-proof rejection took ${medianHttpMs.toFixed(2)} ms (all: ${httpTimingsMs.map((n) => n.toFixed(1)).join(', ')} ms); expected < 100 ms`,
    );

    assert.equal(
      simulateWithdrawCalls,
      simBefore,
      'Locally rejected proofs must trigger 0 simulateWithdraw RPC calls',
    );
    const nonceAfter = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceAfter = await publicClient.getBalance({ address: relayerAccount.address });
    assert.equal(nonceAfter, nonceBefore, 'Mutated proof must spend 0 gas (nonce unchanged)');
    assert.equal(balanceAfter, balanceBefore, 'Mutated proof must spend 0 wei');
  });

  it('R2-01: rejects valid proof targeting contract recipient (deployed bytecode) with HTTP 400 and 0 gas spent', async () => {
    const publicClient = createPublicClient({ transport: http(rpcUrl) });
    const nonceBefore = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceBefore = await publicClient.getBalance({ address: relayerAccount.address });
    const simBefore = simulateWithdrawCalls;

    // Real v0.2 proof bound to the deployed reverting contract recipient -> passes local WASM verify,
    // then rejected at eth_getCode(recipient) BEFORE simulateWithdraw!
    const contractRecipientPayload = buildWebCompatiblePayload({
      chainId: CHAIN_ID,
      poolAddress,
      proof: revertingVector.proof,
      root: revertingVector.root,
      nullifierHash: revertingVector.nullifier_hash,
      recipient: revertingRecipientAddress,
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
    assert.equal(simulateWithdrawCalls, simBefore, 'Contract recipient rejection must not invoke simulateWithdraw');

    const nonceAfter = await publicClient.getTransactionCount({
      address: relayerAccount.address,
    });
    const balanceAfter = await publicClient.getBalance({ address: relayerAccount.address });
    assert.equal(nonceAfter, nonceBefore, 'Contract recipient rejection must spend 0 gas');
    assert.equal(balanceAfter, balanceBefore, 'Contract recipient rejection must spend 0 wei');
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
    eoaWithdrawGasUsed = receipt.gasUsed;
    assert.ok(
      receipt.gasUsed < 14_500_000n && receipt.gasUsed < EIP7825_MAX_TX_GAS,
      `Expected v0.2 withdrawal gasUsed (${receipt.gasUsed}) < 14.5M & EIP-7825 (${EIP7825_MAX_TX_GAS})`,
    );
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

  it('v0.2 pull-payment StarkPool: relaying to a reverting/gas-griefing contract recipient succeeds without reverting or draining relayer gas', async () => {
    const publicClient = createPublicClient({ transport: http(rpcUrl) });

    // Start an opt-in allowContractRecipients=true relayer (still with REAL WASM localProofVerify=true!)
    const pullConfig: RelayerConfig = {
      rpcUrl,
      privateRpcUrl: null,
      allowPublicMempoolMainnet: false,
      privateKey: RELAYER_PK,
      allowedPools: [poolAddress],
      expectedChainId: CHAIN_ID,
      host: '127.0.0.1',
      port: 0,
      relayerFeeBps: 50,
      minFeeWei: parseEther('0.005'),
      minPriorityFeeWei: 100_000_000n,
      gasPriceMultiplierBps: 11_000,
      estimatedWithdrawGasOverride: null,
      maxWithdrawGas: 14_500_000n,
      localProofVerify: true,
      allowContractRecipients: true,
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
      rateLimitGlobalMax: 20,
      rateLimitPerClientMax: 20,
    };

    const pullChainClient = createViemChainClient(pullConfig);
    await pullChainClient.init();
    pullPaymentRelayerHandle = createRelayerServer({
      config: pullConfig,
      chain: pullChainClient,
      logger: createPrivacyLogger(() => {}),
    });
    const { url: pullRelayerUrl } = await pullPaymentRelayerHandle.start();

    const relayerBefore = await publicClient.getBalance({ address: relayerAccount.address });
    const revertingRecipientBefore = await publicClient.getBalance({
      address: revertingRecipientAddress,
    });
    assert.equal(revertingRecipientBefore, 0n);

    const payload = buildWebCompatiblePayload({
      chainId: CHAIN_ID,
      poolAddress,
      proof: revertingVector.proof,
      root: revertingVector.root,
      nullifierHash: revertingVector.nullifier_hash,
      recipient: revertingRecipientAddress,
      relayer: relayerAccount.address,
      feeWei,
    });

    const res = await fetch(`${pullRelayerUrl}/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    assert.equal(res.status, 200);
    const body = (await res.json()) as { txHash: Hex; chainId: number; poolAddress: Address };
    assert.match(body.txHash, /^0x[0-9a-fA-F]{64}$/);

    const receipt = await publicClient.waitForTransactionReceipt({ hash: body.txHash });
    assert.equal(
      receipt.status,
      'success',
      'v0.2 pull-payment StarkPool MUST settle without reverting even for a reverting/gas-griefing recipient',
    );
    assert.ok(
      receipt.gasUsed < 14_500_000n && receipt.gasUsed < EIP7825_MAX_TX_GAS,
      `Reverting recipient gasUsed (${receipt.gasUsed}) must stay strictly under MAX_WITHDRAW_GAS / EIP-7825`,
    );
    if (eoaWithdrawGasUsed > 0n) {
      assert.ok(
        receipt.gasUsed <= eoaWithdrawGasUsed + 150_000n,
        `Reverting/gas-griefing recipient (${receipt.gasUsed}) must not drain relayer gas beyond 100k bounded cap + credit SSTORE (EOA baseline: ${eoaWithdrawGasUsed})`,
      );
    }

    const relayerAfter = await publicClient.getBalance({ address: relayerAccount.address });
    const gasPaid = receipt.gasUsed * receipt.effectiveGasPrice;
    assert.equal(
      relayerAfter,
      relayerBefore - gasPaid + feeWei,
      'Relayer must still receive full feeWei despite reverting recipient',
    );
    assert.ok(
      relayerAfter > relayerBefore,
      'Relayer must still earn positive net profit against reverting/gas-griefing recipient',
    );

    // Reverting contract direct ETH balance stays 0, while its pull-payment credit equals 1 ETH - feeWei!
    const revertingDirectBal = await publicClient.getBalance({
      address: revertingRecipientAddress,
    });
    assert.equal(revertingDirectBal, 0n);

    const creditedWei = await publicClient.readContract({
      address: poolAddress,
      abi: STARK_POOL_ABI,
      functionName: 'pendingWithdrawals',
      args: [revertingRecipientAddress],
    });
    assert.equal(
      creditedWei,
      parseEther('1') - feeWei,
      'Failed/gas-griefing recipient payout must be credited to StarkPool.pendingWithdrawals',
    );

    const isSpent = await publicClient.readContract({
      address: poolAddress,
      abi: STARK_POOL_ABI,
      functionName: 'isSpent',
      args: [revertingVector.nullifier_hash],
    });
    assert.equal(isSpent, true);
  });
});
