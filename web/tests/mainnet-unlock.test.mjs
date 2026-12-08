#!/usr/bin/env node
/**
 * Unit & Build Verification Suite for Ethereum Mainnet (chainId = 1) Unlock
 *
 * Uses esbuild (already bundled with Vite) to load the real TypeScript modules
 * from `web/src/` and verifies:
 *   1. Mainnet deployment config (alphaLocked=false, verifier, 0.01 ETH pool, deployBlock 26588662, empty 0.1..100, empty relayerUrl, fallback RPCs)
 *   2. Auto-denomination selection (`pickDeployedDenomination`)
 *   3. Sourcify / Etherscan contract URL generation
 *   4. Fusaka EIP-7825 withdrawal gas-limit clamping (`computeSafeWithdrawGasLimit` strictly < 16,777,216)
 *   5. Live Ethereum Mainnet Deposit #0 Poseidon2 depth-20 Merkle root exact match
 *   6. Chunked `eth_getLogs` scanner starting at deployBlock 26588662 + 40k -> 10k -> 2k fallback
 *   7. `web/dist/` static bundle & vendored/built WASM asset integrity + OpSec hygiene
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { encodeAbiParameters, isAddress, keccak256, toHex } from 'viem';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_DIR = path.resolve(__dirname, '..');
const DIST_DIR = path.join(WEB_DIR, 'dist');

const MAINNET_VERIFIER = '0xB0838abB6375157F1fbbB51283518779D2f340a3';
const MAINNET_POOL_001 = '0x3AbDA7E930d434FF1744805186EDd09639c4aeB8';
const MAINNET_COMMITMENT_0 = '0x29cd0ced7bba2cf70aed7b5877a2675909070f8d520f18b0798f05db40e29cca';
const MAINNET_ROOT_0 = '0x4f8f5684380797205eb19a5f3235b63b66a22341728d00b83c20a2c734843e5a';

const tmpRoot = path.join(WEB_DIR, '.vite');
fs.mkdirSync(tmpRoot, { recursive: true });
const tmpDir = fs.mkdtempSync(path.join(tmpRoot, 'zc-mainnet-unit-'));

async function loadTsModule(relSrcPath) {
  const outFile = path.join(tmpDir, `${path.basename(relSrcPath, '.ts')}.mjs`);
  await build({
    entryPoints: [path.join(WEB_DIR, relSrcPath)],
    outfile: outFile,
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'es2022',
    packages: 'external',
  });
  return import(pathToFileURL(outFile).href);
}

let passed = 0;
async function check(name, fn) {
  await fn();
  passed += 1;
  console.log(`[PASS] ${name}`);
}

try {
  const deployments = await loadTsModule('src/config/deployments.ts');
  const withdrawalPayload = await loadTsModule('src/crypto/withdrawalPayload.ts');
  const poseidon2 = await loadTsModule('src/crypto/poseidon2.ts');
  const poolState = await loadTsModule('src/hooks/usePoolState.ts');

  await check('Mainnet DEFAULT_DEPLOYMENTS unlocked with exact verified addresses & deployBlock 26588662', () => {
    const m = deployments.DEFAULT_DEPLOYMENTS.mainnet;
    assert.equal(m.chainId, 1);
    assert.equal(m.alphaLocked, false);
    assert.equal(m.isTestnet, false);
    assert.equal(m.verifierAddress, MAINNET_VERIFIER);
    assert.equal(isAddress(m.verifierAddress), true);
    assert.equal(m.deployBlock, 26588662n);
    assert.equal(m.pools['0.01'], MAINNET_POOL_001);
    assert.equal(isAddress(m.pools['0.01']), true);
    assert.equal(deployments.isConfiguredPoolAddress(m.pools['0.01']), true);
    for (const denom of ['0.1', '1', '10', '100']) {
      assert.equal(m.pools[denom], '', `Mainnet ${denom} ETH must remain unconfigured`);
      assert.equal(deployments.isConfiguredPoolAddress(m.pools[denom]), false);
    }
    assert.equal(m.relayerUrl, '');
    assert.equal(m.defaultRpcUrl, 'https://ethereum-rpc.publicnode.com');
    assert.ok(Array.isArray(m.fallbackRpcUrls) && m.fallbackRpcUrls.length >= 1);
    assert.equal(m.explorerUrl, 'https://etherscan.io');
    assert.equal(m.enableExplorerLinks, false);
  });

  await check('pickDeployedDenomination auto-selects 0.01 ETH on Mainnet and preserves deployed denominations', () => {
    const { mainnet, sepolia, anvil } = deployments.DEFAULT_DEPLOYMENTS;
    assert.equal(deployments.pickDeployedDenomination(mainnet, '0.1'), '0.01');
    assert.equal(deployments.pickDeployedDenomination(mainnet, '1'), '0.01');
    assert.equal(deployments.pickDeployedDenomination(mainnet, '10'), '0.01');
    assert.equal(deployments.pickDeployedDenomination(mainnet, '100'), '0.01');
    assert.equal(deployments.pickDeployedDenomination(mainnet, '0.01'), '0.01');
    assert.equal(deployments.pickDeployedDenomination(sepolia, '0.1'), '0.1');
    assert.equal(deployments.pickDeployedDenomination(anvil, '1'), '1');
  });

  await check('getSourcifyContractUrl builds exact Sourcify URLs for Mainnet & Sepolia and null for Anvil', () => {
    assert.equal(
      deployments.getSourcifyContractUrl(1, MAINNET_VERIFIER),
      `https://repo.sourcify.dev/1/${MAINNET_VERIFIER}`,
    );
    assert.equal(
      deployments.getSourcifyContractUrl(1, MAINNET_POOL_001),
      `https://repo.sourcify.dev/1/${MAINNET_POOL_001}`,
    );
    assert.equal(
      deployments.getSourcifyContractUrl(11155111, deployments.DEFAULT_DEPLOYMENTS.sepolia.verifierAddress),
      `https://repo.sourcify.dev/11155111/${deployments.DEFAULT_DEPLOYMENTS.sepolia.verifierAddress}`,
    );
    assert.equal(deployments.getSourcifyContractUrl(31337, MAINNET_POOL_001), null);
  });

  await check('computeSafeWithdrawGasLimit clamps withdraw gas strictly below Fusaka EIP-7825 (16,777,216)', () => {
    const {
      EIP7825_TX_GAS_CAP,
      MAX_WITHDRAW_GAS_LIMIT,
      FALLBACK_WITHDRAW_GAS_LIMIT,
      MIN_WITHDRAW_GAS_LIMIT,
      computeSafeWithdrawGasLimit,
    } = withdrawalPayload;

    assert.equal(EIP7825_TX_GAS_CAP, 16_777_216n);
    assert.equal(MAX_WITHDRAW_GAS_LIMIT, 15_500_000n);
    assert.equal(FALLBACK_WITHDRAW_GAS_LIMIT, 13_000_000n);

    // Real Mainnet withdraw gas = 11,104,526 -> +15% = 12,770,205
    const realMainnet = computeSafeWithdrawGasLimit(11_104_526n);
    assert.equal(realMainnet, 12_770_205n);
    assert.ok(realMainnet < EIP7825_TX_GAS_CAP);

    // Fallback on null/undefined/0
    assert.equal(computeSafeWithdrawGasLimit(null), 13_000_000n);
    assert.equal(computeSafeWithdrawGasLimit(undefined), 13_000_000n);
    assert.equal(computeSafeWithdrawGasLimit(0n), 13_000_000n);

    // Floor on underestimated RPC values
    assert.equal(computeSafeWithdrawGasLimit(5_000_000n), MIN_WITHDRAW_GAS_LIMIT);

    // Cap strictly below 16,777,216 on high / runaway estimates
    for (const est of [13_500_000n, 15_000_000n, 16_777_216n, 25_000_000n, 100_000_000n]) {
      const gas = computeSafeWithdrawGasLimit(est);
      assert.equal(gas, MAX_WITHDRAW_GAS_LIMIT);
      assert.ok(gas < EIP7825_TX_GAS_CAP);
    }
  });

  await check('Local Poseidon2 depth-20 Merkle root matches live Mainnet 0.01 ETH deposit #0 root bit-for-bit', () => {
    assert.equal(poseidon2.isCanonicalDigestHex(MAINNET_COMMITMENT_0), true);
    const path0 = poseidon2.buildMerklePath([MAINNET_COMMITMENT_0], 0);
    assert.equal(path0.root.toLowerCase(), MAINNET_ROOT_0.toLowerCase());
  });

  await check('fetchPoolLogsChunked scans from deployBlock 26588662 and falls back 40k -> 10k -> 2k on range errors', async () => {
    const DEPOSIT_TOPIC0 = keccak256(toHex('Deposit(bytes32,uint32,uint256)'));
    const recordedRanges = [];
    const mockClient = {
      async getLogs({ fromBlock, toBlock }) {
        recordedRanges.push({ fromBlock, toBlock });
        const endNum = toBlock === 'latest' ? 26595000n : toBlock;
        if (endNum - fromBlock > 2_500n) {
          throw new Error('-32602 block range is too large');
        }
        if (fromBlock <= 26588677n && endNum >= 26588677n) {
          return [
            {
              address: MAINNET_POOL_001,
              topics: [DEPOSIT_TOPIC0, MAINNET_COMMITMENT_0],
              data: encodeAbiParameters([{ type: 'uint32' }, { type: 'uint256' }], [0, 1796770000n]),
              blockNumber: 26588677n,
              transactionHash: '0x' + 'aa'.repeat(32),
              logIndex: 0,
              removed: false,
            },
          ];
        }
        return [];
      },
    };

    const res = await poolState.fetchPoolLogsChunked(
      mockClient,
      MAINNET_POOL_001,
      26588662n,
      26595000n,
    );
    assert.equal(res.deposits.length, 1);
    assert.equal(res.deposits[0].leafIndex, 0);
    assert.equal(res.deposits[0].commitment.toLowerCase(), MAINNET_COMMITMENT_0.toLowerCase());
    assert.equal(recordedRanges[0].fromBlock, 26588662n);
    assert.ok(recordedRanges.every((r) => r.fromBlock >= 26588662n), 'Must never query before deployBlock');
  });

  await check('web/dist/ production bundle contains WASM prover, relative paths, and zero OpSec leaks', () => {
    assert.ok(fs.existsSync(path.join(DIST_DIR, 'index.html')), 'web/dist/index.html missing');
    const assetsDir = path.join(DIST_DIR, 'assets');
    const assets = fs.readdirSync(assetsDir);
    const wasmFile = assets.find((f) => f.endsWith('.wasm'));
    const workerFile = assets.find((f) => f.includes('prover.worker') && f.endsWith('.js'));
    assert.ok(wasmFile, 'Bundled prover WASM missing from web/dist/assets/');
    assert.ok(workerFile, 'Bundled prover worker missing from web/dist/assets/');

    const wasmSize = fs.statSync(path.join(assetsDir, wasmFile)).size;
    assert.ok(wasmSize > 500_000, `Unexpectedly small WASM asset (${wasmSize} bytes)`);

    const html = fs.readFileSync(path.join(DIST_DIR, 'index.html'), 'utf8');
    assert.ok(html.includes('./assets/'), 'index.html must use IPFS-safe relative ./assets/ paths');

    const leakPattern = /\/var\/lib\/|\/home\/[a-z0-9_-]+\/|\/Users\/[a-z0-9_-]+\/|PRIVATE_KEY|RELAYER_PRIVATE_KEY/i;
    for (const file of [path.join(DIST_DIR, 'index.html'), ...assets.filter((f) => !f.endsWith('.wasm')).map((f) => path.join(assetsDir, f))]) {
      const content = fs.readFileSync(file, 'utf8');
      const match = content.match(leakPattern);
      assert.equal(match, null, `OpSec leak found in ${file}: ${match?.[0]}`);
    }
  });

  console.log(`\nALL ${passed} MAINNET UNLOCK VERIFICATION CHECKS PASSED.`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
