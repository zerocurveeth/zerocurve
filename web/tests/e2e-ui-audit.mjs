#!/usr/bin/env node
/**
 * ZeroCurve Web App — Comprehensive Real-Browser E2E UI/UX, Security & Privacy Regression Suite
 *
 * Spins up an isolated local stack with clean teardown:
 *   1. Local Anvil L1 chain (Prague EVM, chainId 31337, ephemeral port)
 *   2. Real Foundry deployment of v0.2 Ext6 5/7/33/20 StarkVerifier + 0.01 / 0.1 / 1 / 10 / 100 ETH StarkPool suite
 *   3. Real `relayer/` HTTP server pointing to local Anvil (ephemeral port)
 *   4. Static HTTP server serving `web/dist/` (ephemeral port)
 *
 * Drives real headless Chromium via Playwright across Desktop (1440x900) and
 * Mobile (360x800, 390x844), verifying all fixes for:
 *   - R2-02 (0 eth_getTransactionReceipt in Relayer HTTP mode — bulk Withdrawal log confirmation)
 *   - R2-07 / B-05 / UI-04 (5/7/33/20 auto-alignment & 0 stale 4/8/40/20 or 5/7/34/20 or Ext4 strings)
 *   - B-03 (hostile/truncated RPC Deposit log validation & pre-prove root integrity gate)
 *   - B-04 / B-15 (relayer timeout/cap, strict txHash, HTTPS enforcement for public URLs)
 *   - B-09 / B-10 / B-12 / B-13 (CSP meta, autocomplete="off", focus clipboard clear, safe PBKDF2 bounds)
 *   - UI-01..UI-14 (mobile 360/390 connected header 0px overflow, passphrase confirm, relayer /status quote, etc.)
 *   - EIP-6963 multi-injected provider discovery
 *
 * Usage:
 *   node web/tests/e2e-ui-audit.mjs
 */

import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import {
  createPublicClient,
  defineChain,
  encodeAbiParameters,
  formatEther,
  http as viemHttp,
  keccak256,
  parseEther,
  toHex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

const execFileAsync = promisify(execFile);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEB_DIR, '..');
const WEB_DIST_DIR = path.join(WEB_DIR, 'dist');
const CONTRACTS_DIR = path.join(REPO_ROOT, 'contracts');
const RELAYER_ENTRY = path.join(REPO_ROOT, 'relayer', 'dist', 'index.js');

const CHAIN_ID = 31337;
const CHAIN_ID_HEX = '0x7a69';

// Standard Foundry Anvil deterministic local test accounts (NEVER real mainnet keys)
const DEPLOYER_PK =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const DEPOSITOR_PK =
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const RELAYER_PK =
  '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
const BURNER_PK =
  '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6';

const DEPOSITOR_ADDR = privateKeyToAccount(DEPOSITOR_PK).address;
const RELAYER_ADDR = privateKeyToAccount(RELAYER_PK).address;
const BURNER_ADDR = privateKeyToAccount(BURNER_PK).address;

// Forbidden single-nullifier / single-commitment / per-address pendingWithdrawals RPC selectors (Audit PRIV-WEB-01, G4V2-01)
const SELECTOR_NULLIFIER_HASHES = keccak256(toHex('nullifierHashes(bytes32)')).slice(0, 10);
const SELECTOR_IS_SPENT = keccak256(toHex('isSpent(bytes32)')).slice(0, 10);
const SELECTOR_COMMITMENTS = keccak256(toHex('commitments(bytes32)')).slice(0, 10);
const SELECTOR_PENDING_WITHDRAWALS = keccak256(toHex('pendingWithdrawals(address)')).slice(0, 10);

// ---------------------------------------------------------------------------
// Utility Helpers
// ---------------------------------------------------------------------------

function resolveBin(name, extraDirs = []) {
  const dirs = [
    ...extraDirs,
    path.join(os.homedir(), '.foundry', 'bin'),
    path.join(os.homedir(), '.local', 'node', 'bin'),
    path.join(os.homedir(), '.cargo', 'bin'),
  ];
  for (const dir of dirs) {
    const candidate = path.join(dir, name);
    if (fs.existsSync(candidate)) return candidate;
  }
  return name;
}

async function loadPlaywright() {
  for (const modName of ['playwright', 'playwright-core']) {
    try {
      return await import(modName);
    } catch {
      // try next
    }
  }
  if (process.env.PLAYWRIGHT_PACKAGE && fs.existsSync(process.env.PLAYWRIGHT_PACKAGE)) {
    return await import(pathToFileURL(process.env.PLAYWRIGHT_PACKAGE).href);
  }
  const localLib = path.join(os.homedir(), '.local', 'lib');
  if (fs.existsSync(localLib)) {
    for (const entry of fs.readdirSync(localLib)) {
      const candidate = path.join(
        localLib,
        entry,
        'site-packages',
        'playwright',
        'driver',
        'package',
        'index.mjs',
      );
      if (fs.existsSync(candidate)) {
        return await import(pathToFileURL(candidate).href);
      }
    }
  }
  throw new Error(
    'Unable to locate Playwright JS package. Install `playwright` or set PLAYWRIGHT_PACKAGE.',
  );
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Could not bind free TCP port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHttp(url, { method = 'GET', body = undefined, timeoutMs = 15_000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, {
        method,
        headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body,
      });
      if (res.ok) return res;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

function startStaticDistServer(distDir) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const rawUrl = (req.url ?? '/').split('?')[0];
      const relPath = decodeURIComponent(rawUrl === '/' ? '/index.html' : rawUrl);
      const filePath = path.resolve(distDir, `.${relPath}`);
      if (!filePath.startsWith(distDir) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        const fallback = path.join(distDir, 'index.html');
        if (fs.existsSync(fallback)) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          fs.createReadStream(fallback).pipe(res);
          return;
        }
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
        'Cache-Control': 'no-store',
      });
      fs.createReadStream(filePath).pipe(res);
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((resClose) => {
            server.close(() => resClose());
            server.closeAllConnections?.();
          }),
      });
    });
  });
}

// ---------------------------------------------------------------------------
// Test Runner Registry
// ---------------------------------------------------------------------------

const results = [];

async function runCheck(id, name, fn) {
  const start = Date.now();
  try {
    const detail = await fn();
    const ms = Date.now() - start;
    results.push({ id, name, status: 'PASS', ms, detail: detail ?? '' });
    console.log(`[PASS] ${id} (${ms}ms) ${name}${detail ? ` — ${detail}` : ''}`);
    return true;
  } catch (err) {
    const ms = Date.now() - start;
    const msg = err instanceof Error ? err.message : String(err);
    results.push({ id, name, status: 'FAIL', ms, detail: msg });
    console.error(`[FAIL] ${id} (${ms}ms) ${name} — ${msg}`);
    return false;
  }
}

// ---------------------------------------------------------------------------
// Layout & Geometry Auditor (runs inside browser)
// ---------------------------------------------------------------------------

async function auditViewportLayout(page, label) {
  return await page.evaluate((lbl) => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const docEl = document.documentElement;
    const horizontalOverflowPx = docEl.scrollWidth - docEl.clientWidth;

    const interactiveSel =
      'button, input:not([type="hidden"]), select, a[href], summary, textarea';
    const elements = Array.from(document.querySelectorAll(interactiveSel));

    const visibleRects = [];
    const clipped = [];

    for (const el of elements) {
      const style = window.getComputedStyle(el);
      if (
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        parseFloat(style.opacity) === 0
      ) {
        continue;
      }
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;

      const text = (el.textContent || el.getAttribute('aria-label') || el.id || el.tagName)
        .trim()
        .replace(/\s+/g, ' ')
        .slice(0, 48);

      if (rect.left < -1 || rect.right > vw + 1) {
        clipped.push({
          tag: el.tagName.toLowerCase(),
          text,
          left: Math.round(rect.left),
          right: Math.round(rect.right),
          vw,
        });
      }

      visibleRects.push({
        el,
        tag: el.tagName.toLowerCase(),
        text,
        left: rect.left,
        right: rect.right,
        top: rect.top,
        bottom: rect.bottom,
      });
    }

    const overlaps = [];
    for (let i = 0; i < visibleRects.length; i++) {
      for (let j = i + 1; j < visibleRects.length; j++) {
        const a = visibleRects[i];
        const b = visibleRects[j];
        if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
        const aModal = Boolean(a.el.closest('[role="dialog"]'));
        const bModal = Boolean(b.el.closest('[role="dialog"]'));
        if (aModal !== bModal) continue;

        const xOverlap = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const yOverlap = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (xOverlap > 2 && yOverlap > 2) {
          overlaps.push({
            a: `${a.tag}("${a.text}")`,
            b: `${b.tag}("${b.text}")`,
            xOverlap: Math.round(xOverlap),
            yOverlap: Math.round(yOverlap),
          });
        }
      }
    }

    return {
      label: lbl,
      viewport: `${vw}x${vh}`,
      scrollWidth: docEl.scrollWidth,
      clientWidth: docEl.clientWidth,
      horizontalOverflowPx,
      clipped,
      overlaps,
    };
  }, label);
}

// ---------------------------------------------------------------------------
// RPC Privacy & Network Inspector
// ---------------------------------------------------------------------------

function createRpcTracker(rpcOrigin) {
  const calls = [];
  let windowStartIndex = 0;

  function attach(page) {
    page.on('request', (req) => {
      const url = req.url();
      if (!url.startsWith(rpcOrigin)) return;
      const postData = req.postData();
      if (!postData) return;
      let parsed;
      try {
        parsed = JSON.parse(postData);
      } catch {
        return;
      }
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        const method = item?.method ?? 'unknown';
        const params = item?.params ?? [];
        let selector = null;
        let to = null;
        let topics = null;
        if (method === 'eth_call' && params[0]) {
          to = params[0].to ?? null;
          const data = params[0].data ?? params[0].input ?? '';
          selector = typeof data === 'string' && data.length >= 10 ? data.slice(0, 10).toLowerCase() : null;
        } else if (method === 'eth_getLogs' && params[0]) {
          to = params[0].address ?? null;
          topics = params[0].topics ?? null;
        }
        calls.push({ ts: Date.now(), method, to, selector, topics, params });
      }
    });
  }

  return {
    attach,
    mark() {
      windowStartIndex = calls.length;
    },
    sinceMark() {
      return calls.slice(windowStartIndex);
    },
    all() {
      return calls.slice();
    },
    getForbiddenNullifierCalls(subset = calls) {
      return subset.filter(
        (c) =>
          c.method === 'eth_call' &&
          (c.selector === SELECTOR_NULLIFIER_HASHES ||
            c.selector === SELECTOR_IS_SPENT ||
            c.selector === SELECTOR_COMMITMENTS),
      );
    },
    getFilteredLogCalls(subset = calls) {
      return subset.filter(
        (c) => c.method === 'eth_getLogs' && Array.isArray(c.topics) && c.topics.length > 0,
      );
    },
    getBalanceCalls(subset = calls) {
      return subset.filter((c) => c.method === 'eth_getBalance');
    },
    getReceiptOrTxCalls(subset = calls) {
      return subset.filter(
        (c) =>
          c.method === 'eth_getTransactionReceipt' ||
          c.method === 'eth_getTransactionByHash',
      );
    },
    getPendingWithdrawalCalls(subset = calls) {
      return subset.filter(
        (c) => c.method === 'eth_call' && c.selector === SELECTOR_PENDING_WITHDRAWALS,
      );
    },
  };
}

// ---------------------------------------------------------------------------
// Mock EIP-1193 Provider Installer (wired to Anvil via Node bridge)
// ---------------------------------------------------------------------------

async function installMockWallet(page, anvilRpcUrl, initialAccount = DEPOSITOR_ADDR) {
  const walletState = {
    account: initialAccount,
    chainIdHex: CHAIN_ID_HEX,
    sentTxs: [],
  };

  await page.exposeFunction('__zcWalletBridge', async (method, params) => {
    if (method === 'eth_requestAccounts' || method === 'eth_accounts') {
      return [walletState.account];
    }
    if (method === 'eth_chainId') {
      return walletState.chainIdHex;
    }
    if (method === 'wallet_switchEthereumChain' || method === 'wallet_addEthereumChain') {
      const target = params?.[0]?.chainId;
      if (typeof target === 'string') {
        walletState.chainIdHex = target.toLowerCase();
      }
      return null;
    }
    if (method === 'eth_sendTransaction' && params?.[0]) {
      walletState.sentTxs.push({
        to: params[0].to ?? null,
        gas: params[0].gas ?? null,
        dataPrefix: typeof params[0].data === 'string' ? params[0].data.slice(0, 10) : null,
      });
    }

    const res = await fetch(anvilRpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: params ?? [] }),
    });
    const json = await res.json();
    if (json.error) {
      throw new Error(json.error.message || `RPC error ${json.error.code}`);
    }
    return json.result;
  });

  await page.addInitScript(() => {
    const listeners = new Map();
    const emit = (event, payload) => {
      const set = listeners.get(event);
      if (!set) return;
      for (const fn of set) {
        try {
          fn(payload);
        } catch {
          // ignore
        }
      }
    };

    window.__zcEmitWalletEvent = emit;
    window.ethereum = {
      isMetaMask: true,
      async request({ method, params }) {
        const result = await window.__zcWalletBridge(method, params);
        if (method === 'wallet_switchEthereumChain' && params?.[0]?.chainId) {
          emit('chainChanged', params[0].chainId);
        }
        return result;
      },
      on(event, fn) {
        if (!listeners.has(event)) listeners.set(event, new Set());
        listeners.get(event).add(fn);
      },
      removeListener(event, fn) {
        listeners.get(event)?.delete(fn);
      },
    };
  });

  return {
    getSentTxs() {
      return walletState.sentTxs.slice();
    },
    async setAccount(addr) {
      walletState.account = addr;
      await page.evaluate((a) => window.__zcEmitWalletEvent?.('accountsChanged', [a]), addr);
    },
    async setChainId(hexChainId) {
      walletState.chainIdHex = hexChainId.toLowerCase();
      await page.evaluate(
        (c) => window.__zcEmitWalletEvent?.('chainChanged', c),
        hexChainId.toLowerCase(),
      );
    },
  };
}

// ---------------------------------------------------------------------------
// Main Execution
// ---------------------------------------------------------------------------

async function main() {
  assert.ok(fs.existsSync(WEB_DIST_DIR), `web/dist not found at ${WEB_DIST_DIR}`);
  assert.ok(fs.existsSync(RELAYER_ENTRY), `relayer/dist/index.js not found at ${RELAYER_ENTRY}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zerocurve-ui-audit-'));
  let anvilProc = null;
  let relayerProc = null;
  let webServer = null;
  let browser = null;

  const cleanup = async () => {
    try {
      if (browser) await browser.close();
    } catch {}
    try {
      if (webServer) await webServer.close();
    } catch {}
    try {
      if (relayerProc && !relayerProc.killed) relayerProc.kill('SIGTERM');
    } catch {}
    try {
      if (anvilProc && !anvilProc.killed) anvilProc.kill('SIGTERM');
    } catch {}
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  };

  process.once('SIGINT', () => void cleanup().finally(() => process.exit(130)));
  process.once('SIGTERM', () => void cleanup().finally(() => process.exit(143)));

  try {
    console.log('=== 1. Starting local Anvil (Prague EVM, chainId 31337) ===');
    const anvilPort = await getFreePort();
    const anvilRpcUrl = `http://127.0.0.1:${anvilPort}`;
    const anvilBin = resolveBin('anvil');
    const forgeBin = resolveBin('forge');
    const nodeBin = resolveBin('node');

    anvilProc = spawn(
      anvilBin,
      [
        '--port',
        String(anvilPort),
        '--chain-id',
        String(CHAIN_ID),
        '--hardfork',
        'prague',
        '--accounts',
        '10',
        '--balance',
        '1000',
        '--gas-limit',
        '30000000',
        '--silent',
      ],
      { stdio: 'ignore' },
    );

    await waitForHttp(anvilRpcUrl, {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
    });
    console.log(`Anvil running on ${anvilRpcUrl}`);

    console.log('=== 2. Deploying v0.2 Ext6 5/7/33/20 StarkVerifier + 0.01/0.1/1/10/100 ETH StarkPool suite ===');
    const { stdout: deployStdout } = await execFileAsync(
      forgeBin,
      [
        'script',
        'script/Deploy.s.sol:Deploy',
        '--sig',
        'deploySepoliaSuite()',
        '--rpc-url',
        anvilRpcUrl,
        '--broadcast',
      ],
      {
        cwd: CONTRACTS_DIR,
        env: {
          ...process.env,
          PRIVATE_KEY: DEPLOYER_PK,
          PATH: `${path.join(os.homedir(), '.foundry', 'bin')}:${process.env.PATH ?? ''}`,
        },
        maxBuffer: 10 * 1024 * 1024,
      },
    );

    const extractAddr = (label) => {
      const re = new RegExp(`${label}\\s+(0x[0-9a-fA-F]{40})`);
      const m = deployStdout.match(re);
      if (!m) throw new Error(`Failed to parse ${label} from Deploy.s.sol output`);
      return m[1];
    };

    const deployed = {
      verifier: extractAddr('StarkVerifier:'),
      pools: {
        '0.01': extractAddr('StarkPool 0\\.01ETH:'),
        '0.1': extractAddr('StarkPool 0\\.1 ETH:'),
        '1': extractAddr('StarkPool 1 ETH:'),
        '10': extractAddr('StarkPool 10 ETH:'),
      },
    };
    console.log('Deployed suite:', deployed);

    // Assert UI-08: deploySepoliaSuite() addresses match DEFAULT_DEPLOYMENTS.anvil defaults
    assert.equal(deployed.verifier.toLowerCase(), '0x5fbdb2315678afecb367f032d93f642f64180aa3');
    assert.equal(deployed.pools['0.01'].toLowerCase(), '0xe7f1725e7734ce288f8367e1bb143e90bb3f0512');
    assert.equal(deployed.pools['0.1'].toLowerCase(), '0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0');
    assert.equal(deployed.pools['1'].toLowerCase(), '0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9');
    assert.equal(deployed.pools['10'].toLowerCase(), '0xdc64a140aa3e981100a9beca4e685f962f0cf6c9');

    console.log('=== 3. Starting real relayer/ HTTP server ===');
    const relayerPort = await getFreePort();
    const relayerBaseUrl = `http://127.0.0.1:${relayerPort}`;
    const relayerLogs = [];

    relayerProc = spawn(nodeBin, [RELAYER_ENTRY], {
      cwd: path.join(REPO_ROOT, 'relayer'),
      env: {
        ...process.env,
        RPC_URL: anvilRpcUrl,
        RELAYER_PRIVATE_KEY: RELAYER_PK,
        ALLOWED_POOLS: Object.values(deployed.pools).join(','),
        CHAIN_ID: String(CHAIN_ID),
        HOST: '127.0.0.1',
        PORT: String(relayerPort),
        RELAYER_FEE_BPS: '50',
        MIN_FEE_WEI: parseEther('0.005').toString(),
        ESTIMATED_WITHDRAW_GAS: '11500000',
        MAX_WITHDRAW_GAS: '15000000',
        CORS_ORIGINS: '*',
        RATE_LIMIT_GLOBAL_MAX: '200',
        RATE_LIMIT_PER_CLIENT_MAX: '200',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    relayerProc.stdout.on('data', (d) => relayerLogs.push(d.toString()));
    relayerProc.stderr.on('data', (d) => relayerLogs.push(d.toString()));

    const statusRes = await waitForHttp(`${relayerBaseUrl}/status`);
    const relayerStatus = await statusRes.json();
    assert.equal(relayerStatus.status, 'ok');
    assert.equal(relayerStatus.healthy, true);
    assert.equal(relayerStatus.pools.length, 4);
    console.log(`Relayer running on ${relayerBaseUrl} (addr=${relayerStatus.relayerAddress})`);

    console.log('=== 4. Serving web/dist/ locally ===');
    webServer = await startStaticDistServer(WEB_DIST_DIR);
    console.log(`Static web server running on ${webServer.url}`);

    const anvilChain = defineChain({
      id: CHAIN_ID,
      name: 'Local Anvil',
      nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: [anvilRpcUrl] } },
    });
    const chainClient = createPublicClient({
      chain: anvilChain,
      transport: viemHttp(anvilRpcUrl),
    });

    console.log('=== 5. Launching Playwright Chromium ===');
    const playwright = await loadPlaywright();
    browser = await playwright.chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });

    // =========================================================================
    // SUITE 1: Public Origin Safety, CSP, Clean Boot & Responsive Layout
    // =========================================================================
    console.log('\n--- SUITE 1: Public Hostname Safety, CSP, Clean Boot & Visual Layout ---');

    await runCheck('T1.1', 'Public origin boots Sepolia with 0 local requests, CSP meta, SVG favicon & WithdrawTab Sync button (UI-06, B-09)', async () => {
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const page = await ctx.newPage();
      const localRequests = [];
      const pageErrors = [];

      page.on('pageerror', (e) => pageErrors.push(e.message));
      page.on('request', (req) => {
        const u = req.url();
        if (u.includes('127.0.0.1') || u.includes('localhost')) {
          localRequests.push(u);
        }
      });

      await page.route('https://app.zerocurve.org/**', async (route) => {
        const reqUrl = new URL(route.request().url());
        const rel = reqUrl.pathname === '/' ? '/index.html' : reqUrl.pathname;
        const fp = path.join(WEB_DIST_DIR, rel);
        if (fs.existsSync(fp) && !fs.statSync(fp).isDirectory()) {
          const ext = path.extname(fp).toLowerCase();
          await route.fulfill({
            status: 200,
            contentType: MIME_TYPES[ext] ?? 'application/octet-stream',
            body: fs.readFileSync(fp),
          });
        } else {
          await route.fulfill({ status: 404, body: 'Not found' });
        }
      });

      await page.route('https://ethereum-sepolia-rpc.publicnode.com/**', async (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        const respondOne = (item) => {
          if (item.method === 'eth_blockNumber') return { jsonrpc: '2.0', id: item.id, result: '0xbb7d6e' };
          if (item.method === 'eth_getCode') return { jsonrpc: '2.0', id: item.id, result: '0x' };
          return { jsonrpc: '2.0', id: item.id, result: '0x0' };
        };
        const out = Array.isArray(body) ? body.map(respondOne) : respondOne(body);
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(out),
        });
      });

      await page.goto('https://app.zerocurve.org/', { waitUntil: 'networkidle' });
      assert.equal(await page.locator('#zc-network-select').inputValue(), 'sepolia');
      assert.equal(localRequests.length, 0, `Unexpected local requests: ${localRequests.join(', ')}`);

      // B-09: CSP meta tag present
      const cspContent = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
      assert.ok(cspContent && cspContent.includes("default-src 'self'"), 'Missing CSP meta tag');

      // UI-06 + OPUS-03: WithdrawTab has visible Sync button & public RPC privacy notice on Sepolia!
      await page.getByRole('tab', { name: 'Withdraw' }).click();
      await page
        .getByText(/Using a public RPC — for strongest privacy, use Tor Browser or your own RPC node in Settings\./i)
        .waitFor({ timeout: 3000 });
      await page.locator('#zc-network-select').selectOption('anvil');
      await page.waitForTimeout(400);
      assert.equal(localRequests.length, 0);
      await page.getByRole('tab', { name: 'Deposit' }).click();
      await page.getByText(/Local Anvil RPC.*Click Sync to query manually/i).waitFor({ timeout: 3000 });
      await page.getByRole('tab', { name: 'Withdraw' }).click();
      await page.locator('#zc-note-input').fill(
        'zerocurve-eth-0.1-0x0000000000000000000000000000000000000000000000000000000000000001-0x0000000000000000000000000000000000000000000000000000000000000002',
      );
      await page.getByText(/click Sync for local Anvil/i).waitFor({ timeout: 3000 });
      const withdrawSyncBtn = page.locator('button[aria-label="Sync pool state"]:visible');
      assert.equal(await withdrawSyncBtn.count(), 1, 'WithdrawTab must expose visible Sync button');

      const faviconHref = await page.locator('link[rel="icon"]').getAttribute('href');
      assert.ok(faviconHref && faviconHref.startsWith('data:image/svg+xml,'));
      assert.equal(pageErrors.length, 0);

      await ctx.close();
      return 'Sepolia default, public RPC privacy notice, 0 local requests, CSP meta verified, WithdrawTab Sync button present';
    });

    await runCheck('T1.1b', 'OPUS2-02 / G4-02: Public-network localStorage contract overrides ignored even with allowCustomContracts, custom relayer banner shown & session-only edits never persisted', async () => {
      const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
      const p = await ctx.newPage();

      // Inject tampered localStorage including allowCustomContracts:true, substituted pools/verifier, cleartext RPC & custom relayerUrl
      await p.addInitScript(() => {
        window.localStorage.setItem(
          'zerocurve.deployments.v5',
          JSON.stringify({
            sepolia: {
              allowCustomContracts: true,
              rpcUrl: 'http://evil-cleartext.example.org',
              relayerUrl: 'https://evil-relayer.example.org',
              pools: { '1': '0x1111111111111111111111111111111111111111' },
              verifierAddress: '0x2222222222222222222222222222222222222222',
            },
          }),
        );
      });

      await p.route('https://ipfs.example.org/**', async (route) => {
        const reqUrl = new URL(route.request().url());
        const stripped = reqUrl.pathname.replace(/^\/ipfs\/[^/]+/, '') || '/';
        const rel = stripped === '/' ? '/index.html' : stripped;
        const fp = path.join(WEB_DIST_DIR, rel);
        if (fs.existsSync(fp) && !fs.statSync(fp).isDirectory()) {
          const ext = path.extname(fp).toLowerCase();
          await route.fulfill({
            status: 200,
            contentType: MIME_TYPES[ext] ?? 'application/octet-stream',
            body: fs.readFileSync(fp),
          });
        } else {
          await route.fulfill({ status: 404, body: 'Not found' });
        }
      });

      await p.route('https://ethereum-sepolia-rpc.publicnode.com/**', async (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        const respondOne = (item) => {
          if (item.method === 'eth_blockNumber') return { jsonrpc: '2.0', id: item.id, result: '0xbb7d6e' };
          if (item.method === 'eth_getCode') return { jsonrpc: '2.0', id: item.id, result: '0x' };
          return { jsonrpc: '2.0', id: item.id, result: '0x0' };
        };
        const out = Array.isArray(body) ? body.map(respondOne) : respondOne(body);
        await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(out) });
      });

      await p.goto('https://ipfs.example.org/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/', {
        waitUntil: 'networkidle',
      });

      // Path-style IPFS gateway banner & Custom relayer banner must render with 0px overflow on 390px mobile
      await p.getByText(/Shared-origin IPFS path gateway detected/i).waitFor({ timeout: 3000 });
      await p.getByText(/Custom relayer active/i).waitFor({ timeout: 3000 });

      // Canonical Sepolia v0.2 1 ETH pool address (0x1C11…7663) MUST remain active — tampered 0x1111… ignored!
      await p.getByRole('radio', { name: '1', exact: true }).click();
      await p.getByText(/0x1C11…7663/i).waitFor({ timeout: 3000 });
      assert.equal(await p.getByText(/0x1111/i).count(), 0, 'Tampered localStorage pool override was NOT blocked!');
      assert.equal(
        await p.getByText(/Custom contract addresses active/i).count(),
        0,
        'Persisted public-network custom contracts must NEVER activate',
      );

      // Verify SettingsDrawer keeps contract overrides strictly in React session memory (never persisted to localStorage!)
      await p.locator('header').getByRole('button', { name: 'Config' }).click();
      assert.equal(await p.locator('#zc-verifier-addr').isDisabled(), true);
      await p.locator('#zc-allow-custom-contracts').check();
      assert.equal(await p.locator('#zc-verifier-addr').isDisabled(), false);
      await p.locator('#zc-verifier-addr').fill('0x3333333333333333333333333333333333333333');
      await p.getByRole('button', { name: /^Save$/ }).click();
      await p
        .getByText(/Custom contract addresses active — verify every address before depositing/i)
        .waitFor({ timeout: 3000 });

      const persistedRaw = await p.evaluate(() => window.localStorage.getItem('zerocurve.deployments.v5'));
      assert.ok(persistedRaw && !persistedRaw.includes('33333333'), 'Public-network contract overrides must NOT persist to localStorage');
      assert.ok(!persistedRaw.includes('allowCustomContracts'), 'allowCustomContracts flag must NOT persist to localStorage');

      const layout = await auditViewportLayout(p, 'mobile-390-ipfs-and-custom-contracts');
      assert.equal(layout.horizontalOverflowPx, 0, `Banner overflow: +${layout.horizontalOverflowPx}px`);

      await ctx.close();
      return 'Tampered Sepolia localStorage contracts ignored (even with allowCustomContracts:true), custom relayer banner & session-only contract override verified (0px overflow)';
    });

    // Only override RPC URL (ephemeral Anvil port) — leave DEFAULT_DEPLOYMENTS.anvil pool addresses untouched to prove UI-08!
    const anvilOverrides = {
      anvil: {
        rpcUrl: anvilRpcUrl,
      },
    };

    const desktopCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      permissions: ['clipboard-read', 'clipboard-write'],
      acceptDownloads: true,
    });
    const page = await desktopCtx.newPage();

    const consoleErrors = [];
    const pageErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));

    const rpcTracker = createRpcTracker(anvilRpcUrl);
    rpcTracker.attach(page);
    const mockWallet = await installMockWallet(page, anvilRpcUrl, DEPOSITOR_ADDR);

    await page.addInitScript((ovJson) => {
      if (!window.localStorage.getItem('zerocurve.deployments.v5')) {
        window.localStorage.setItem('zerocurve.deployments.v5', ovJson);
      }
    }, JSON.stringify(anvilOverrides));

    await runCheck('T1.2', 'Clean Desktop (1440x900) boot: 0 console errors, 0 pageerrors, WASM ready, UI-08 default Anvil addresses', async () => {
      await page.goto(webServer.url, { waitUntil: 'networkidle' });
      await page.getByText('WASM ready').waitFor({ timeout: 15_000 });
      await page.getByText(/0 deposits/).waitFor({ timeout: 10_000 });
      await page.getByText(/Anvil Alpha/i).waitFor({ timeout: 3000 }); // UI-14 network-aware AlphaBanner

      assert.equal(await page.getByRole('button', { name: /^Connect$/ }).isVisible(), true);
      assert.equal(consoleErrors.length, 0, `Console errors: ${consoleErrors.join(' | ')}`);
      assert.equal(pageErrors.length, 0, `Page errors: ${pageErrors.join(' | ')}`);

      const layout = await auditViewportLayout(page, 'desktop-1440-deposit');
      assert.equal(layout.horizontalOverflowPx, 0);
      assert.equal(layout.clipped.length, 0);
      assert.equal(layout.overlaps.length, 0);

      return '0 console/page errors, WASM ready, UI-08 defaults synced, UI-14 Anvil Alpha banner, 0 overflow';
    });

    // Responsive layout sweep across Mobile 360x800 and 390x844 — BOTH disconnected AND connected+mismatch (UI-01)!
    for (const vp of [
      { id: 'T1.3a', name: 'Mobile 360x800', width: 360, height: 800 },
      { id: 'T1.3b', name: 'Mobile 390x844', width: 390, height: 844 },
    ]) {
      await runCheck(vp.id, `${vp.name} 0px overflow & 0 overlap across ALL 7 states incl. Connected + Chain Mismatch (UI-01)`, async () => {
        const mCtx = await browser.newContext({
          viewport: { width: vp.width, height: vp.height },
          permissions: ['clipboard-read', 'clipboard-write'],
        });
        const mPage = await mCtx.newPage();
        const mConsoleErrs = [];
        const mPageErrs = [];
        mPage.on('console', (m) => {
          if (m.type() === 'error') mConsoleErrs.push(m.text());
        });
        mPage.on('pageerror', (e) => mPageErrs.push(e.message));
        const mWallet = await installMockWallet(mPage, anvilRpcUrl, DEPOSITOR_ADDR);
        await mPage.addInitScript((ovJson) => {
          window.localStorage.setItem('zerocurve.deployments.v5', ovJson);
        }, JSON.stringify(anvilOverrides));

        await mPage.goto(webServer.url, { waitUntil: 'networkidle' });
        await mPage.getByText('WASM ready').waitFor({ timeout: 15_000 });
        await mPage.getByText(/0 deposits/).waitFor({ timeout: 10_000 });

        const reports = [];
        reports.push(await auditViewportLayout(mPage, `${vp.name}-deposit-idle`));

        await mPage.getByRole('button', { name: /Generate note offline/i }).click();
        await mPage.getByRole('button', { name: /Encrypt/i }).click();
        reports.push(await auditViewportLayout(mPage, `${vp.name}-deposit-note-encrypt`));

        await mPage.locator('summary', { hasText: 'Verify & Cryptography' }).click();
        reports.push(await auditViewportLayout(mPage, `${vp.name}-security-open`));
        await mPage.locator('summary', { hasText: 'Verify & Cryptography' }).click();

        await mPage.getByRole('tab', { name: 'Withdraw' }).click();
        await mPage.locator('summary', { hasText: 'Relayer / Advanced' }).click();
        reports.push(await auditViewportLayout(mPage, `${vp.name}-withdraw-advanced`));

        await mPage.getByRole('button', { name: 'Config' }).click();
        await mPage.getByRole('heading', { name: /Config/i }).waitFor({ timeout: 3000 });
        const drawerMetrics = await mPage.evaluate(() => {
          const saveBtn = Array.from(document.querySelectorAll('button')).find(
            (b) => b.textContent?.trim() === 'Save',
          );
          const resetBtn = Array.from(document.querySelectorAll('button')).find(
            (b) => b.textContent?.trim() === 'Reset',
          );
          const scrollArea = document.querySelector('.overflow-y-auto');
          const saveRect = saveBtn?.getBoundingClientRect();
          const resetRect = resetBtn?.getBoundingClientRect();
          return {
            saveVisible: Boolean(
              saveRect && saveRect.bottom <= window.innerHeight + 1 && saveRect.right <= window.innerWidth + 1,
            ),
            resetVisible: Boolean(
              resetRect && resetRect.bottom <= window.innerHeight + 1 && resetRect.left >= 0,
            ),
            scrollHeight: scrollArea?.scrollHeight ?? 0,
            clientHeight: scrollArea?.clientHeight ?? 0,
          };
        });
        assert.equal(drawerMetrics.saveVisible, true);
        assert.equal(drawerMetrics.resetVisible, true);
        reports.push(await auditViewportLayout(mPage, `${vp.name}-settings-drawer`));
        await mPage.getByRole('button', { name: 'Close config' }).click();

        // Connect wallet on mobile + trigger chain mismatch!
        await mPage.getByRole('button', { name: /^Connect$/ }).click();
        await mPage.getByText(/0x70…79C8/).waitFor({ timeout: 5000 });
        reports.push(await auditViewportLayout(mPage, `${vp.name}-header-connected`));

        await mWallet.setChainId('0xaa36a7');
        await mPage.getByRole('button', { name: /^Switch$/ }).waitFor({ timeout: 5000 });
        reports.push(await auditViewportLayout(mPage, `${vp.name}-header-connected-mismatch`));

        const overflows = reports.filter((r) => r.horizontalOverflowPx > 0);
        const clipped = reports.filter((r) => r.clipped.length > 0);
        const overlaps = reports.filter((r) => r.overlaps.length > 0);

        assert.equal(mConsoleErrs.length, 0, `${vp.name} console errors: ${mConsoleErrs.join(' | ')}`);
        assert.equal(mPageErrs.length, 0, `${vp.name} page errors: ${mPageErrs.join(' | ')}`);
        assert.equal(
          overflows.length,
          0,
          `Overflow on ${vp.name}: ${overflows.map((r) => `${r.label}(+${r.horizontalOverflowPx}px)`).join(', ')}`,
        );
        assert.equal(clipped.length, 0, `Clipped on ${vp.name}: ${JSON.stringify(clipped)}`);
        assert.equal(overlaps.length, 0, `Overlaps on ${vp.name}: ${JSON.stringify(overlaps)}`);

        await mCtx.close();
        return `0px overflow, 0 clipped, 0 overlaps across all ${reports.length} states (incl. connected + chain mismatch)`;
      });
    }

    // =========================================================================
    // SUITE 2: Deposit Tab Full Flow (Real Anvil + Mocked EIP-1193 Wallet)
    // =========================================================================
    console.log('\n--- SUITE 2: Deposit Tab Full Flow ---');

    await runCheck('T2.1', 'Switch across all 4 denominations (0.01, 0.1, 1, 10 ETH) & verify pool address + count', async () => {
      for (const denom of ['0.01', '0.1', '1', '10']) {
        const radio = page.getByRole('radio', { name: denom, exact: true });
        await radio.click();
        assert.equal(await radio.getAttribute('aria-checked'), 'true');
        const expectedAddr = deployed.pools[denom];
        const shortExpected = `${expectedAddr.slice(0, 6)}…${expectedAddr.slice(-4)}`;
        await page.getByText(shortExpected).waitFor({ timeout: 3000 });
        await page.getByText('0 deposits').waitFor({ timeout: 3000 });
      }
      return 'All 4 pools (0.01/0.1/1/10 ETH) match default Anvil addresses & 0 deposits';
    });

    await runCheck('T2.2', 'Offline note gen, Copy+60s clear, Plain .txt, PBKDF2/AES-256-GCM confirm-passphrase mismatch & match (UI-02, B-10)', async () => {
      await page.getByRole('radio', { name: '1', exact: true }).click();
      await page.getByRole('button', { name: /Generate note offline without connecting/i }).click();

      const noteText = ((await page.locator('.select-all').textContent()) ?? '').trim();
      assert.match(noteText, /^zerocurve-eth-1-0x[0-9a-f]{64}-0x[0-9a-f]{64}$/);

      // UI-10: Switching to Withdraw tab and back must PRESERVE the generated note!
      await page.getByRole('tab', { name: 'Withdraw' }).click();
      await page.getByRole('tab', { name: 'Deposit' }).click();
      assert.equal(((await page.locator('.select-all').textContent()) ?? '').trim(), noteText, 'Tab switch lost generated note (UI-10)');

      // Copy + 60s timer + Clear now
      await page.getByRole('button', { name: /^Copy$/ }).click();
      await page.getByText(/Clipboard auto-clears in \d+s/).waitFor({ timeout: 3000 });
      assert.equal(await page.evaluate(() => navigator.clipboard.readText()), noteText);
      await page.getByRole('button', { name: 'Clear now' }).click();
      await page.getByText('Clipboard cleared.').waitFor({ timeout: 3000 });
      assert.equal(await page.evaluate(() => navigator.clipboard.readText()), '');

      // Plain .txt download
      const [txtDownload] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: /Plain \.txt/i }).click(),
      ]);
      assert.equal(txtDownload.suggestedFilename(), 'zerocurve-note.txt');
      const txtPath = path.join(tmpDir, 'offline-note.txt');
      await txtDownload.saveAs(txtPath);
      assert.ok(fs.readFileSync(txtPath, 'utf8').includes(noteText));

      // UI-02 + B-10: Passphrase confirmation + mismatch validation + autocomplete="off"
      await page.getByRole('button', { name: /Encrypt/i }).click();
      const pwInput = page.locator('input[placeholder*="Passphrase (min 8"]');
      const confirmInput = page.locator('input[placeholder="Confirm passphrase"]');
      assert.equal(await pwInput.getAttribute('autocomplete'), 'off');
      assert.equal(await confirmInput.getAttribute('autocomplete'), 'off');

      const saveEncBtn = page.getByRole('button', { name: /^Save$/ });
      await pwInput.fill('short77');
      await confirmInput.fill('short77');
      assert.equal(await saveEncBtn.isDisabled(), true, 'Save must be disabled for <8 chars');

      // Mismatch check
      await pwInput.fill('ZeroCurve-Audit-2026!');
      await confirmInput.fill('ZeroCurve-Audit-WRONG');
      await page.getByText('Passphrases do not match.').waitFor({ timeout: 3000 });
      assert.equal(await saveEncBtn.isDisabled(), true, 'Save must be disabled on passphrase mismatch');

      // Valid matching passphrases -> download
      await confirmInput.fill('ZeroCurve-Audit-2026!');
      assert.equal(await saveEncBtn.isDisabled(), false);
      const [encDownload] = await Promise.all([
        page.waitForEvent('download'),
        saveEncBtn.click(),
      ]);
      assert.equal(encDownload.suggestedFilename(), 'zerocurve-backup.enc.json');
      const encPath = path.join(tmpDir, 'offline-backup.enc.json');
      await encDownload.saveAs(encPath);
      const encJson = JSON.parse(fs.readFileSync(encPath, 'utf8'));
      assert.equal(encJson.format, 'zerocurve-encrypted-note-v1');
      assert.equal(encJson.iterations, 600_000);
      assert.equal(JSON.stringify(encJson).includes('zerocurve-eth'), false);

      return 'Tab persistence, clipboard clear, .txt, and confirm-passphrase mismatch/match AES-256-GCM verified';
    });

    let note0Raw = '';
    let note1Raw = '';
    let note1EncPath = '';

    await runCheck('T2.3', 'Connect EIP-1193 wallet (Anvil Account #1), verify address/balance + chain-mismatch Switch', async () => {
      await mockWallet.setChainId('0xaa36a7');
      await page.getByRole('button', { name: /^Connect$/ }).click();
      await page.getByText(/0x7099\.\.\.79C8/).waitFor({ timeout: 5000 });
      await page.getByText(/1000 ETH/).waitFor({ timeout: 5000 });

      const switchBtn = page.locator('header button:visible', { hasText: /^Switch$/ });
      await switchBtn.waitFor({ timeout: 3000 });
      await switchBtn.click();
      await switchBtn.waitFor({ state: 'hidden', timeout: 5000 });

      return 'Connected 0x7099...79C8 (1000 ETH), chain-mismatch Switch recovered cleanly';
    });

    await runCheck('T2.4', 'Real Deposit #1 (leafIndex=0) & #2 (leafIndex=1): singularization (UI-13), post-deposit lock (UI-05), New reset (UI-11)', async () => {
      await page.getByRole('radio', { name: '1', exact: true }).click();
      const genBtn = page.getByRole('button', { name: /Generate Note & Deposit/i });
      if (await genBtn.isVisible()) {
        await genBtn.click();
      } else {
        await page.getByRole('button', { name: /^New$/ }).click();
      }

      note0Raw = ((await page.locator('.select-all').textContent()) ?? '').trim();
      assert.match(note0Raw, /^zerocurve-eth-1-0x[0-9a-f]{64}-0x[0-9a-f]{64}$/);

      const depositBtn = page.locator('button:visible', { hasText: /Deposit 1 ETH|Deposited/i });
      assert.equal(await depositBtn.isDisabled(), true, 'Deposit must be gated by backup checkbox');

      const backupCheckbox = page.locator('input[type="checkbox"]:visible').first();
      await backupCheckbox.check();
      assert.equal(await depositBtn.isDisabled(), false);

      // Submit Deposit #1
      await depositBtn.click();
      await page.getByText('Deposit Confirmed').waitFor({ timeout: 20_000 });
      await page.getByText(/Leaf #0/).waitFor({ timeout: 5000 });
      // UI-13: singular "1 deposit"
      await page.getByText(/^1 deposit$/).waitFor({ timeout: 10_000 });
      // UI-05 / R2-09: Deposit button must now be disabled ("Deposited · Click New")
      await page.getByRole('button', { name: /Deposited · Click New/i }).waitFor({ timeout: 3000 });
      assert.equal(
        await page.getByRole('button', { name: /Deposited · Click New/i }).isDisabled(),
        true,
        'Deposit button must lock after confirmation (UI-05)',
      );

      // UI-11: Clicking New resets encrypt box & txStage cleanly
      await page.getByRole('button', { name: /^New$/ }).click();
      assert.equal(
        await page.locator('input[placeholder*="Passphrase (min 8"]').isVisible(),
        false,
        'Clicking New must collapse encrypt box (UI-11)',
      );

      note1Raw = ((await page.locator('.select-all').textContent()) ?? '').trim();
      assert.notEqual(note1Raw, note0Raw);

      await page.getByRole('button', { name: /Encrypt/i }).click();
      await page.locator('input[placeholder*="Passphrase (min 8"]').fill('ZeroCurve-Audit-2026!');
      await page.locator('input[placeholder="Confirm passphrase"]').fill('ZeroCurve-Audit-2026!');
      const [encDl] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: /^Save$/ }).click(),
      ]);
      note1EncPath = path.join(tmpDir, 'note1-backup.enc.json');
      await encDl.saveAs(note1EncPath);

      await backupCheckbox.check();
      await page.getByRole('button', { name: /Deposit 1 ETH/i }).click();
      await page.getByText('Deposit Confirmed').waitFor({ timeout: 20_000 });
      await page.getByText(/Leaf #1/).waitFor({ timeout: 5000 });
      await page.getByText(/^2 deposits$/).waitFor({ timeout: 10_000 });

      const nextIdx = await chainClient.readContract({
        address: deployed.pools['1'],
        abi: [{ type: 'function', name: 'nextIndex', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint32' }] }],
        functionName: 'nextIndex',
      });
      assert.equal(Number(nextIdx), 2);

      return 'Leaf #0 & #1 confirmed; "1 deposit" singularized; post-deposit locked; New reset clean';
    });

    // =========================================================================
    // SUITE 3: Withdraw Tab Full Flow (Relayer + R2-02 + Export + Self-Relay)
    // =========================================================================
    console.log('\n--- SUITE 3: Withdraw Tab Full Flow (Relayer + R2-02 + Export + Self-Relay) ---');

    await page.getByRole('tab', { name: 'Withdraw' }).click();
    await page.waitForTimeout(200);

    await runCheck('T3.0', 'PRIV-WEB-03: Depositor EOA reuse hazard warning renders in Self-Relay mode', async () => {
      const details = page.locator('details', { hasText: 'Relayer / Advanced' });
      if ((await details.getAttribute('open')) === null) {
        await details.locator('summary').click();
      }
      await page.getByRole('button', { name: 'Self-Relay' }).click();
      await page
        .getByText(/CRITICAL: This wallet deposited in this session — self-relaying links deposit and withdrawal/i)
        .waitFor({ timeout: 3000 });
      await page.getByRole('button', { name: 'Relayer HTTP' }).click();
      await page.getByRole('button', { name: 'Disconnect wallet' }).click();
      return 'CRITICAL EOA-reuse warning verified for session depositor wallet';
    });

    await runCheck('T3.1', 'Invalid note garbage & non-canonical KoalaBear limb rejected cleanly (0 RPC)', async () => {
      rpcTracker.mark();
      const noteInput = page.locator('#zc-note-input');
      assert.equal(await noteInput.getAttribute('autocomplete'), 'off');

      await noteInput.fill('not-a-valid-zerocurve-note-at-all');
      await page.getByText(/Invalid note format/i).waitFor({ timeout: 3000 });

      await noteInput.fill(
        'zerocurve-eth-1-0xffffffff00000000000000000000000000000000000000000000000000000001-0x0000000000000000000000000000000000000000000000000000000000000002',
      );
      await page.getByText(/non-canonical KoalaBear field limb/i).waitFor({ timeout: 3000 });
      await noteInput.fill('');

      assert.equal(rpcTracker.sinceMark().length, 0);
      return 'Invalid note & non-canonical limb rejected cleanly with 0 RPC calls';
    });

    await runCheck('T3.2', 'Upload .enc.json backup: wrong passphrase rejected, correct passphrase unlocks cleanly (0 RPC)', async () => {
      rpcTracker.mark();
      await page.locator('input[type="file"]').setInputFiles(note1EncPath);
      await page.getByText(/Unlock Encrypted Backup/i).waitFor({ timeout: 3000 });

      const unlockPw = page.locator('input[placeholder="Backup passphrase"]');
      assert.equal(await unlockPw.getAttribute('autocomplete'), 'off');

      await unlockPw.fill('wrong-passphrase-123');
      await page.getByRole('button', { name: /^Unlock$/ }).click();
      await page.getByText(/Incorrect passphrase or corrupted encrypted backup/i).waitFor({ timeout: 10_000 });

      await unlockPw.fill('ZeroCurve-Audit-2026!');
      await page.getByRole('button', { name: /^Unlock$/ }).click();
      await page.getByText(/Unlock Encrypted Backup/i).waitFor({ state: 'hidden', timeout: 10_000 });

      assert.equal(await page.locator('#zc-note-input').inputValue(), note1Raw);
      assert.equal(rpcTracker.sinceMark().length, 0);
      return 'Wrong passphrase blocked, valid passphrase decrypted leafIndex=1 note with 0 RPC';
    });

    await runCheck('T3.3', 'Local leafIndex=1 inspection, <5 deposits hygiene warning, 0 forbidden RPCs', async () => {
      await page.getByText(/Unspent · 1 ETH · Leaf #1/).waitFor({ timeout: 3000 });
      await page.getByText(/local log check · 0 RPC/).waitFor({ timeout: 3000 });
      await page.getByText(/0 subsequent deposits since #1 — wait ≥5 deposits/i).waitFor({ timeout: 3000 });
      assert.equal(rpcTracker.getForbiddenNullifierCalls().length, 0);
      assert.equal(rpcTracker.getFilteredLogCalls().length, 0);
      return 'Leaf #1 unspent locally, <5 deposit warning visible, 0 forbidden RPCs';
    });

    await runCheck('T3.4', 'Invalid recipient (0x123) blocked cleanly & autocomplete="off" (B-10)', async () => {
      const recipientInput = page.locator('#zc-recipient-input');
      assert.equal(await recipientInput.getAttribute('autocomplete'), 'off');
      await recipientInput.fill('0x123');
      await page.getByText('Invalid Ethereum address.').waitFor({ timeout: 3000 });
      const primaryBtn = page.locator('section.zc-card button.h-11.w-full:visible');
      assert.equal(await primaryBtn.isDisabled(), true);
      return '0x123 blocked cleanly, autocomplete="off" verified';
    });

    const freshRecipient1 = privateKeyToAccount(generatePrivateKey()).address;

    await runCheck('T3.5', 'Mode A — Relayer /status Quote (UI-03), Base-URL Normalize (UI-07), WASM 124,124 B Proof, POST /relay, /job/:txHash Polling & ZERO RPC Burst (R2-02, OPUS-03)', async () => {
      const recipientBefore = await chainClient.getBalance({ address: freshRecipient1 });
      const relayerBefore = await chainClient.getBalance({ address: RELAYER_ADDR });
      assert.equal(recipientBefore, 0n);

      await page.locator('#zc-recipient-input').fill(freshRecipient1);

      const details = page.locator('details', { hasText: 'Relayer / Advanced' });
      if ((await details.getAttribute('open')) === null) {
        await details.locator('summary').click();
      }

      // Enter BASE relayer URL without /relay to verify UI-07 normalization + UI-03 Fetch Quote!
      await page.locator('#zc-relayer-url').fill(relayerBaseUrl);
      // Verify Withdraw is blocked until relayer address is bound (UI-03 safety!)
      await page.getByText(/Click Fetch Quote or enter the Relayer Address/i).waitFor({ timeout: 3000 });
      const primaryBtn = page.locator('section.zc-card button.h-11.w-full:visible');
      assert.equal(await primaryBtn.isDisabled(), true, 'Must block proving when Relayer URL set but Relayer Address is zero');

      // Click Fetch Quote -> queries GET /status and auto-fills Relayer Address & quantized Fee!
      await page.getByRole('button', { name: 'Fetch Quote' }).click();
      await page.getByText(/Relayer healthy · min fee/i).waitFor({ timeout: 10_000 });

      const discoveredRelayer = await page.locator('#zc-relayer-input').inputValue();
      const quotedFeeEth = await page.locator('#zc-fee-input').inputValue();
      assert.equal(discoveredRelayer.toLowerCase(), RELAYER_ADDR.toLowerCase());
      const quotedFeeWei = parseEther(quotedFeeEth);
      assert.ok(quotedFeeWei > 0n && quotedFeeWei < parseEther('0.2'));

      // Track relayer /job/:txHash requests to confirm OPUS-03 polls relayer only!
      const jobPollRequests = [];
      const onReq = (req) => {
        if (req.url().startsWith(`${relayerBaseUrl}/job/0x`)) {
          jobPollRequests.push(req.url());
        }
      };
      page.on('request', onReq);

      // Mark RPC tracker BEFORE clicking Withdraw -> R2-02 & OPUS-03 STRICT ASSERTION!
      rpcTracker.mark();
      assert.equal(await primaryBtn.isDisabled(), false);

      const proveStart = Date.now();
      await primaryBtn.click();

      // G4-05: Relayer /job/:txHash confirmation must render honest unverified status (NOT lock note as Spent yet)
      await page
        .getByText(/Relayer Reported Confirmed \(Unverified\)|Withdrawal Submitted to Relayer/)
        .waitFor({ timeout: 120_000 });
      const totalMs = Date.now() - proveStart;
      page.off('request', onReq);
      await page
        .getByText(/Relayer reported confirmed — keep your note until you verify ETH arrived/i)
        .waitFor({ timeout: 3000 });
      assert.equal(
        await page.getByText('Spent · 1 ETH', { exact: true }).count(),
        0,
        'G4-05 VIOLATION: Relayer /job confirmed must NOT mark note Spent before on-chain log verification',
      );
      assert.equal(
        await page.getByText('Unspent · 1 ETH · Leaf #1').isVisible(),
        true,
        'G4-05: Note must stay unspent in-session until on-chain Withdrawal logs confirm it',
      );

      // OPUS-03 & R2-02 REGRESSION GUARD:
      // 1. Client MUST have polled `<relayerBase>/job/<txHash>`
      // 2. ZERO `eth_getTransactionReceipt` / `eth_getTransactionByHash` RPC calls
      // 3. ZERO post-relay `refreshAll()` RPC burst calls!
      assert.ok(jobPollRequests.length >= 1, 'OPUS-03: Expected client to poll relayer GET /job/<txHash>');
      const relayerRpcCalls = rpcTracker.sinceMark();
      const receiptCalls = rpcTracker.getReceiptOrTxCalls(relayerRpcCalls);
      assert.equal(
        receiptCalls.length,
        0,
        `R2-02 VIOLATION: Relayer mode issued direct receipt/tx RPC calls: ${JSON.stringify(receiptCalls)}`,
      );
      assert.equal(
        relayerRpcCalls.length,
        0,
        `OPUS-03 VIOLATION: Relayer mode triggered post-relay RPC burst (${relayerRpcCalls.length} calls): ${JSON.stringify(relayerRpcCalls.map((c) => c.method))}`,
      );

      // Wait briefly for Anvil tx mining if relayer returned 404 fallback immediately after broadcast
      const deadline = Date.now() + 15_000;
      let recipientAfter = 0n;
      while (Date.now() < deadline) {
        recipientAfter = await chainClient.getBalance({ address: freshRecipient1 });
        if (recipientAfter > 0n) break;
        await new Promise((r) => setTimeout(r, 250));
      }
      const relayerAfter = await chainClient.getBalance({ address: RELAYER_ADDR });
      assert.equal(recipientAfter, parseEther('1') - quotedFeeWei);
      assert.ok(relayerAfter > relayerBefore, 'Relayer must earn positive net fee after gas');

      // If older relayer returned 404 fallback, also verify manual "Verify on-chain" button upgrades to Confirmed!
      const verifyBtn = page.getByRole('button', { name: 'Verify on-chain' });
      if (await verifyBtn.isVisible()) {
        await verifyBtn.click();
        await page.getByText('Withdrawal Confirmed On-Chain').waitFor({ timeout: 15_000 });
        await page.getByText(/0 direct receipt RPC calls/i).waitFor({ timeout: 3000 });
        assert.equal(rpcTracker.getReceiptOrTxCalls(rpcTracker.sinceMark()).length, 0);
      }

      const allRelayerLogs = relayerLogs.join('\n').toLowerCase();
      assert.equal(allRelayerLogs.includes(freshRecipient1.toLowerCase()), false);

      return `Fetch Quote + WASM 124,124 B + POST /relay + /job/:txHash settled in ${totalMs}ms; 0 receipt RPCs, 0 post-relay RPC burst (OPUS-03); recipient=+${formatEther(recipientAfter)} ETH`;
    });

    await runCheck('T3.5b', 'OPUS-05 (Head Root Mismatch Warning) & OPUS-08 (No Unquantized Fee Fallback)', async () => {
      const fakeStaleRoot = '0x' + 'ab'.repeat(32);
      const mockRelayerOrigin = 'https://mock-relayer.example.org';
      let quoteScenario = 'mismatch_and_floor';

      await page.route(`${mockRelayerOrigin}/status`, async (route) => {
        const minFeeWei =
          quoteScenario === 'mismatch_and_floor'
            ? parseEther('0.999').toString() // buffered = 1.04895 > 1 ETH -> floors cleanly to 0.999 ETH on 0.001 grid!
            : parseEther('0.9995').toString(); // buffered > 1 ETH AND floor 0.999 < minFeeWei -> must REFUSE (no unquantized fallback)!
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            status: 'ok',
            chainId: CHAIN_ID,
            relayerAddress: RELAYER_ADDR,
            healthy: true,
            relayerFeeBps: 50,
            pools: [
              {
                address: deployed.pools['1'],
                denominationWei: parseEther('1').toString(),
                minFeeWei,
                expectedProofBytes: 124124,
                relayable: true,
                latestRoot: fakeStaleRoot,
              },
            ],
          }),
        });
      });

      const details = page.locator('details', { hasText: 'Relayer / Advanced' });
      if ((await details.getAttribute('open')) === null) {
        await details.locator('summary').click();
      }
      await page.locator('#zc-relayer-url').fill(mockRelayerOrigin);
      await page.getByRole('button', { name: 'Fetch Quote' }).click();

      // OPUS-05: Mismatched latestRoot must trigger explicit head root warning!
      await page.getByText(/Head root mismatch:/i).waitFor({ timeout: 5000 });
      // OPUS-08: Floor-to-step grid produces exact 0.999 ETH (on 0.001 grid, never unquantized exact-wei)
      assert.equal(await page.locator('#zc-fee-input').inputValue(), '0.999');

      // Now test impossible grid floor (minFeeWei = 0.9995 ETH -> must NOT fill 0.9995, must show error!)
      quoteScenario = 'refuse_unquantized';
      await page.locator('#zc-fee-input').fill('0');
      await page.getByRole('button', { name: 'Fetch Quote' }).click();
      await page
        .getByText(/Current gas exceeds pool denomination; try a larger pool or lower gas/i)
        .waitFor({ timeout: 5000 });
      assert.equal(
        await page.locator('#zc-fee-input').inputValue(),
        '0',
        'OPUS-08 VIOLATION: Must never fall back to unquantized exact-wei fee',
      );

      await page.unroute(`${mockRelayerOrigin}/status`);
      await page.locator('#zc-relayer-url').fill(relayerBaseUrl);
      return 'OPUS-05 head-root mismatch warning + OPUS-08 quantized floor & unquantized refusal verified';
    });

    await runCheck('T3.6', 'Re-pasting just-spent note after reload flags Spent locally (0 nullifier RPCs)', async () => {
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByText('WASM ready').waitFor({ timeout: 15_000 });
      await page.getByRole('radio', { name: '1', exact: true }).click();
      await page.getByText(/^2 deposits$/).waitFor({ timeout: 10_000 });

      await page.getByRole('tab', { name: 'Withdraw' }).click();
      rpcTracker.mark();
      await page.locator('#zc-note-input').fill(note1Raw);
      await page.getByText('Spent · 1 ETH').waitFor({ timeout: 3000 });

      const primaryBtn = page.locator('section.zc-card button.h-11.w-full:visible');
      assert.equal(await primaryBtn.isDisabled(), true);
      assert.equal(rpcTracker.sinceMark().length, 0);
      assert.equal(rpcTracker.getForbiddenNullifierCalls().length, 0);
      return 'Spent · 1 ETH flagged locally after reload with 0 RPC calls';
    });

    const freshRecipient2 = privateKeyToAccount(generatePrivateKey()).address;

    await runCheck('T3.7', 'Mode B — Raw Proof/Calldata Export (leafIndex=0): WASM proof, Copy calldata, Copy JSON, Save JSON', async () => {
      await page.locator('#zc-note-input').fill(note0Raw);
      await page.getByText('Unspent · 1 ETH · Leaf #0').waitFor({ timeout: 3000 });
      await page.getByText(/1 subsequent deposit since #0/i).waitFor({ timeout: 3000 });

      await page.locator('#zc-recipient-input').fill(freshRecipient2);
      const details = page.locator('details', { hasText: 'Relayer / Advanced' });
      if ((await details.getAttribute('open')) === null) {
        await details.locator('summary').click();
      }
      await page.getByRole('button', { name: 'Raw Export' }).click();

      const primaryBtn = page.locator('section.zc-card button.h-11.w-full:visible');
      assert.equal((await primaryBtn.textContent())?.trim(), 'Generate Proof & Export');
      await primaryBtn.click();

      await page.getByText(/Proof ready · 121\.2 KB/i).waitFor({ timeout: 120_000 });

      await page.getByRole('button', { name: /^Calldata$/ }).click();
      const copiedCalldata = await page.evaluate(() => navigator.clipboard.readText());
      assert.ok(copiedCalldata.startsWith('0x') && copiedCalldata.length > 248_000);

      await page.getByRole('button', { name: /^Copy JSON$/ }).click();
      const copiedJson = JSON.parse(await page.evaluate(() => navigator.clipboard.readText()));
      assert.equal(copiedJson.version, 'zerocurve-withdraw-v0.1');
      assert.equal(copiedJson.meta.proofBytes, 124_124);
      assert.equal(copiedJson.meta.locallyVerified, true);

      const [dl] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: /^Save JSON$/ }).click(),
      ]);
      assert.equal(dl.suggestedFilename(), 'zerocurve-withdrawal-proof.json');
      const jsonPath = path.join(tmpDir, 'withdraw-export.json');
      await dl.saveAs(jsonPath);
      assert.equal(JSON.parse(fs.readFileSync(jsonPath, 'utf8')).calldata, copiedCalldata);

      return 'Leaf #0 proof (124,124 B) exported & verified via Calldata, Copy JSON, Save JSON';
    });

    await runCheck('T3.8', 'Mode C — Self-Relay via Burner Wallet (leafIndex=0): 0 balance RPCs, risk gate, Anvil confirmation', async () => {
      const recip2Before = await chainClient.getBalance({ address: freshRecipient2 });
      assert.equal(recip2Before, 0n);

      await page.getByRole('button', { name: 'Self-Relay' }).click();

      rpcTracker.mark();
      await mockWallet.setAccount(BURNER_ADDR);
      await mockWallet.setChainId(CHAIN_ID_HEX);
      await page.getByRole('button', { name: /^Connect$/ }).click();
      await page.getByText(/0x90F7\.\.\.b906/i).waitFor({ timeout: 5000 });
      await page.waitForTimeout(300);
      assert.equal(rpcTracker.getBalanceCalls(rpcTracker.sinceMark()).length, 0);

      await page.getByText('Self-Relay Privacy Warning').waitFor({ timeout: 3000 });
      const primaryBtn = page.locator('section.zc-card button.h-11.w-full:visible');
      assert.equal(await primaryBtn.isDisabled(), true);

      await page.getByText(/I accept the wallet\/IP linkage risk/i).click();
      assert.equal(await primaryBtn.isDisabled(), false);
      await primaryBtn.click();

      await page.getByText('Withdrawal Confirmed On-Chain').waitFor({ timeout: 30_000 });
      assert.equal(await chainClient.getBalance({ address: freshRecipient2 }), parseEther('1'));

      const sent = mockWallet.getSentTxs();
      const lastTx = sent[sent.length - 1];
      assert.ok(lastTx && lastTx.gas, 'Self-relay withdraw must specify explicit EIP-7825-clamped gas limit');
      const sentGas = BigInt(lastTx.gas);
      assert.ok(
        sentGas >= 12_000_000n && sentGas <= 15_500_000n && sentGas < 16_777_216n,
        `Self-relay withdraw gas ${sentGas} must be clamped cleanly in [12M, 15.5M] (< 16,777,216 EIP-7825 cap)`,
      );

      return `Burner self-relay confirmed (0 balance RPCs, risk gate enforced, gas=${sentGas.toString()} < 16,777,216, recipient=+1.0 ETH)`;
    });

    // =========================================================================
    // SUITE 4: Settings Drawer, Mainnet Lock, Auto-Align, EIP-6963, B-03 Gate
    // =========================================================================
    console.log('\n--- SUITE 4: Settings Drawer, Mainnet Lock, Auto-Align, EIP-6963 & B-03 ---');

    await runCheck('T4.1', 'Settings Drawer: Escape & backdrop close (UI-12), cleartext http:// public URL block (B-15), validation', async () => {
      await page.getByRole('button', { name: 'Config' }).click();
      const dialog = page.locator('[role="dialog"][aria-modal="true"]');
      await dialog.waitFor({ timeout: 3000 });

      // UI-12: Escape key closes drawer
      await page.keyboard.press('Escape');
      await dialog.waitFor({ state: 'hidden', timeout: 3000 });

      // UI-12: Backdrop click closes drawer
      await page.getByRole('button', { name: 'Config' }).click();
      await dialog.waitFor({ timeout: 3000 });
      await page.mouse.click(40, 200);
      await dialog.waitFor({ state: 'hidden', timeout: 3000 });

      // Validation errors + B-15 cleartext public http:// rejection
      await page.getByRole('button', { name: 'Config' }).click();
      await dialog.waitFor({ timeout: 3000 });

      const rpcInput = page.locator('#zc-rpc-url');
      const origRpc = await rpcInput.inputValue();
      await rpcInput.fill('http://public-rpc.example.org');
      await page.getByRole('button', { name: /^Save$/ }).click();
      await page.getByText(/must use https:\/\//i).waitFor({ timeout: 3000 });
      await rpcInput.fill(origRpc);

      const relInput = page.locator('#zc-relayer-url-setting');
      await relInput.fill('http://public-relayer.example.org/relay');
      await page.getByRole('button', { name: /^Save$/ }).click();
      await page.getByText(/must use https:\/\//i).waitFor({ timeout: 3000 });
      await relInput.fill('');

      await page.locator('#zc-verifier-addr').fill('0xbadaddress');
      await page.getByRole('button', { name: /^Save$/ }).click();
      await page.getByText(/Invalid Ethereum address for StarkVerifier/i).waitFor({ timeout: 3000 });
      await page.locator('#zc-verifier-addr').fill(deployed.verifier);

      await page.getByRole('button', { name: /^Save$/ }).click();
      await dialog.waitFor({ state: 'hidden', timeout: 3000 });

      return 'Escape/backdrop close, ARIA dialog, B-15 cleartext http:// rejection, and address validation verified';
    });

    await runCheck('T4.2', 'Ethereum Mainnet unlocked: Beta banner, auto-select 0.01 ETH, deployBlock 26588662 log sync, direct self-withdraw default, undeployed 0.1 ETH gate & Sourcify/Etherscan links', async () => {
      const MAINNET_VERIFIER = '0xB0838abB6375157F1fbbB51283518779D2f340a3';
      const MAINNET_POOL_001 = '0x3AbDA7E930d434FF1744805186EDd09639c4aeB8';
      const MAINNET_COMMITMENT_0 = '0x29cd0ced7bba2cf70aed7b5877a2675909070f8d520f18b0798f05db40e29cca';
      const MAINNET_ROOT_0 = '0x4f8f5684380797205eb19a5f3235b63b66a22341728d00b83c20a2c734843e5a';
      const DEPOSIT_TOPIC0 = keccak256(toHex('Deposit(bytes32,uint32,uint256)'));

      const sel = (sig) => keccak256(toHex(sig)).slice(0, 10).toLowerCase();
      const encUint = (n) => encodeAbiParameters([{ type: 'uint256' }], [BigInt(n)]);
      const encAddr = (a) => encodeAbiParameters([{ type: 'address' }], [a]);
      const seenMainnetLogFromBlocks = [];

      await page.route('https://ethereum-rpc.publicnode.com/**', async (route) => {
        const body = JSON.parse(route.request().postData() || '{}');
        const respondOne = (item) => {
          const { method, params = [] } = item;
          if (method === 'eth_blockNumber') {
            return { jsonrpc: '2.0', id: item.id, result: '0x195b655' }; // 26588757
          }
          if (method === 'eth_getBalance') {
            return { jsonrpc: '2.0', id: item.id, result: '0x0' };
          }
          if (method === 'eth_getCode') {
            const addr = String(params[0] ?? '').toLowerCase();
            return {
              jsonrpc: '2.0',
              id: item.id,
              result:
                addr === MAINNET_POOL_001.toLowerCase() || addr === MAINNET_VERIFIER.toLowerCase()
                  ? '0x6080'
                  : '0x',
            };
          }
          if (method === 'eth_getLogs') {
            const filter = params[0] ?? {};
            seenMainnetLogFromBlocks.push(String(filter.fromBlock ?? ''));
            if (String(filter.address ?? '').toLowerCase() === MAINNET_POOL_001.toLowerCase()) {
              return {
                jsonrpc: '2.0',
                id: item.id,
                result: [
                  {
                    address: MAINNET_POOL_001,
                    topics: [DEPOSIT_TOPIC0, MAINNET_COMMITMENT_0],
                    data: encodeAbiParameters(
                      [{ type: 'uint32' }, { type: 'uint256' }],
                      [0, 1796770000n],
                    ),
                    blockNumber: '0x195b605', // 26588677
                    transactionHash: '0x' + '11'.repeat(32),
                    transactionIndex: '0x0',
                    blockHash: '0x' + '22'.repeat(32),
                    logIndex: '0x0',
                    removed: false,
                  },
                ],
              };
            }
            return { jsonrpc: '2.0', id: item.id, result: [] };
          }
          if (method === 'eth_call') {
            const to = String(params[0]?.to ?? '').toLowerCase();
            const data = String(params[0]?.data ?? params[0]?.input ?? '').slice(0, 10).toLowerCase();
            if (to === MAINNET_POOL_001.toLowerCase()) {
              if (data === sel('DENOMINATION()')) return { jsonrpc: '2.0', id: item.id, result: encUint(parseEther('0.01')) };
              if (data === sel('VERIFIER()')) return { jsonrpc: '2.0', id: item.id, result: encAddr(MAINNET_VERIFIER) };
              if (data === sel('LEVELS()')) return { jsonrpc: '2.0', id: item.id, result: encUint(20) };
              if (data === sel('nextIndex()')) return { jsonrpc: '2.0', id: item.id, result: encUint(1) };
              if (data === sel('getLastRoot()')) return { jsonrpc: '2.0', id: item.id, result: MAINNET_ROOT_0 };
            }
            if (to === MAINNET_VERIFIER.toLowerCase()) {
              if (data === sel('LOG_TRACE_LEN()')) return { jsonrpc: '2.0', id: item.id, result: encUint(9) };
              if (data === sel('LOG_BLOWUP()')) return { jsonrpc: '2.0', id: item.id, result: encUint(5) };
              if (data === sel('FRI_NUM_ROUNDS()')) return { jsonrpc: '2.0', id: item.id, result: encUint(7) };
              if (data === sel('FRI_NUM_QUERIES()')) return { jsonrpc: '2.0', id: item.id, result: encUint(33) };
              if (data === sel('FRI_POW_BITS()')) return { jsonrpc: '2.0', id: item.id, result: encUint(20) };
              if (data === sel('EFFECTIVE_DIGEST_BYTES()')) return { jsonrpc: '2.0', id: item.id, result: encUint(32) };
              if (data === sel('EXPECTED_PROOF_LEN()')) return { jsonrpc: '2.0', id: item.id, result: encUint(124124) };
            }
          }
          return { jsonrpc: '2.0', id: item.id, result: '0x0' };
        };
        const out = Array.isArray(body) ? body.map(respondOne) : respondOne(body);
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(out),
        });
      });

      // Verify selector label is "Mainnet" (no "(locked)")
      const mainnetOptionLabel = await page
        .locator('#zc-network-select option[value="mainnet"]')
        .textContent();
      assert.equal(mainnetOptionLabel?.trim(), 'Mainnet');

      await page.getByRole('tab', { name: 'Withdraw' }).click();
      await page.locator('#zc-network-select').selectOption('mainnet');

      // Beta banner replaces old red Mainnet Locked banner
      await page
        .getByText(/Ethereum Mainnet · Experimental Beta \(0\.01 ETH pool live\)/i)
        .waitFor({ timeout: 3000 });
      assert.equal(await page.getByText(/Mainnet Locked/i).count(), 0);

      // Withdraw defaults to Direct Wallet Withdrawal (relayer = 0x0, fee = 0)
      await page
        .getByText(/Direct wallet withdrawal active \(relayer = 0x0, fee = 0\)/i)
        .waitFor({ timeout: 3000 });

      // Deposit tab auto-selected 0.01 ETH, synced live 1 deposit from deployBlock 26588662!
      await page.getByRole('tab', { name: 'Deposit' }).click();
      assert.equal(
        await page.getByRole('radio', { name: '0.01', exact: true }).getAttribute('aria-checked'),
        'true',
        'Switching to Mainnet must auto-select deployed 0.01 ETH pool',
      );
      await page.getByText(/^1 deposit$/).waitFor({ timeout: 10_000 });
      await page.getByText('0x3AbD…aeB8').waitFor({ timeout: 3000 });
      assert.ok(
        seenMainnetLogFromBlocks.length >= 1 &&
          seenMainnetLogFromBlocks.every((b) => BigInt(b) === 26588662n),
        `Mainnet eth_getLogs must start at deployBlock 26588662 (got ${JSON.stringify(seenMainnetLogFromBlocks)})`,
      );
      assert.equal(
        await page.getByRole('button', { name: /Generate Note & Deposit \(0\.01 ETH\)/i }).isDisabled(),
        false,
      );

      // Verify & Cryptography shows exact Mainnet addresses, on-chain FRI params, Sourcify & Etherscan links
      const secDetails = page.locator('details', { hasText: 'Verify & Cryptography' });
      if ((await secDetails.getAttribute('open')) === null) {
        await secDetails.locator('summary').click();
      }
      const poolSourcifyHref = await secDetails
        .locator(`a[href="https://repo.sourcify.dev/1/${MAINNET_POOL_001}"]`)
        .getAttribute('href');
      const verifierSourcifyHref = await secDetails
        .locator(`a[href="https://repo.sourcify.dev/1/${MAINNET_VERIFIER}"]`)
        .getAttribute('href');
      const poolEtherscanHref = await secDetails
        .locator(`a[href="https://etherscan.io/address/${MAINNET_POOL_001}"]`)
        .getAttribute('href');
      const verifierEtherscanHref = await secDetails
        .locator(`a[href="https://etherscan.io/address/${MAINNET_VERIFIER}"]`)
        .getAttribute('href');
      assert.ok(poolSourcifyHref && verifierSourcifyHref && poolEtherscanHref && verifierEtherscanHref);

      // Manually clicking undeployed 0.1 ETH pool disables Deposit with clean "Not deployed yet" label
      await page.getByRole('radio', { name: '0.1', exact: true }).click();
      await page.getByText(/^Not deployed$/).waitFor({ timeout: 3000 });
      const undeployedBtn = page.getByRole('button', { name: /^Not deployed yet$/i });
      assert.equal(await undeployedBtn.isDisabled(), true);

      // Config drawer displays exact Mainnet verifier, 0.01 pool, and deployBlock 26588662
      await page.locator('header').getByRole('button', { name: 'Config' }).click();
      assert.equal(await page.locator('#zc-verifier-addr').inputValue(), MAINNET_VERIFIER);
      assert.equal(await page.locator('#zc-pool-0\\.01').inputValue(), MAINNET_POOL_001);
      assert.equal(await page.locator('#zc-pool-0\\.1').inputValue(), '');
      assert.equal(await page.locator('#zc-deploy-block').inputValue(), '26588662');
      await page.getByRole('button', { name: 'Close config' }).click();

      await page.unroute('https://ethereum-rpc.publicnode.com/**');
      await page.locator('#zc-network-select').selectOption('anvil');
      await page.getByRole('radio', { name: '1', exact: true }).click();
      await page.getByText(/^2 deposits$/).waitFor({ timeout: 10_000 });

      return 'Mainnet unlocked: Beta banner, auto-selected 0.01 ETH (1 deposit from block 26588662), direct self-withdraw default, undeployed 0.1 ETH disabled, Sourcify/Etherscan links & Config verified';
    });

    await runCheck('T4.3', 'Verify & Cryptography v0.2 Ext6 5/7/33/20 numbers, 0 stale labels, & 5/7/33/20 auto-align + mismatch gate (R2-07, B-05, UI-04, UI-09)', async () => {
      const secDetails = page.locator('details', { hasText: 'Verify & Cryptography' });
      if ((await secDetails.getAttribute('open')) === null) {
        await secDetails.locator('summary').click();
      }
      const secText = (await secDetails.textContent()) ?? '';
      assert.ok(secText.includes('Ext6'));
      assert.ok(secText.includes('5/7/33/20'));
      assert.ok(secText.includes('124,124 B'));
      assert.ok(secText.includes('101.87b BCIKS20'));
      assert.ok(secText.includes('102.5b Johnson'));
      assert.ok(secText.includes('2 Withdrawal logs'));

      await page.getByRole('tab', { name: 'Withdraw' }).click();
      const relDetails = page.locator('details', { hasText: 'Relayer / Advanced' });
      if ((await relDetails.getAttribute('open')) === null) {
        await relDetails.locator('summary').click();
      }

      const fullDomText = (await page.locator('body').textContent()) ?? '';
      assert.equal(fullDomText.match(/4\/8\/40\/20|5\/7\/34\/20|3\/8\/50\/20|140,?516|120,?756|Ext4|40 queries/gi), null);

      // Select mismatched 3/8/54/20 -> verify mismatch warning + Match on-chain button + auto-align recovery!
      await page.getByRole('button', { name: /3\/8\/54\/20/ }).click();
      await page.getByText(/On-chain verifier expects 5\/7\/33\/20 \(124,124 B\)/i).waitFor({ timeout: 3000 });
      assert.equal(await page.getByRole('button', { name: 'Match on-chain' }).isVisible(), true);

      // Switch pool by pasting a 0.1 ETH note -> poolState.verifierInfo updates -> must AUTO-ALIGN back to 5/7/33/20!
      // Also guard G4V2-01: pasting a note with a connected wallet triggers ZERO pendingWithdrawals RPC calls!
      rpcTracker.mark();
      await page.locator('#zc-note-input').fill(
        'zerocurve-eth-0.1-0x0000000000000000000000000000000000000000000000000000000000000001-0x0000000000000000000000000000000000000000000000000000000000000002',
      );
      await page.waitForTimeout(300);
      assert.equal(
        rpcTracker.getPendingWithdrawalCalls(rpcTracker.sinceMark()).length,
        0,
        'G4V2-01 VIOLATION: Note paste triggered pendingWithdrawals(address) RPC call',
      );
      assert.equal(
        await page.getByText(/On-chain verifier expects 5\/7\/33\/20/i).isVisible(),
        false,
        'Auto-align failed to snap back to 5/7/33/20 (UI-04 / R2-07)',
      );

      return 'v0.2 Ext6 5/7/33/20 (124,124 B, 101.87b BCIKS20) verified, 0 stale strings, Match on-chain + auto-alignment working';
    });

    await runCheck('T4.3b', 'G4V2-01 / OPUSV2-01 / OPUSV2-02: 0 pendingWithdrawals RPCs, Self-Relay contract guard, Credited banner & local-log Claim', async () => {
      // Hidden when local WithdrawalCredited balance === 0
      assert.equal(await page.getByRole('button', { name: /Claim pending withdrawal/i }).count(), 0);

      // Clear the 0.1 ETH test note from T4.3 and switch denominations while wallet is connected:
      // G4V2-01 guard: ZERO pendingWithdrawals(address) RPC calls on denomination switches!
      await page.locator('#zc-note-input').fill('');
      await page.getByRole('tab', { name: 'Deposit' }).click();
      rpcTracker.mark();
      for (const denom of ['0.01', '1', '0.1']) {
        await page.getByRole('radio', { name: denom, exact: true }).click();
        await page.waitForTimeout(100);
      }
      assert.equal(
        rpcTracker.getPendingWithdrawalCalls(rpcTracker.sinceMark()).length,
        0,
        'G4V2-01 VIOLATION: Denomination switch triggered pendingWithdrawals(address) RPC call',
      );

      // Deposit 0.1 ETH from DEPOSITOR_ADDR so we can execute a REAL credited withdrawal to a reverting recipient
      await mockWallet.setAccount(DEPOSITOR_ADDR);
      await page.getByRole('radio', { name: '0.1', exact: true }).click();
      const genBtn = page.getByRole('button', { name: /Generate Note & Deposit/i });
      if (await genBtn.isVisible()) {
        await genBtn.click();
      } else {
        await page.getByRole('button', { name: /^New$/ }).click();
      }
      const noteCreditedRaw = ((await page.locator('.select-all').textContent()) ?? '').trim();
      assert.match(noteCreditedRaw, /^zerocurve-eth-0\.1-0x[0-9a-f]{64}-0x[0-9a-f]{64}$/);
      await page.locator('input[type="checkbox"]:visible').first().check();
      await page.getByRole('button', { name: /Deposit 0\.1 ETH/i }).click();
      await page.getByText('Deposit Confirmed').waitFor({ timeout: 20_000 });
      await page.getByText(/^1 deposit$/).waitFor({ timeout: 10_000 });

      // Deploy minimal reverting bytecode (PUSH0 PUSH0 REVERT) at BURNER_ADDR so ETH push fails and emits WithdrawalCredited
      const setCodeRes = await fetch(anvilRpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'anvil_setCode',
          params: [BURNER_ADDR, '0x5f5ffd'],
        }),
      });
      const setCodeJson = await setCodeRes.json();
      assert.ok(!setCodeJson.error, `anvil_setCode failed: ${JSON.stringify(setCodeJson.error)}`);

      await page.getByRole('tab', { name: 'Withdraw' }).click();
      const relDetails = page.locator('details', { hasText: 'Relayer / Advanced' });
      if ((await relDetails.getAttribute('open')) === null) {
        await relDetails.locator('summary').click();
      }

      // OPUSV2-01 boundary check: Relayer HTTP mode must issue ZERO eth_getCode calls
      await page.getByRole('button', { name: 'Relayer HTTP' }).click();
      rpcTracker.mark();
      await page.locator('#zc-note-input').fill(noteCreditedRaw);
      await page.locator('#zc-recipient-input').fill(BURNER_ADDR);
      await page.waitForTimeout(200);
      assert.equal(
        rpcTracker.sinceMark().filter((c) => c.method === 'eth_getCode').length,
        0,
        'OPUSV2-01 VIOLATION: Relayer HTTP mode must never issue eth_getCode',
      );
      assert.equal(
        rpcTracker.getPendingWithdrawalCalls(rpcTracker.sinceMark()).length,
        0,
        'G4V2-01 VIOLATION: Note paste triggered pendingWithdrawals RPC call',
      );

      // Switch to Self-Relay and verify OPUSV2-01 blocks smart-contract recipient until explicitly confirmed
      await page.getByRole('button', { name: 'Self-Relay' }).click();
      const selfRelayCheckbox = page.locator('label', { hasText: /I accept the wallet\/IP linkage risk/i }).locator('input[type="checkbox"]');
      if (!(await selfRelayCheckbox.isChecked())) {
        await selfRelayCheckbox.check();
      }
      const primaryBtn = page.locator('section.zc-card button.h-11.w-full:visible');
      assert.equal(await primaryBtn.isDisabled(), false);
      await primaryBtn.click();

      await page.getByText(/Warning: recipient is a smart contract/i).waitFor({ timeout: 5000 });
      assert.equal(await primaryBtn.isDisabled(), true, 'OPUSV2-01: Must block submission until contract warning is confirmed');

      await page.getByText(/I understand this recipient is a smart contract/i).click();
      assert.equal(await primaryBtn.isDisabled(), false);
      await primaryBtn.click();

      // OPUSV2-02: Credited withdrawal must display Credited On-Chain banner instead of Withdrawal Confirmed On-Chain
      await page
        .getByText('Credited On-Chain — Claim Required from Recipient Address (Recipient Needs Gas)')
        .waitFor({ timeout: 120_000 });
      assert.equal(
        await page.getByText('Withdrawal Confirmed On-Chain').count(),
        0,
        'OPUSV2-02 VIOLATION: Credited withdrawal must not display "Withdrawal Confirmed On-Chain"',
      );

      // Restore BURNER_ADDR back to an EOA so it can originate claimPendingWithdrawal()
      const clearCodeRes = await fetch(anvilRpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'anvil_setCode',
          params: [BURNER_ADDR, '0x'],
        }),
      });
      const clearCodeJson = await clearCodeRes.json();
      assert.ok(!clearCodeJson.error, `anvil_setCode restore failed: ${JSON.stringify(clearCodeJson.error)}`);

      // G4V2-01: Connecting BURNER_ADDR surfaces 0.1 ETH pending balance purely from local logs (0 pendingWithdrawals RPCs!)
      rpcTracker.mark();
      await mockWallet.setAccount(BURNER_ADDR);
      await page.getByText(/Pending withdrawal:\s*0\.1 ETH/i).waitFor({ timeout: 5000 });
      assert.equal(
        rpcTracker.getPendingWithdrawalCalls(rpcTracker.sinceMark()).length,
        0,
        'G4V2-01 VIOLATION: PendingWithdrawalBanner issued pendingWithdrawals(address) RPC call on wallet connect',
      );

      const claimLayout = await auditViewportLayout(page, 'desktop-1440-pending-claim');
      assert.equal(claimLayout.horizontalOverflowPx, 0);
      assert.equal(claimLayout.overlaps.length, 0);

      const pool01Addr = deployed.pools['0.1'];
      const burnerBalBefore = await chainClient.getBalance({ address: BURNER_ADDR });
      const claimBtn = page.getByRole('button', { name: /Claim pending withdrawal/i });
      assert.equal(await claimBtn.isVisible(), true);
      await claimBtn.click();

      await page.getByText(/Claimed 0\.1 ETH/i).waitFor({ timeout: 15_000 });
      assert.equal(await page.getByRole('button', { name: /Claim pending withdrawal/i }).count(), 0);

      const pendingAfter = await chainClient.readContract({
        address: pool01Addr,
        abi: [{ type: 'function', name: 'pendingWithdrawals', stateMutability: 'view', inputs: [{ name: '', type: 'address' }], outputs: [{ type: 'uint256' }] }],
        functionName: 'pendingWithdrawals',
        args: [BURNER_ADDR],
      });
      assert.equal(pendingAfter, 0n);
      const burnerBalAfter = await chainClient.getBalance({ address: BURNER_ADDR });
      assert.ok(burnerBalAfter > burnerBalBefore + parseEther('0.09'), 'Claimed ETH must arrive in wallet');

      return '0 pendingWithdrawals RPCs (G4V2-01), Self-Relay contract guard enforced (OPUSV2-01), Credited On-Chain displayed (OPUSV2-02), and local-log 0.1 ETH claim settled on-chain';
    });

    await runCheck('T4.4', 'EIP-6963 multi-provider wallet discovery (2 providers -> picker -> zero passive eth_accounts)', async () => {
      const eipCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const ePage = await eipCtx.newPage();

      await ePage.addInitScript((ovJson) => {
        window.localStorage.setItem('zerocurve.deployments.v5', ovJson);
        window.__passiveEthAccountsCalls = 0;

        const makeProvider = (addr) => ({
          async request({ method }) {
            if (method === 'eth_accounts') window.__passiveEthAccountsCalls += 1;
            if (method === 'eth_requestAccounts') return [addr];
            if (method === 'eth_chainId') return '0x7a69';
            return null;
          },
          on() {},
          removeListener() {},
        });

        const providers = [
          {
            info: { uuid: 'uuid-mm', name: 'MetaMask', rdns: 'io.metamask' },
            provider: makeProvider('0x70997970C51812dc3A010C7d01b50e0d17dc79C8'),
          },
          {
            info: { uuid: 'uuid-rabby', name: 'Rabby Wallet', rdns: 'io.rabby' },
            provider: makeProvider('0x90F79bf6EB2c4f870365E785982E1f101E93b906'),
          },
        ];

        window.addEventListener('eip6963:requestProvider', () => {
          for (const detail of providers) {
            window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail }));
          }
        });
      }, JSON.stringify(anvilOverrides));

      await ePage.goto(webServer.url, { waitUntil: 'networkidle' });
      assert.equal(await ePage.evaluate(() => window.__passiveEthAccountsCalls), 0, 'Must never call eth_accounts passively');

      await ePage.getByRole('button', { name: /^Connect$/ }).click();
      await ePage.getByRole('menuitem', { name: 'MetaMask' }).waitFor({ timeout: 3000 });
      await ePage.getByRole('menuitem', { name: 'Rabby Wallet' }).click();
      await ePage.getByText(/0x90F7\.\.\.b906/i).waitFor({ timeout: 5000 });

      await eipCtx.close();
      return 'EIP-6963 discovered MetaMask + Rabby, 0 passive eth_accounts, inline picker connected Rabby';
    });

    await runCheck('T4.5', 'B-03 Hostile/Truncated RPC Deposit-Log Validation blocks incomplete log sync', async () => {
      const bCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const bPage = await bCtx.newPage();

      await bPage.addInitScript((ovJson) => {
        window.localStorage.setItem('zerocurve.deployments.v5', ovJson);
      }, JSON.stringify(anvilOverrides));

      // Intercept eth_getLogs for the 1 ETH pool (which has 2 deposits on-chain) and return [] (truncated RPC attack!)
      await bPage.route(`${anvilRpcUrl}/**`, async (route) => {
        const reqBody = route.request().postData() || '';
        const res = await fetch(anvilRpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: reqBody,
        });
        const json = await res.json();
        const reqParsed = JSON.parse(reqBody);
        const reqItems = Array.isArray(reqParsed) ? reqParsed : [reqParsed];
        const resItems = Array.isArray(json) ? json : [json];

        for (let i = 0; i < reqItems.length; i++) {
          if (
            reqItems[i]?.method === 'eth_getLogs' &&
            String(reqItems[i]?.params?.[0]?.address ?? '').toLowerCase() === deployed.pools['1'].toLowerCase()
          ) {
            resItems[i].result = []; // Tamper: omit all Deposit logs while nextIndex === 2!
          }
        }
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(Array.isArray(json) ? resItems : resItems[0]),
        });
      });

      await bPage.goto(webServer.url, { waitUntil: 'networkidle' });
      await bPage.getByRole('radio', { name: '1', exact: true }).click();
      await bPage
        .locator('p:visible', { hasText: /Incomplete Deposit log sync \(0 logs vs on-chain nextIndex 2\)/i })
        .waitFor({ timeout: 10_000 });
      await bPage.getByRole('tab', { name: 'Withdraw' }).click();
      await bPage
        .locator('div:visible', { hasText: /Incomplete Deposit log sync \(0 logs vs on-chain nextIndex 2\)/i })
        .first()
        .waitFor({ timeout: 5000 });

      await bCtx.close();
      return 'Truncated RPC logs (0 logs vs nextIndex 2) rejected with explicit B-03 integrity error on both tabs';
    });

    await runCheck('T4.6', 'Global Zero-Leak RPC Privacy & Zero Console/PageError Final Assertion', async () => {
      const allRpc = rpcTracker.all();
      assert.equal(rpcTracker.getForbiddenNullifierCalls(allRpc).length, 0);
      assert.equal(rpcTracker.getFilteredLogCalls(allRpc).length, 0);
      assert.equal(
        rpcTracker.getPendingWithdrawalCalls(allRpc).length,
        0,
        'G4V2-01 VIOLATION: Browser issued per-address pendingWithdrawals(address) eth_call',
      );
      assert.equal(consoleErrors.length, 0, `Console errors: ${consoleErrors.join(' | ')}`);
      assert.equal(pageErrors.length, 0, `Uncaught pageerrors: ${pageErrors.join(' | ')}`);

      const methodCounts = {};
      for (const c of allRpc) {
        methodCounts[c.method] = (methodCounts[c.method] ?? 0) + 1;
      }
      return `Total browser RPC calls=${allRpc.length} (${JSON.stringify(methodCounts)}), 0 forbidden RPCs, 0 console/page errors`;
    });

    await desktopCtx.close();

    const passed = results.filter((r) => r.status === 'PASS').length;
    const failed = results.filter((r) => r.status === 'FAIL').length;
    console.log('\n====================================================================');
    console.log(`E2E UI/UX & SECURITY REGRESSION SUITE: ${passed} PASS, ${failed} FAIL (${results.length} TOTAL)`);
    console.log('====================================================================');

    if (failed > 0) {
      process.exitCode = 1;
    }
  } finally {
    await cleanup();
  }
}

main().catch((err) => {
  console.error('Fatal error in E2E UI Audit:', err);
  process.exit(1);
});
