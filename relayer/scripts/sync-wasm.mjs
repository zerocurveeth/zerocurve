import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const relayerRoot = path.resolve(__dirname, '..');
const sourceDir = path.resolve(relayerRoot, '..', 'prover-wasm', 'pkg-node');
const vendorDir = path.join(relayerRoot, 'vendor', 'prover-wasm-node');

const FILES = [
  'package.json',
  'prover_wasm.js',
  'prover_wasm.d.ts',
  'prover_wasm_bg.wasm',
  'prover_wasm_bg.wasm.d.ts',
];

const sourceEntry = path.join(sourceDir, 'prover_wasm.js');
const sourceWasm = path.join(sourceDir, 'prover_wasm_bg.wasm');

if (fs.existsSync(sourceEntry) && fs.existsSync(sourceWasm)) {
  fs.mkdirSync(vendorDir, { recursive: true });
  for (const file of FILES) {
    const src = path.join(sourceDir, file);
    if (fs.existsSync(src)) {
      fs.copyFileSync(src, path.join(vendorDir, file));
    }
  }
} else {
  const vendorEntry = path.join(vendorDir, 'prover_wasm.js');
  const vendorWasm = path.join(vendorDir, 'prover_wasm_bg.wasm');
  if (!fs.existsSync(vendorEntry) || !fs.existsSync(vendorWasm)) {
    throw new Error(
      `Missing Node WASM verifier bundle: neither ${sourceDir} nor ${vendorDir} contains prover_wasm.js + prover_wasm_bg.wasm`,
    );
  }
}
