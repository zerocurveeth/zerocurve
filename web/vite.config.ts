import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPkgDir = path.resolve(__dirname, '../prover-wasm/pkg');

/**
 * Virtual module plugin that automatically wires `../prover-wasm/pkg` when present,
 * and gracefully exposes a typed stub when the WASM artifact has not yet been built.
 * Keeps `web/dist/` 100% static and IPFS-safe with relative asset paths.
 */
function proverWasmBridgePlugin(): Plugin {
  const virtualId = 'virtual:zerocurve-prover-wasm';
  const resolvedVirtualId = '\0' + virtualId;

  function findWasmEntry(): string | null {
    if (!fs.existsSync(wasmPkgDir)) return null;
    const candidates = [
      'stark_eth_pool_wasm.js',
      'prover_wasm.js',
      'zerocurve_prover_wasm.js',
      'index.js',
    ];
    for (const file of candidates) {
      const full = path.join(wasmPkgDir, file);
      if (fs.existsSync(full)) return full;
    }
    const jsFile = fs
      .readdirSync(wasmPkgDir)
      .find((f) => f.endsWith('.js') && !f.endsWith('_bg.js'));
    return jsFile ? path.join(wasmPkgDir, jsFile) : null;
  }

  return {
    name: 'zerocurve-prover-wasm-bridge',
    resolveId(id) {
      if (id === virtualId) return resolvedVirtualId;
      return null;
    },
    load(id) {
      if (id !== resolvedVirtualId) return null;
      const entry = findWasmEntry();
      if (entry) {
        const rel = JSON.stringify(entry);
        return `
import * as wasmMod from ${rel};
export const WASM_BUNDLED = true;
export const WASM_ENTRY_PATH = ${JSON.stringify(path.relative(__dirname, entry))};
export const wasmModule = wasmMod;
`;
      }
      return `
export const WASM_BUNDLED = false;
export const WASM_ENTRY_PATH = null;
export const wasmModule = null;
`;
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [proverWasmBridgePlugin(), react(), tailwindcss()],
  worker: {
    format: 'es',
    plugins: () => [proverWasmBridgePlugin()],
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    fs: {
      allow: [__dirname, path.resolve(__dirname, '../prover-wasm')],
    },
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    assetsDir: 'assets',
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks: {
          viem: ['viem'],
          react: ['react', 'react-dom'],
        },
      },
    },
  },
});
