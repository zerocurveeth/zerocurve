/// <reference types="vite/client" />

declare module 'virtual:zerocurve-prover-wasm' {
  export const WASM_BUNDLED: boolean;
  export const WASM_ENTRY_PATH: string | null;
  export const wasmModule: Record<string, unknown> | null;
}
