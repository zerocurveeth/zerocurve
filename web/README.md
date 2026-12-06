# ZeroCurve Web Interface (`web/`)

**ZeroCurve** (`zerocurve.cash` / `zerocurve.org`) — 100% static, zero-backend, IPFS-ready Ethereum L1 privacy pool interface for `StarkPool` v0.1.

- **Zero BN254 / Zero Elliptic Curves / Zero Trusted Setup**
- **Zero Telemetry / Zero External CDN / Zero Google Fonts**
- **Client-Side Note & Merkle Path Derivation** (verifier-exact Plonky3 `Poseidon2-KoalaBear16` + optional `../prover-wasm/pkg` Web Worker STARK prover)
- **IPFS-Safe Relative Paths** (`base: './'`)

## Quick Start (Local Anvil)

1. Start a local Anvil chain and deploy the immutable standard pool suite (`0.1 ETH`, `1 ETH`, `10 ETH`):

```bash
anvil
```

In a second terminal:

```bash
cd contracts
PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
forge script script/Deploy.s.sol:Deploy \
  --sig "deployStandardSuite()" \
  --rpc-url http://127.0.0.1:8545 \
  --broadcast
```

The default Anvil addresses in `src/config/deployments.ts` match `Deploy.s.sol:Deploy --sig "deployStandardSuite()"` from Anvil account #0 (`0xf39Fd6...2266`). You can override RPC URL and contract addresses anytime in the **Contracts** settings drawer.

2. Start the local dev server or preview the static production bundle:

```bash
cd web
npm install
npm run dev
# Or build and preview the IPFS-ready static bundle:
npm run typecheck
npm run build
npm run preview
```

## Wiring the WASM STARK Prover (`../prover-wasm/pkg`)

`vite.config.ts` automatically detects `../prover-wasm/pkg` at build/dev time via the `virtual:zerocurve-prover-wasm` bridge plugin and bundles it into the off-main-thread Web Worker (`src/workers/prover.worker.ts`). If `../prover-wasm/pkg` is built after installing `web/`, simply re-run `npm run build`.

## Pinning to IPFS

```bash
cd web
npm run build
ipfs add -r dist/
```

All script, CSS, and Web Worker assets inside `web/dist/` use strictly relative `./assets/...` paths with zero external third-party runtime dependencies.
