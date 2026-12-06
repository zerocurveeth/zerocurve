import { ShieldAlert } from 'lucide-react';

export function AlphaBanner() {
  return (
    <div className="border-b border-amber-500/30 bg-amber-950/35 backdrop-blur-sm">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs">
        <div className="flex items-center gap-2.5 text-amber-200">
          <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
          <span>
            <strong className="font-semibold uppercase tracking-wider text-amber-300">
              Alpha / Pre-Audit Testnet Build
            </strong>
            <span className="mx-2 text-amber-500/70">|</span>
            <span>
              Unaudited cryptographic &amp; smart contract prototype.{' '}
              <strong className="text-amber-100">
                Do NOT deposit real mainnet funds
              </strong>{' '}
              until independent STARK AIR &amp; Solidity verifier audits are complete.
            </span>
          </span>
        </div>
        <span className="font-mono text-[11px] text-amber-300/80">
          v0.1 · ZERO BN254 · IPFS STATIC
        </span>
      </div>
    </div>
  );
}
