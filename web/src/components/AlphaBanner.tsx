import type { NetworkDeployment } from '../config/deployments';

interface AlphaBannerProps {
  deployment: NetworkDeployment;
}

export function AlphaBanner({ deployment }: AlphaBannerProps) {
  if (deployment.alphaLocked) {
    return (
      <div className="border-b border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)]">
        <div className="mx-auto flex min-h-[28px] max-w-[920px] items-center justify-center px-4 py-1 text-center font-mono text-[11px] tracking-tight text-[var(--zc-danger-text)]">
          <span>{deployment.shortName} Locked · Pre-audit build — mainnet transfers disabled</span>
        </div>
      </div>
    );
  }

  if (!deployment.isTestnet) {
    return (
      <div
        role="status"
        className="border-b border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)]"
      >
        <div className="mx-auto flex min-h-[28px] max-w-[920px] items-center justify-center px-4 py-1.5 text-center font-mono text-[11px] leading-snug tracking-tight text-[var(--zc-warn-text)] break-words">
          <span>
            Ethereum Mainnet · Experimental Beta (0.01 ETH pool live) — AI red-teamed, pending
            external human audit. Use small amounts only.
          </span>
        </div>
      </div>
    );
  }

  return null;
}
