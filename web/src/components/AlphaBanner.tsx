import type { NetworkDeployment } from '../config/deployments';

interface AlphaBannerProps {
  deployment: NetworkDeployment;
}

export function AlphaBanner({ deployment }: AlphaBannerProps) {
  if (!deployment.alphaLocked) {
    return null;
  }

  return (
    <div className="border-b border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)]">
      <div className="mx-auto flex min-h-[28px] max-w-[920px] items-center justify-center px-4 py-1 text-center font-mono text-[11px] tracking-tight text-[var(--zc-danger-text)]">
        <span>{deployment.shortName} Locked · Pre-audit build — mainnet transfers disabled</span>
      </div>
    </div>
  );
}
