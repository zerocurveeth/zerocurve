import type { NetworkDeployment } from '../config/deployments';

interface AlphaBannerProps {
  deployment: NetworkDeployment;
}

export function AlphaBanner({ deployment }: AlphaBannerProps) {
  if (!deployment.alphaLocked) {
    return null;
  }

  return (
    <div className="border-b border-[#1f242d] bg-[#0a0c10]">
      <div className="mx-auto flex min-h-[26px] max-w-[920px] items-center justify-center px-4 py-1 text-center font-mono text-[11px] tracking-tight text-[#8b949e]">
        <span>{deployment.shortName} Locked · Pre-audit build — mainnet transfers disabled</span>
      </div>
    </div>
  );
}
