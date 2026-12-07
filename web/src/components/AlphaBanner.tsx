import type { NetworkDeployment } from '../config/deployments';

interface AlphaBannerProps {
  deployment: NetworkDeployment;
}

export function AlphaBanner({ deployment }: AlphaBannerProps) {
  const label = deployment.alphaLocked
    ? `${deployment.shortName} Locked · Pre-audit alpha build — do not send mainnet ETH`
    : `${deployment.shortName} Alpha · Pre-audit testnet build — do not send mainnet ETH`;

  return (
    <div className="border-b border-[#1e242a] bg-[#0b0d0e]">
      <div className="mx-auto flex min-h-[28px] max-w-[920px] items-center justify-center px-4 py-1 text-center font-mono text-[11px] tracking-tight text-[#c99b4f]">
        <span>{label}</span>
      </div>
    </div>
  );
}
