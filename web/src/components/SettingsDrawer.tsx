import { useEffect, useState } from 'react';
import { isAddress, type Address } from 'viem';
import { X } from 'lucide-react';
import {
  DEFAULT_DEPLOYMENTS,
  classifyRpcPrivacy,
  validateTransportUrl,
  type NetworkDeployment,
  type NetworkKey,
  type UserNetworkOverride,
} from '../config/deployments';
import { DENOMINATIONS, type DenominationKey } from '../config/denominations';

interface SettingsDrawerProps {
  open: boolean;
  onClose: () => void;
  network: NetworkKey;
  deployment: NetworkDeployment;
  onSaveOverride: (network: NetworkKey, override: UserNetworkOverride) => void;
  onResetNetwork: (network: NetworkKey) => void;
}

export function SettingsDrawer({
  open,
  onClose,
  network,
  deployment,
  onSaveOverride,
  onResetNetwork,
}: SettingsDrawerProps) {
  const [rpcUrl, setRpcUrl] = useState(deployment.defaultRpcUrl);
  const [relayerUrl, setRelayerUrl] = useState(deployment.relayerUrl);
  const [enableExplorerLinks, setEnableExplorerLinks] = useState(deployment.enableExplorerLinks);
  const [verifierAddress, setVerifierAddress] = useState<string>(deployment.verifierAddress);
  const [pools, setPools] = useState<Record<DenominationKey, string>>({
    '0.01': deployment.pools['0.01'],
    '0.1': deployment.pools['0.1'],
    '1': deployment.pools['1'],
    '10': deployment.pools['10'],
  });
  const [deployBlock, setDeployBlock] = useState(deployment.deployBlock.toString());
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    setRpcUrl(deployment.defaultRpcUrl);
    setRelayerUrl(deployment.relayerUrl);
    setEnableExplorerLinks(deployment.enableExplorerLinks);
    setVerifierAddress(deployment.verifierAddress);
    setPools({
      '0.01': deployment.pools['0.01'],
      '0.1': deployment.pools['0.1'],
      '1': deployment.pools['1'],
      '10': deployment.pools['10'],
    });
    setDeployBlock(deployment.deployBlock.toString());
    setValidationError(null);
  }, [deployment, open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const validateOptionalAddress = (val: string, label: string): Address | '' => {
    const clean = val.trim();
    if (!clean) return '';
    if (!isAddress(clean)) {
      throw new Error(`Invalid Ethereum address for ${label}`);
    }
    return clean;
  };

  const handleSave = () => {
    try {
      const cleanRpc = rpcUrl.trim();
      validateTransportUrl(cleanRpc, 'RPC URL');
      const cleanRelayer = relayerUrl.trim();
      if (cleanRelayer) {
        validateTransportUrl(cleanRelayer, 'Relayer URL');
      }
      const cleanVerifier = validateOptionalAddress(verifierAddress, 'StarkVerifier');
      const cleanPools: Record<DenominationKey, Address | ''> = {
        '0.01': validateOptionalAddress(pools['0.01'], '0.01 ETH Pool'),
        '0.1': validateOptionalAddress(pools['0.1'], '0.1 ETH Pool'),
        '1': validateOptionalAddress(pools['1'], '1 ETH Pool'),
        '10': validateOptionalAddress(pools['10'], '10 ETH Pool'),
      };
      const cleanBlock = deployBlock.trim() || '0';
      if (!/^\d+$/.test(cleanBlock)) {
        throw new Error('Deploy block must be a non-negative integer');
      }

      onSaveOverride(network, {
        rpcUrl: cleanRpc,
        relayerUrl: cleanRelayer,
        enableExplorerLinks,
        verifierAddress: cleanVerifier,
        pools: cleanPools,
        deployBlock: cleanBlock,
      });
      setValidationError(null);
      onClose();
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : String(err));
    }
  };

  const defaults = DEFAULT_DEPLOYMENTS[network];
  const rpcPrivacy = classifyRpcPrivacy(rpcUrl);

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/75"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={`Config for ${deployment.shortName}`}
    >
      <div
        className="flex h-full w-full max-w-md flex-col border-l border-[#1f242d] bg-[#101318]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[#1f242d] px-4 py-3.5">
          <div className="font-mono">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[#e6edf3]">
              Config · {deployment.shortName}
            </h2>
            <p className="mt-0.5 text-[11px] text-[#636c76]">
              chainId {deployment.chainId} · localStorage only
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-[2px] border border-transparent p-1 text-[#8b949e] hover:border-[#1f242d] hover:text-[#e6edf3]"
            aria-label="Close config"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto px-4 py-4 text-xs">
          <p className="rounded-[2px] border border-[#1f242d] bg-[#0c0f14] p-2.5 text-[11px] leading-relaxed text-[#8b949e]">
            Pools sync Deposit and Withdrawal logs in bulk so spent checks stay local (0 per-note
            RPC calls). Use your own node or a Tor <code className="text-[#c9d1d9]">.onion</code>{' '}
            RPC for network privacy.
          </p>

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[#8b949e]"
              htmlFor="zc-rpc-url"
            >
              RPC URL
            </label>
            <input
              id="zc-rpc-url"
              type="text"
              value={rpcUrl}
              onChange={(e) => setRpcUrl(e.target.value)}
              placeholder={defaults.defaultRpcUrl}
              className="zc-input h-9 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6edf3]"
            />
            {rpcPrivacy === 'public-third-party' && (
              <p className="font-mono text-[10px] text-[#c99b4f]">
                Public RPC sees your IP and timing. Self-host recommended.
              </p>
            )}
          </div>

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[#8b949e]"
              htmlFor="zc-relayer-url-setting"
            >
              Default Relayer URL (HTTPS / .onion)
            </label>
            <input
              id="zc-relayer-url-setting"
              type="text"
              value={relayerUrl}
              onChange={(e) => setRelayerUrl(e.target.value)}
              placeholder="https://relayer.example.org/relay"
              autoComplete="off"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="off"
              className="zc-input h-9 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6edf3] placeholder:text-[#525b66]"
            />
          </div>

          {deployment.explorerUrl && (
            <label className="flex cursor-pointer items-start gap-2 rounded-[2px] border border-[#1f242d] bg-[#0c0f14] p-2.5 text-[#c9d1d9] select-none">
              <input
                type="checkbox"
                checked={enableExplorerLinks}
                onChange={(e) => setEnableExplorerLinks(e.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 rounded-[2px] accent-[#3b82f6]"
              />
              <span className="text-[11px] leading-snug">
                <strong className="font-medium text-[#e6edf3]">Enable explorer links</strong>
                <span className="mt-0.5 block text-[#636c76]">
                  Off by default to prevent explorer IP/cookie correlation.
                </span>
              </span>
            </label>
          )}

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[#8b949e]"
              htmlFor="zc-verifier-addr"
            >
              StarkVerifier Address
            </label>
            <input
              id="zc-verifier-addr"
              type="text"
              value={verifierAddress}
              onChange={(e) => setVerifierAddress(e.target.value)}
              placeholder="0x…"
              className="zc-input h-9 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6edf3] placeholder:text-[#525b66]"
            />
          </div>

          <div className="space-y-2">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[#8b949e]">
              StarkPool Addresses
            </div>
            {DENOMINATIONS.map((denom) => (
              <div key={denom.key} className="space-y-1">
                <label
                  className="block font-mono text-[10px] text-[#636c76]"
                  htmlFor={`zc-pool-${denom.key}`}
                >
                  {denom.label}
                </label>
                <input
                  id={`zc-pool-${denom.key}`}
                  type="text"
                  value={pools[denom.key]}
                  onChange={(e) =>
                    setPools((prev) => ({ ...prev, [denom.key]: e.target.value }))
                  }
                  placeholder="0x…"
                  className="zc-input h-8 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6edf3] placeholder:text-[#525b66]"
                />
              </div>
            ))}
          </div>

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[#8b949e]"
              htmlFor="zc-deploy-block"
            >
              Deployment Start Block
            </label>
            <input
              id="zc-deploy-block"
              type="text"
              value={deployBlock}
              onChange={(e) => setDeployBlock(e.target.value)}
              placeholder="0"
              className="zc-input h-9 w-full rounded-[2px] px-2.5 font-mono text-xs text-[#e6edf3]"
            />
          </div>

          {validationError && (
            <div className="rounded-[2px] border border-[#993942]/50 bg-[#170c0e] px-2.5 py-2 font-mono text-[11px] text-[#e06c75]">
              {validationError}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#1f242d] px-4 py-3 font-mono text-xs">
          <button
            type="button"
            onClick={() => {
              onResetNetwork(network);
              onClose();
            }}
            className="h-9 rounded-[3px] border border-[#1f242d] bg-[#0c0f14] px-3 text-[#8b949e] transition hover:border-[#2d3440] hover:text-[#e6edf3]"
          >
            Reset
          </button>

          <button
            type="button"
            onClick={handleSave}
            className="h-9 rounded-[3px] bg-[#3b82f6] px-4 font-semibold text-white transition hover:bg-[#2563eb]"
          >
            Save
          </button>
        </div>
      </div>
    </div>
  );
}
