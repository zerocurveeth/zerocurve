import { useEffect, useState } from 'react';
import { isAddress, type Address } from 'viem';
import { RotateCcw, Save, Server, ShieldAlert, X } from 'lucide-react';
import {
  DEFAULT_DEPLOYMENTS,
  classifyRpcPrivacy,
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
      '0.1': deployment.pools['0.1'],
      '1': deployment.pools['1'],
      '10': deployment.pools['10'],
    });
    setDeployBlock(deployment.deployBlock.toString());
    setValidationError(null);
  }, [deployment, open]);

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
      if (!cleanRpc || (!cleanRpc.startsWith('http://') && !cleanRpc.startsWith('https://'))) {
        throw new Error('RPC URL must start with http:// or https://');
      }
      const cleanRelayer = relayerUrl.trim();
      if (
        cleanRelayer &&
        !cleanRelayer.startsWith('http://') &&
        !cleanRelayer.startsWith('https://')
      ) {
        throw new Error('Relayer URL must start with http:// or https://');
      }
      const cleanVerifier = validateOptionalAddress(verifierAddress, 'StarkVerifier');
      const cleanPools: Record<DenominationKey, Address | ''> = {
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
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs">
      <div className="flex h-full w-full max-w-md flex-col border-l border-slate-800 bg-[#0b0e14] shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Server className="h-4 w-4 text-emerald-400" />
            <div>
              <h2 className="text-sm font-semibold text-white">
                Network, RPC &amp; Privacy Settings
              </h2>
              <p className="font-mono text-[11px] text-slate-400">
                {deployment.name} (chainId {deployment.chainId})
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label="Close settings"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5 text-xs">
          <div className="rounded-lg border border-cyan-500/20 bg-cyan-950/20 p-3 text-cyan-200/90">
            <p className="font-medium text-cyan-300">Zero Backend · Local Nullifier Checks</p>
            <p className="mt-1 leading-relaxed text-slate-300">
              All configured pools sync <strong>Deposit</strong> and <strong>Withdrawal</strong>{' '}
              event logs uniformly in bulk. Note spent checks happen <strong>100% locally</strong>{' '}
              in memory — your nullifier is never sent in an RPC lookup. For maximum network
              privacy, point this at your own Ethereum node or Tor `.onion` RPC.
            </p>
          </div>

          <div className="space-y-1.5">
            <label className="block font-medium text-slate-300" htmlFor="zc-rpc-url">
              Custom RPC URL
            </label>
            <input
              id="zc-rpc-url"
              type="text"
              value={rpcUrl}
              onChange={(e) => setRpcUrl(e.target.value)}
              placeholder={defaults.defaultRpcUrl}
              className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100"
            />
            {rpcPrivacy === 'public-third-party' && (
              <p className="flex items-start gap-1.5 text-[11px] text-amber-300/90">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  Centralized public RPC detected. The RPC operator can observe your IP address and
                  request timing. Use a self-hosted Ethereum node or Tor for production privacy.
                </span>
              </p>
            )}
          </div>

          <div className="space-y-1.5">
            <label className="block font-medium text-slate-300" htmlFor="zc-relayer-url-setting">
              Default Relayer Endpoint URL (optional HTTPS / .onion)
            </label>
            <input
              id="zc-relayer-url-setting"
              type="text"
              value={relayerUrl}
              onChange={(e) => setRelayerUrl(e.target.value)}
              placeholder="https://relayer.example.org/v1/withdraw"
              className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600"
            />
            <p className="text-[11px] text-slate-500">
              Used for wallet-less withdrawal submission (`credentials: omit`, `no-referrer`).
            </p>
          </div>

          {deployment.explorerUrl && (
            <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-800 bg-[#080a0f] p-3 text-slate-300 select-none">
              <input
                type="checkbox"
                checked={enableExplorerLinks}
                onChange={(e) => setEnableExplorerLinks(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 accent-emerald-500"
              />
              <span>
                <strong className="text-slate-100">Enable clickable external explorer links</strong>
                <span className="mt-0.5 block text-[11px] text-slate-400">
                  Off by default. Clicking both deposit and withdrawal links on Etherscan from the
                  same IP/browser allows the explorer to correlate both transactions via IP +
                  cookies.
                </span>
              </span>
            </label>
          )}

          <div className="space-y-1.5">
            <label className="block font-medium text-slate-300" htmlFor="zc-verifier-addr">
              StarkVerifier Contract Address
            </label>
            <input
              id="zc-verifier-addr"
              type="text"
              value={verifierAddress}
              onChange={(e) => setVerifierAddress(e.target.value)}
              placeholder="0x..."
              className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100"
            />
          </div>

          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-medium text-slate-300">StarkPool Addresses</span>
              <span className="font-mono text-[10px] text-slate-500">
                Immutable per denomination
              </span>
            </div>

            {DENOMINATIONS.map((denom) => (
              <div key={denom.key} className="space-y-1">
                <label
                  className="block font-mono text-[11px] text-slate-400"
                  htmlFor={`zc-pool-${denom.key}`}
                >
                  {denom.label} Pool
                </label>
                <input
                  id={`zc-pool-${denom.key}`}
                  type="text"
                  value={pools[denom.key]}
                  onChange={(e) =>
                    setPools((prev) => ({ ...prev, [denom.key]: e.target.value }))
                  }
                  placeholder="0x..."
                  className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100"
                />
              </div>
            ))}
          </div>

          <div className="space-y-1.5">
            <label className="block font-medium text-slate-300" htmlFor="zc-deploy-block">
              Deployment Start Block (for Deposit &amp; Withdrawal log scan)
            </label>
            <input
              id="zc-deploy-block"
              type="text"
              value={deployBlock}
              onChange={(e) => setDeployBlock(e.target.value)}
              placeholder="0"
              className="zc-input w-full rounded-lg px-3 py-2 font-mono text-xs text-slate-100"
            />
            <p className="text-[11px] text-slate-500">
              Set to the contract deployment block on Sepolia/Mainnet to speed up bulk event
              scanning.
            </p>
          </div>

          {validationError && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-950/35 px-3 py-2 text-rose-200">
              {validationError}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-800 px-5 py-4">
          <button
            type="button"
            onClick={() => {
              onResetNetwork(network);
              onClose();
            }}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 transition hover:border-slate-600 hover:text-white"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset Defaults</span>
          </button>

          <button
            type="button"
            onClick={handleSave}
            className="flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
          >
            <Save className="h-3.5 w-3.5" />
            <span>Save &amp; Sync</span>
          </button>
        </div>
      </div>
    </div>
  );
}
