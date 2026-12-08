import { useEffect, useState } from 'react';
import { isAddress, type Address } from 'viem';
import { X } from 'lucide-react';
import {
  DEFAULT_DEPLOYMENTS,
  classifyRpcPrivacy,
  hasActiveCustomContracts,
  isPublicNetworkChainId,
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
  const isPublicNet = isPublicNetworkChainId(deployment.chainId);
  const [rpcUrl, setRpcUrl] = useState(deployment.defaultRpcUrl);
  const [relayerUrl, setRelayerUrl] = useState(deployment.relayerUrl);
  const [enableExplorerLinks, setEnableExplorerLinks] = useState(deployment.enableExplorerLinks);
  const [editPublicContracts, setEditPublicContracts] = useState(() =>
    hasActiveCustomContracts(network, deployment),
  );
  const [verifierAddress, setVerifierAddress] = useState<string>(deployment.verifierAddress);
  const [pools, setPools] = useState<Record<DenominationKey, string>>({
    '0.01': deployment.pools['0.01'],
    '0.1': deployment.pools['0.1'],
    '1': deployment.pools['1'],
    '10': deployment.pools['10'],
    '100': deployment.pools['100'],
  });
  const [deployBlock, setDeployBlock] = useState(deployment.deployBlock.toString());
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    setRpcUrl(deployment.defaultRpcUrl);
    setRelayerUrl(deployment.relayerUrl);
    setEnableExplorerLinks(deployment.enableExplorerLinks);
    setEditPublicContracts(hasActiveCustomContracts(network, deployment));
    setVerifierAddress(deployment.verifierAddress);
    setPools({
      '0.01': deployment.pools['0.01'],
      '0.1': deployment.pools['0.1'],
      '1': deployment.pools['1'],
      '10': deployment.pools['10'],
      '100': deployment.pools['100'],
    });
    setDeployBlock(deployment.deployBlock.toString());
    setValidationError(null);
  }, [network, deployment, open]);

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
      const contractsEditable = !isPublicNet || editPublicContracts;
      const nextOverride: UserNetworkOverride = {
        rpcUrl: cleanRpc,
        relayerUrl: cleanRelayer,
        enableExplorerLinks,
      };

      if (contractsEditable) {
        const cleanVerifier = validateOptionalAddress(verifierAddress, 'StarkVerifier');
        const cleanPools: Record<DenominationKey, Address | ''> = {
          '0.01': validateOptionalAddress(pools['0.01'], '0.01 ETH Pool'),
          '0.1': validateOptionalAddress(pools['0.1'], '0.1 ETH Pool'),
          '1': validateOptionalAddress(pools['1'], '1 ETH Pool'),
          '10': validateOptionalAddress(pools['10'], '10 ETH Pool'),
          '100': validateOptionalAddress(pools['100'], '100 ETH Pool'),
        };
        const cleanBlock = deployBlock.trim() || '0';
        if (!/^\d{1,15}$/.test(cleanBlock)) {
          throw new Error('Deploy block must be a finite non-negative integer');
        }
        nextOverride.verifierAddress = cleanVerifier;
        nextOverride.pools = cleanPools;
        nextOverride.deployBlock = cleanBlock;
      }

      onSaveOverride(network, nextOverride);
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
      className="fixed inset-0 z-50 flex justify-end bg-[var(--zc-backdrop)] backdrop-blur-[1px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={`Config for ${deployment.shortName}`}
    >
      <div
        className="flex h-full w-full max-w-md flex-col border-l border-[var(--zc-border)] bg-[var(--zc-card)] shadow-[var(--zc-popover-shadow)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-[var(--zc-border)] px-4 py-2.5">
          <div className="font-mono">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--zc-text)]">
              Config · {deployment.shortName}
            </h2>
            <p className="mt-0.5 text-[11px] text-[var(--zc-faint)] tabular-nums">
              chainId {deployment.chainId} · {isPublicNet ? 'contracts session-only' : 'localStorage only'}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-[4px] border border-transparent p-1 text-[var(--zc-muted)] transition hover:border-[var(--zc-border)] hover:text-[var(--zc-text)]"
            aria-label="Close config"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-2.5 overflow-y-auto px-4 py-3 text-xs">
          <p className="rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] p-2 text-[11px] leading-snug text-[var(--zc-muted)]">
            Pools sync Deposit and Withdrawal logs in bulk so spent checks stay local (0 per-note
            RPC calls). Use your own node or a Tor{' '}
            <code className="text-[var(--zc-text)]">.onion</code> RPC for network privacy.
          </p>

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-muted)]"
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
              className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs"
            />
            {rpcPrivacy === 'public-third-party' && (
              <p className="font-mono text-[10px] text-[var(--zc-warn-text)]">
                Public RPC sees your IP and timing. Self-host recommended.
              </p>
            )}
          </div>

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-muted)]"
              htmlFor="zc-relayer-url-setting"
            >
              Default Relayer URL (HTTPS / .onion)
            </label>
            <input
              id="zc-relayer-url-setting"
              type="text"
              value={relayerUrl}
              onChange={(e) => setRelayerUrl(e.target.value)}
              placeholder={
                deployment.chainId === 11155111
                  ? 'https://relay-sepolia.zerocurve.org'
                  : 'https://your-relayer.example.org (optional)'
              }
              autoComplete="off"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="off"
              className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs"
            />
          </div>

          {deployment.explorerUrl && (
            <label className="flex cursor-pointer items-start gap-2 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-subtle)] p-2 text-[var(--zc-text-secondary)] select-none">
              <input
                type="checkbox"
                checked={enableExplorerLinks}
                onChange={(e) => setEnableExplorerLinks(e.target.checked)}
                className="mt-0.5 h-3.5 w-3.5 rounded-[2px] accent-[var(--zc-accent)]"
              />
              <span className="text-[11px] leading-snug">
                <strong className="font-medium text-[var(--zc-text)]">Enable explorer links</strong>
                <span className="mt-0.5 block text-[var(--zc-muted)]">
                  Off by default to prevent explorer IP/cookie correlation.
                </span>
              </span>
            </label>
          )}

          {isPublicNet && (
            <label className="flex cursor-pointer items-start gap-2 rounded-[4px] border border-[var(--zc-warn-border)] bg-[var(--zc-warn-bg)] p-2 text-[var(--zc-warn-text)] select-none">
              <input
                id="zc-allow-custom-contracts"
                type="checkbox"
                checked={editPublicContracts}
                onChange={(e) => {
                  const checked = e.target.checked;
                  setEditPublicContracts(checked);
                  if (!checked) {
                    setVerifierAddress(defaults.verifierAddress);
                    setPools({ ...defaults.pools });
                    setDeployBlock(defaults.deployBlock.toString());
                  }
                }}
                className="mt-0.5 h-3.5 w-3.5 rounded-[2px] accent-[var(--zc-warn-text)]"
              />
              <span className="text-[11px] leading-snug">
                <strong className="font-medium">
                  Override contracts for this tab session (advanced)
                </strong>
                <span className="mt-0.5 block opacity-90">
                  Never saved to localStorage on public networks. Verify every address before
                  depositing.
                </span>
              </span>
            </label>
          )}

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-muted)]"
              htmlFor="zc-verifier-addr"
            >
              StarkVerifier Address
            </label>
            <input
              id="zc-verifier-addr"
              type="text"
              value={verifierAddress}
              onChange={(e) => setVerifierAddress(e.target.value)}
              disabled={isPublicNet && !editPublicContracts}
              placeholder="0x…"
              className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs disabled:cursor-not-allowed disabled:opacity-60"
            />
          </div>

          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--zc-muted)]">
              StarkPool Addresses
            </div>
            {DENOMINATIONS.map((denom) => (
              <div key={denom.key} className="space-y-0.5">
                <label
                  className="block font-mono text-[10px] text-[var(--zc-faint)] tabular-nums"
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
                  disabled={isPublicNet && !editPublicContracts}
                  placeholder={isPublicNet && !editPublicContracts ? 'Not deployed yet' : '0x…'}
                  className="zc-input h-7 w-full rounded-[4px] px-2.5 font-mono text-xs disabled:cursor-not-allowed disabled:opacity-60"
                />
              </div>
            ))}
          </div>

          <div className="space-y-1">
            <label
              className="block font-mono text-[10px] uppercase tracking-wider text-[var(--zc-muted)]"
              htmlFor="zc-deploy-block"
            >
              Deployment Start Block
            </label>
            <input
              id="zc-deploy-block"
              type="text"
              value={deployBlock}
              onChange={(e) => setDeployBlock(e.target.value)}
              disabled={isPublicNet && !editPublicContracts}
              placeholder="0"
              className="zc-input h-8 w-full rounded-[4px] px-2.5 font-mono text-xs tabular-nums disabled:cursor-not-allowed disabled:opacity-60"
            />
          </div>

          {validationError && (
            <div className="rounded-[4px] border border-[var(--zc-danger-border)] bg-[var(--zc-danger-bg)] px-2.5 py-2 font-mono text-[11px] text-[var(--zc-danger-text)]">
              {validationError}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[var(--zc-border)] bg-[var(--zc-subtle)] px-4 py-3 font-mono text-xs">
          <button
            type="button"
            onClick={() => {
              onResetNetwork(network);
              onClose();
            }}
            className="h-9 rounded-[4px] border border-[var(--zc-border)] bg-[var(--zc-card)] px-3 text-[var(--zc-muted)] transition hover:border-[var(--zc-border-hover)] hover:text-[var(--zc-text)]"
          >
            Reset
          </button>

          <button
            type="button"
            onClick={handleSave}
            className="zc-btn-primary h-9 rounded-[4px] px-4 font-semibold uppercase tracking-wider"
          >
            Save
          </button>
        </div>
      </div>
    </div>
  );
}
