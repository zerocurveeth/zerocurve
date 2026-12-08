import { isAddress, type Address } from 'viem';
import type { DenominationKey, SecurityProfileId } from './denominations';

export type NetworkKey = 'anvil' | 'sepolia' | 'mainnet';

export type RpcPrivacyTier = 'local' | 'tor' | 'custom' | 'public-third-party';

export interface NetworkDeployment {
  key: NetworkKey;
  chainId: number;
  name: string;
  shortName: string;
  defaultRpcUrl: string;
  /** Optional CORS-friendly fallback RPCs used only when the built-in default public RPC fails */
  fallbackRpcUrls?: readonly string[];
  explorerUrl: string | null;
  isTestnet: boolean;
  alphaLocked: boolean;
  defaultSecurityProfile: SecurityProfileId;
  verifierAddress: Address | '';
  pools: Record<DenominationKey, Address | ''>;
  deployBlock: bigint;
  /** Optional user-configured relayer HTTP/.onion endpoint (never defaulted to a central server) */
  relayerUrl: string;
  /** Disabled by default to prevent accidental Etherscan IP/cookie correlation (Audit PRIV-WEB-06) */
  enableExplorerLinks: boolean;
}

/**
 * Deterministic Foundry Anvil default addresses when deploying `Deploy.s.sol:Deploy --sig "deploySepoliaSuite()"`
 * from Anvil account #0 (`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`) at nonces 0..4:
 *   nonce 0 -> StarkVerifier  : 0x5FbDB2315678afecb367f032d93F642f64180aa3
 *   nonce 1 -> Pool 0.01 ETH  : 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512
 *   nonce 2 -> Pool 0.1 ETH   : 0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0
 *   nonce 3 -> Pool 1 ETH     : 0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9
 *   nonce 4 -> Pool 10 ETH    : 0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9
 *   nonce 5 -> Pool 100 ETH   : 0x5FC8d32690cc91D4c39d9d3abcBD16989F875707
 * All addresses can be overridden live in the Settings drawer (Audit UI-08).
 */
export const DEFAULT_DEPLOYMENTS: Record<NetworkKey, NetworkDeployment> = {
  anvil: {
    key: 'anvil',
    chainId: 31337,
    name: 'Local Anvil',
    shortName: 'Anvil',
    defaultRpcUrl: 'http://127.0.0.1:8545',
    explorerUrl: null,
    isTestnet: true,
    alphaLocked: false,
    defaultSecurityProfile: 'alpha_default',
    verifierAddress: '0x5FbDB2315678afecb367f032d93F642f64180aa3',
    pools: {
      '0.01': '0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512',
      '0.1': '0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0',
      '1': '0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9',
      '10': '0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9',
      '100': '0x5FC8d32690cc91D4c39d9d3abcBD16989F875707',
    },
    deployBlock: 0n,
    relayerUrl: '',
    enableExplorerLinks: false,
  },
  sepolia: {
    key: 'sepolia',
    chainId: 11155111,
    name: 'Ethereum Sepolia',
    shortName: 'Sepolia',
    defaultRpcUrl: 'https://ethereum-sepolia-rpc.publicnode.com',
    explorerUrl: 'https://sepolia.etherscan.io',
    isTestnet: true,
    alphaLocked: false,
    defaultSecurityProfile: 'alpha_default',
    verifierAddress: '0x4fb874ad87106da26A9504bE0fF2408744357623',
    pools: {
      // ZeroCurve v0.2 (Ext6 5/7/33/20, 124,124 B, ROOT_HISTORY_SIZE = 100, pull-payment StarkPool)
      // All 6/6 Sourcify exact_match on Sepolia blocks 12289788..12289795
      '0.01': '0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587',
      '0.1': '0x7373FA9630f67d56C45663dA8db31cC9c008A6cb',
      '1': '0x1C11793231E6B2d25F51087c07dBbd1c62b57663',
      '10': '0x73AdC5e46839A91EE8D28d64d3DE91D421e64475',
      '100': '0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918',
    },
    deployBlock: 12289788n,
    relayerUrl: '',
    enableExplorerLinks: false,
  },
  mainnet: {
    key: 'mainnet',
    chainId: 1,
    name: 'Ethereum Mainnet',
    shortName: 'Mainnet',
    defaultRpcUrl: 'https://ethereum-rpc.publicnode.com',
    fallbackRpcUrls: ['https://eth.drpc.org', 'https://eth.llamarpc.com'],
    explorerUrl: 'https://etherscan.io',
    isTestnet: false,
    alphaLocked: false,
    defaultSecurityProfile: 'alpha_default',
    // ZeroCurve v0.2 (Ext6 5/7/33/20, 124,124 B, Sourcify exact_match, deployed at block 26588662)
    verifierAddress: '0xB0838abB6375157F1fbbB51283518779D2f340a3',
    pools: {
      // Live 0.01 ETH StarkPool (deployed at block 26588664, Sourcify exact_match)
      '0.01': '0x3AbDA7E930d434FF1744805186EDd09639c4aeB8',
      '0.1': '',
      '1': '',
      '10': '',
      '100': '',
    },
    deployBlock: 26588662n,
    relayerUrl: '',
    enableExplorerLinks: false,
  },
};

const KNOWN_PUBLIC_RPC_HOSTS = [
  'publicnode.com',
  'infura.io',
  'alchemy.com',
  'ankr.com',
  'cloudflare-eth.com',
  'drpc.org',
  'llamarpc.com',
  'quiknode.pro',
  'blastapi.io',
  'flashbots.net',
  'merkle.io',
];

/**
 * Classify an RPC URL's privacy level for header/settings disclosure (Audit PRIV-WEB-06).
 */
export function classifyRpcPrivacy(rpcUrl: string): RpcPrivacyTier {
  try {
    const host = new URL(rpcUrl).hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '[::1]' ||
      host.endsWith('.local') ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host)
    ) {
      return 'local';
    }
    if (host.endsWith('.onion')) {
      return 'tor';
    }
    if (KNOWN_PUBLIC_RPC_HOSTS.some((known) => host === known || host.endsWith(`.${known}`))) {
      return 'public-third-party';
    }
    return 'custom';
  } catch {
    return 'custom';
  }
}

export function isLocalOrigin(): boolean {
  if (typeof window === 'undefined') return false;
  const host = window.location.hostname.toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
}

export function getDefaultNetwork(): NetworkKey {
  return isLocalOrigin() ? 'anvil' : 'sepolia';
}

export function isLocalRpcUrl(rpcUrl: string): boolean {
  return classifyRpcPrivacy(rpcUrl) === 'local';
}

/**
 * Validate RPC / Relayer URLs (Audit B-15):
 * Requires https:// for public endpoints; permits http:// ONLY for localhost,
 * 127.0.0.1, ::1, or Tor .onion hidden services.
 */
export function validateTransportUrl(rawUrl: string, label: string): URL {
  const clean = rawUrl.trim();
  if (!clean.startsWith('http://') && !clean.startsWith('https://')) {
    throw new Error(`${label} must start with http:// or https://`);
  }
  let parsed: URL;
  try {
    parsed = new URL(clean);
  } catch {
    throw new Error(`Invalid ${label} format`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${label} must use http:// or https://`);
  }
  if (parsed.protocol === 'http:') {
    const host = parsed.hostname.toLowerCase();
    const isLoopbackOrOnion =
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '[::1]' ||
      host.endsWith('.onion');
    if (!isLoopbackOrOnion) {
      throw new Error(
        `Public ${label} must use https:// (cleartext http:// is allowed only for localhost/127.0.0.1 or .onion).`,
      );
    }
  }
  return parsed;
}

export function isZeroAddress(addr: string | null | undefined): boolean {
  if (!addr) return true;
  return /^0x0{40}$/i.test(addr.trim());
}

export function isConfiguredPoolAddress(addr: string | null | undefined): addr is Address {
  return Boolean(addr && isAddress(addr) && !isZeroAddress(addr));
}

export interface UserNetworkOverride {
  rpcUrl?: string;
  verifierAddress?: Address | '';
  pools?: Partial<Record<DenominationKey, Address | ''>>;
  deployBlock?: string;
  relayerUrl?: string;
  enableExplorerLinks?: boolean;
}

export type DeploymentOverrides = Partial<Record<NetworkKey, UserNetworkOverride>>;

export const DEPLOYMENTS_STORAGE_KEY = 'zerocurve.deployments.v5';
const VALID_NETWORK_KEYS: readonly NetworkKey[] = ['anvil', 'sepolia', 'mainnet'] as const;
const VALID_DENOM_KEYS: readonly DenominationKey[] = ['0.01', '0.1', '1', '10', '100'] as const;
const STRICT_ETH_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const STRICT_NON_NEG_INT_RE = /^\d{1,15}$/;

export function isPublicNetworkChainId(chainId: number): boolean {
  return chainId === 11155111 || chainId === 1;
}

/**
 * Detect shared-origin path-style IPFS/IPNS gateways (`/ipfs/<cid>` or `/ipns/<name>`)
 * where untrusted sites share the same localStorage origin (Audit OPUS-04).
 */
export function isPathStyleIpfsGateway(pathname?: string): boolean {
  const path = pathname ?? (typeof window !== 'undefined' ? window.location.pathname : '');
  return /^\/ip[fn]s\//i.test(path);
}

function sanitizeStrictAddress(raw: unknown): Address | '' | undefined {
  if (typeof raw !== 'string') return undefined;
  const clean = raw.trim();
  if (clean === '') return '';
  if (!STRICT_ETH_ADDRESS_RE.test(clean) || !isAddress(clean)) return undefined;
  return clean as Address;
}

function sanitizeStrictTransportUrl(raw: unknown, allowEmpty: boolean): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const clean = raw.trim();
  if (clean === '') return allowEmpty ? '' : undefined;
  try {
    validateTransportUrl(clean, 'Endpoint URL');
    return clean;
  } catch {
    return undefined;
  }
}

function sanitizeNetworkOverride(raw: unknown): UserNetworkOverride | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  const out: UserNetworkOverride = {};

  if (rec.rpcUrl !== undefined) {
    const validRpc = sanitizeStrictTransportUrl(rec.rpcUrl, false);
    if (validRpc !== undefined) out.rpcUrl = validRpc;
  }

  if (rec.relayerUrl !== undefined) {
    const validRelayer = sanitizeStrictTransportUrl(rec.relayerUrl, true);
    if (validRelayer !== undefined) out.relayerUrl = validRelayer;
  }

  if (typeof rec.enableExplorerLinks === 'boolean') {
    out.enableExplorerLinks = rec.enableExplorerLinks;
  }

  if (typeof rec.deployBlock === 'string') {
    const cleanBlock = rec.deployBlock.trim();
    if (STRICT_NON_NEG_INT_RE.test(cleanBlock)) {
      const asNum = Number(cleanBlock);
      if (Number.isFinite(asNum) && Number.isSafeInteger(asNum) && asNum >= 0) {
        out.deployBlock = cleanBlock;
      }
    }
  } else if (
    typeof rec.deployBlock === 'number' &&
    Number.isFinite(rec.deployBlock) &&
    Number.isSafeInteger(rec.deployBlock) &&
    rec.deployBlock >= 0
  ) {
    out.deployBlock = String(rec.deployBlock);
  }

  if (rec.verifierAddress !== undefined) {
    const validVerifier = sanitizeStrictAddress(rec.verifierAddress);
    if (validVerifier !== undefined) out.verifierAddress = validVerifier;
  }

  if (rec.pools && typeof rec.pools === 'object' && !Array.isArray(rec.pools)) {
    const rawPools = rec.pools as Record<string, unknown>;
    const cleanPools: Partial<Record<DenominationKey, Address | ''>> = {};
    let hasPool = false;
    for (const denom of VALID_DENOM_KEYS) {
      if (Object.prototype.hasOwnProperty.call(rawPools, denom)) {
        const validPool = sanitizeStrictAddress(rawPools[denom]);
        if (validPool !== undefined) {
          cleanPools[denom] = validPool;
          hasPool = true;
        }
      }
    }
    if (hasPool) {
      out.pools = cleanPools;
    }
  }

  return Object.keys(out).length > 0 ? out : null;
}

/**
 * OPUS2-02 / G4-02: Never load or persist pool/verifier/deployBlock overrides in localStorage
 * on public networks (Sepolia / Mainnet). Custom contract edits on public networks live strictly
 * in React memory for the current tab session only.
 */
function stripPublicNetworkContracts(
  net: NetworkKey,
  ov: UserNetworkOverride,
): UserNetworkOverride | null {
  if (!isPublicNetworkChainId(DEFAULT_DEPLOYMENTS[net].chainId)) return ov;
  const { verifierAddress: _v, pools: _p, deployBlock: _b, ...safe } = ov;
  return Object.keys(safe).length > 0 ? safe : null;
}

export function loadDeploymentOverrides(): DeploymentOverrides {
  try {
    const raw = window.localStorage.getItem(DEPLOYMENTS_STORAGE_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const rec = parsed as Record<string, unknown>;
    const sanitized: DeploymentOverrides = {};
    for (const net of VALID_NETWORK_KEYS) {
      if (Object.prototype.hasOwnProperty.call(rec, net)) {
        const clean = sanitizeNetworkOverride(rec[net]);
        const safe = clean ? stripPublicNetworkContracts(net, clean) : null;
        if (safe) sanitized[net] = safe;
      }
    }
    return sanitized;
  } catch {
    return {};
  }
}

export function saveDeploymentOverrides(overrides: DeploymentOverrides): void {
  try {
    const sanitized: DeploymentOverrides = {};
    for (const net of VALID_NETWORK_KEYS) {
      if (overrides[net]) {
        const clean = sanitizeNetworkOverride(overrides[net]);
        const safe = clean ? stripPublicNetworkContracts(net, clean) : null;
        if (safe) sanitized[net] = safe;
      }
    }
    window.localStorage.setItem(DEPLOYMENTS_STORAGE_KEY, JSON.stringify(sanitized));
  } catch {
    // Ignore storage quota or private browsing errors
  }
}

export function resolveDeployment(
  network: NetworkKey,
  overrides: DeploymentOverrides,
): NetworkDeployment {
  const base = DEFAULT_DEPLOYMENTS[network];
  const ov = sanitizeNetworkOverride(overrides[network]);
  if (!ov) return base;

  let deployBlock = base.deployBlock;
  if (ov.deployBlock !== undefined && STRICT_NON_NEG_INT_RE.test(ov.deployBlock)) {
    deployBlock = BigInt(ov.deployBlock);
  }

  return {
    ...base,
    defaultRpcUrl: ov.rpcUrl ? ov.rpcUrl : base.defaultRpcUrl,
    verifierAddress: ov.verifierAddress !== undefined ? ov.verifierAddress : base.verifierAddress,
    pools: {
      '0.01': ov.pools?.['0.01'] !== undefined ? ov.pools['0.01'] : base.pools['0.01'],
      '0.1': ov.pools?.['0.1'] !== undefined ? ov.pools['0.1'] : base.pools['0.1'],
      '1': ov.pools?.['1'] !== undefined ? ov.pools['1'] : base.pools['1'],
      '10': ov.pools?.['10'] !== undefined ? ov.pools['10'] : base.pools['10'],
      '100': ov.pools?.['100'] !== undefined ? ov.pools['100'] : base.pools['100'],
    },
    deployBlock,
    relayerUrl: ov.relayerUrl !== undefined ? ov.relayerUrl : base.relayerUrl,
    enableExplorerLinks:
      ov.enableExplorerLinks !== undefined ? ov.enableExplorerLinks : base.enableExplorerLinks,
  };
}

export function hasActiveCustomContracts(
  network: NetworkKey,
  deployment: NetworkDeployment,
): boolean {
  const base = DEFAULT_DEPLOYMENTS[network];
  if (deployment.verifierAddress.toLowerCase() !== base.verifierAddress.toLowerCase()) {
    return true;
  }
  if (deployment.deployBlock !== base.deployBlock) {
    return true;
  }
  for (const denom of VALID_DENOM_KEYS) {
    if (deployment.pools[denom].toLowerCase() !== base.pools[denom].toLowerCase()) {
      return true;
    }
  }
  return false;
}

export function hasActiveCustomRpc(
  network: NetworkKey,
  deployment: NetworkDeployment,
): boolean {
  const base = DEFAULT_DEPLOYMENTS[network];
  return deployment.defaultRpcUrl.trim() !== base.defaultRpcUrl.trim();
}

export function hasActiveCustomRelayer(
  network: NetworkKey,
  deployment: NetworkDeployment,
): boolean {
  const base = DEFAULT_DEPLOYMENTS[network];
  return deployment.relayerUrl.trim() !== base.relayerUrl.trim();
}

export function networkFromChainId(chainId: number): NetworkKey | null {
  if (chainId === 31337) return 'anvil';
  if (chainId === 11155111) return 'sepolia';
  if (chainId === 1) return 'mainnet';
  return null;
}

/**
 * Return `preferred` if that denomination is deployed on `deployment`,
 * otherwise fall back to the first deployed denomination (e.g. `0.01` on Mainnet).
 */
export function pickDeployedDenomination(
  deployment: NetworkDeployment,
  preferred: DenominationKey,
): DenominationKey {
  if (isConfiguredPoolAddress(deployment.pools[preferred])) {
    return preferred;
  }
  const firstDeployed = VALID_DENOM_KEYS.find((k) =>
    isConfiguredPoolAddress(deployment.pools[k]),
  );
  return firstDeployed ?? preferred;
}

export function getSourcifyContractUrl(chainId: number, address: Address): string | null {
  if (!isPublicNetworkChainId(chainId)) return null;
  return `https://repo.sourcify.dev/${chainId}/${address}`;
}
