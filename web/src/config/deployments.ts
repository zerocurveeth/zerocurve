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
      '100': '',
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
    verifierAddress: '0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b',
    pools: {
      '0.01': '0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a',
      '0.1': '0xB9390846713517c6AEc49F22F744470E02178412',
      '1': '0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E',
      '10': '0xE25B21BA34BeFEd23Df965C80D291a861F9d3577',
      // Sourcify exact_match (matchId 61093942), deployed at Sepolia block 12288954
      '100': '0x83943C91feD7c404227A4Af17451F9Cb22d93041',
    },
    deployBlock: 12285790n,
    relayerUrl: '',
    enableExplorerLinks: false,
  },
  mainnet: {
    key: 'mainnet',
    chainId: 1,
    name: 'Ethereum Mainnet',
    shortName: 'Mainnet',
    defaultRpcUrl: 'https://ethereum-rpc.publicnode.com',
    explorerUrl: 'https://etherscan.io',
    isTestnet: false,
    alphaLocked: true,
    defaultSecurityProfile: 'alpha_default',
    verifierAddress: '',
    pools: {
      '0.01': '',
      '0.1': '',
      '1': '',
      '10': '',
      '100': '',
    },
    deployBlock: 0n,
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

const STORAGE_KEY = 'zerocurve.deployments.v3';

export function loadDeploymentOverrides(): DeploymentOverrides {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as DeploymentOverrides;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

export function saveDeploymentOverrides(overrides: DeploymentOverrides): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(overrides));
  } catch {
    // Ignore storage quota or private browsing errors
  }
}

export function resolveDeployment(
  network: NetworkKey,
  overrides: DeploymentOverrides,
): NetworkDeployment {
  const base = DEFAULT_DEPLOYMENTS[network];
  const ov = overrides[network];
  if (!ov) return base;

  let deployBlock = base.deployBlock;
  if (ov.deployBlock !== undefined && /^\d+$/.test(ov.deployBlock.trim())) {
    deployBlock = BigInt(ov.deployBlock.trim());
  }

  return {
    ...base,
    defaultRpcUrl: ov.rpcUrl?.trim() ? ov.rpcUrl.trim() : base.defaultRpcUrl,
    verifierAddress:
      ov.verifierAddress !== undefined ? ov.verifierAddress : base.verifierAddress,
    pools: {
      '0.01': ov.pools?.['0.01'] !== undefined ? ov.pools['0.01'] : base.pools['0.01'],
      '0.1': ov.pools?.['0.1'] !== undefined ? ov.pools['0.1'] : base.pools['0.1'],
      '1': ov.pools?.['1'] !== undefined ? ov.pools['1'] : base.pools['1'],
      '10': ov.pools?.['10'] !== undefined ? ov.pools['10'] : base.pools['10'],
      '100': ov.pools?.['100'] !== undefined ? ov.pools['100'] : base.pools['100'],
    },
    deployBlock,
    relayerUrl: ov.relayerUrl?.trim() ?? base.relayerUrl,
    enableExplorerLinks:
      ov.enableExplorerLinks !== undefined ? ov.enableExplorerLinks : base.enableExplorerLinks,
  };
}

export function networkFromChainId(chainId: number): NetworkKey | null {
  if (chainId === 31337) return 'anvil';
  if (chainId === 11155111) return 'sepolia';
  if (chainId === 1) return 'mainnet';
  return null;
}
