import type { Address } from 'viem';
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
 * Deterministic Foundry Anvil default addresses when deploying `Deploy.s.sol:Deploy --sig "deployStandardSuite()"`
 * from Anvil account #0 (`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`) at nonces 0..3:
 *   nonce 0 -> StarkVerifier : 0x5FbDB2315678afecb367f032d93F642f64180aa3
 *   nonce 1 -> Pool 0.1 ETH  : 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512
 *   nonce 2 -> Pool 1 ETH    : 0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0
 *   nonce 3 -> Pool 10 ETH   : 0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9
 * All addresses can be overridden live in the Settings drawer.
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
      '0.1': '0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512',
      '1': '0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0',
      '10': '0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9',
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
    verifierAddress: '',
    pools: {
      '0.1': '',
      '1': '',
      '10': '',
    },
    deployBlock: 0n,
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
      '0.1': '',
      '1': '',
      '10': '',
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

export interface UserNetworkOverride {
  rpcUrl?: string;
  verifierAddress?: Address | '';
  pools?: Partial<Record<DenominationKey, Address | ''>>;
  deployBlock?: string;
  relayerUrl?: string;
  enableExplorerLinks?: boolean;
}

export type DeploymentOverrides = Partial<Record<NetworkKey, UserNetworkOverride>>;

const STORAGE_KEY = 'zerocurve.deployments.v1';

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
      '0.1': ov.pools?.['0.1'] !== undefined ? ov.pools['0.1'] : base.pools['0.1'],
      '1': ov.pools?.['1'] !== undefined ? ov.pools['1'] : base.pools['1'],
      '10': ov.pools?.['10'] !== undefined ? ov.pools['10'] : base.pools['10'],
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
