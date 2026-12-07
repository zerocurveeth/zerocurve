import { parseEther } from 'viem';

export type DenominationKey = '0.01' | '0.1' | '1' | '10' | '100';

export interface DenominationConfig {
  key: DenominationKey;
  label: string;
  shortLabel: string;
  wei: bigint;
  ethString: string;
}

export const DENOMINATIONS: readonly DenominationConfig[] = [
  {
    key: '0.01',
    label: '0.01 ETH',
    shortLabel: '0.01',
    wei: parseEther('0.01'),
    ethString: '0.01',
  },
  {
    key: '0.1',
    label: '0.1 ETH',
    shortLabel: '0.1',
    wei: parseEther('0.1'),
    ethString: '0.1',
  },
  {
    key: '1',
    label: '1 ETH',
    shortLabel: '1',
    wei: parseEther('1'),
    ethString: '1',
  },
  {
    key: '10',
    label: '10 ETH',
    shortLabel: '10',
    wei: parseEther('10'),
    ethString: '10',
  },
  {
    key: '100',
    label: '100 ETH',
    shortLabel: '100',
    wei: parseEther('100'),
    ethString: '100',
  },
] as const;

export const DENOMINATION_MAP: Record<DenominationKey, DenominationConfig> = {
  '0.01': DENOMINATIONS[0],
  '0.1': DENOMINATIONS[1],
  '1': DENOMINATIONS[2],
  '10': DENOMINATIONS[3],
  '100': DENOMINATIONS[4],
};

export type SecurityProfileId = 'alpha_default' | 'alpha_rate8';

export interface SecurityProfile {
  id: SecurityProfileId;
  label: string;
  shortLabel: string;
  /** Numeric selector passed to `prover-wasm` (`100` -> alpha_default, `95` -> alpha_rate8) */
  wasmSecurityBitsArg: number;
  conjecturedBits: number;
  johnsonQueryBits: number;
  bciks20ProvenBits: number;
  logBlowup: number;
  friRounds: number;
  friQueries: number;
  friPowBits: number;
  domainShift: number;
  approxGas: string;
  approxVerifierGas: string;
  approxProofKb: string;
  exactProofBytes: number;
  description: string;
}

export const SECURITY_PROFILES: Record<SecurityProfileId, SecurityProfile> = {
  alpha_default: {
    id: 'alpha_default',
    label: 'Alpha Default · 5/7/34/20 (~7.87M gas)',
    shortLabel: 'Alpha Default (ρ=1/32)',
    wasmSecurityBitsArg: 100,
    conjecturedBits: 111,
    johnsonQueryBits: 105,
    bciks20ProvenBits: 69.47,
    logBlowup: 5,
    friRounds: 7,
    friQueries: 34,
    friPowBits: 20,
    domainShift: 3,
    approxGas: '~7.87M gas',
    approxVerifierGas: '~5.77M gas',
    approxProofKb: '117.9 KB',
    exactProofBytes: 120_756,
    description:
      'Deploy.s.sol default: ρ=1/32 (logBlowup=5), 7 rounds, 34 FRI queries + 20-bit PoW · 105b Johnson / 111.6b conj. · fits under 128 KiB L1 P2P txpool cap.',
  },
  alpha_rate8: {
    id: 'alpha_rate8',
    label: 'Alpha Rate-8 · 3/8/50/20 (~10.95M gas)',
    shortLabel: 'Alpha Rate-8 (ρ=1/8)',
    wasmSecurityBitsArg: 95,
    conjecturedBits: 111,
    johnsonQueryBits: 95,
    bciks20ProvenBits: 76.46,
    logBlowup: 3,
    friRounds: 8,
    friQueries: 50,
    friPowBits: 20,
    domainShift: 3,
    approxGas: '~10.95M gas',
    approxVerifierGas: '~8.18M gas',
    approxProofKb: '157.1 KB',
    exactProofBytes: 160_916,
    description:
      'Rate 1/8 (logBlowup=3), 8 rounds, 50 FRI queries + 20-bit PoW · 95b Johnson / 76.5b BCIKS20 / 111.6b conj.',
  },
};

/**
 * Standardized discrete relayer fee presets (in basis points) to prevent
 * unique fee-amount fingerprinting on-chain (Audit PRIV-WEB-02).
 */
export const STANDARD_RELAYER_FEE_BPS = [
  { label: '0.25%', bps: 25n },
  { label: '0.50%', bps: 50n },
  { label: '1.00%', bps: 100n },
] as const;
