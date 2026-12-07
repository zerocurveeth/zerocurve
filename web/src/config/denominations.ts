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
    label: 'v0.2 Default · 5/7/33/20 (~11.18M gas)',
    shortLabel: 'v0.2 Default (ρ=1/32)',
    wasmSecurityBitsArg: 100,
    conjecturedBits: 173,
    johnsonQueryBits: 102.5,
    bciks20ProvenBits: 101.87,
    logBlowup: 5,
    friRounds: 7,
    friQueries: 33,
    friPowBits: 20,
    domainShift: 3,
    approxGas: '~11.18M gas',
    approxVerifierGas: '~9.02M gas',
    approxProofKb: '121.2 KB',
    exactProofBytes: 124_124,
    description:
      'Deploy.s.sol default over Ext6: ρ=1/32 (logBlowup=5), 7 rounds, 33 FRI queries + 20-bit PoW · 101.87b proven BCIKS20 / 102.5b Johnson / 173.5b conj. · fits under 128 KiB L1 P2P txpool cap.',
  },
  alpha_rate8: {
    id: 'alpha_rate8',
    label: 'v0.2 Rate-8 · 3/8/54/20 (~16.81M gas)',
    shortLabel: 'v0.2 Rate-8 (ρ=1/8)',
    wasmSecurityBitsArg: 95,
    conjecturedBits: 173,
    johnsonQueryBits: 101,
    bciks20ProvenBits: 100.53,
    logBlowup: 3,
    friRounds: 8,
    friQueries: 54,
    friPowBits: 20,
    domainShift: 3,
    approxGas: '~16.81M gas',
    approxVerifierGas: '~13.62M gas',
    approxProofKb: '181.1 KB',
    exactProofBytes: 185_428,
    description:
      'Rate 1/8 over Ext6 (logBlowup=3), 8 rounds, 54 FRI queries + 20-bit PoW · 100.53b proven BCIKS20 / 101b Johnson / 173.5b conj.',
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
