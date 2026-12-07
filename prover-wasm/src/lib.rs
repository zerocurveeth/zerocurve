//! ZeroCurve Browser & Node WASM ZK-STARK Prover/Verifier (`prover-wasm` v0.2)
//!
//! Wraps the ZeroCurve v0.2 `stark-eth-pool-prover` (`../prover-zk`) for
//! zero-backend client-side curve-free KoalaBear/Ext6 ZK-STARK withdrawal proof
//! generation and local verification in the browser and Node.js relayer.
//!
//! Cryptographic primitives (ZeroCurve v0.2 lockstep parity with `StarkVerifier.sol`):
//! - Challenge field F_{p^6} = F_p[X]/(X^6 - X^3 + 1) over KoalaBear
//! - Full config transcript binding (R2-04) + pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (R2-03)
//! - Davies-Meyer feed-forward Merkle & nullifier compression: `(P(L || R) + L + R)[0..8]`
//! - Domain-separated 2-permutation Poseidon2 commitment sponge with `IV_COMMIT`
//! - 27-column AIR with 3-layer perfect ZK blinding (288 trace rows + 5 overlapping
//!   quotient chunks + full-degree FRI/DEEP masking polynomial `M(X)`)
//! - Hardened v0.2 profiles:
//!   - `alpha_default` / `v0_2_default` (`security_bits = 100 | 102 | 105`): rate 1/32 (`5/7/33/20`), 124,124 B, 101.87b proven BCIKS20 / 173.55b conj (strictly under Ethereum 128 KiB DevP2P cap)
//!   - `alpha_rate8` (`security_bits = 95 | 115`): rate 1/8 (`3/8/54/20`), 185,428 B, 100.53b proven BCIKS20 / 173.55b conj (local/L2 profile)

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;
use stark_eth_pool_prover::air::WithdrawWitness;
use stark_eth_pool_prover::field::{F, MODULUS};
use stark_eth_pool_prover::poseidon2::{
    build_incremental_tree_path, commit_note, hash_nullifier, merkle_zeros, pack_digest,
    unpack_digest, zero_leaf, MERKLE_DEPTH,
};
use stark_eth_pool_prover::prover::{
    prove_withdraw as zk_prove_withdraw, verify_proof_bytes as zk_verify_proof_bytes, ProverConfig,
    PublicInputs,
};
use wasm_bindgen::prelude::*;

const NOTE_PREFIX: &str = "zerocurve-eth-";
const MAX_LEAVES: usize = 1usize << MERKLE_DEPTH;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
export interface GeneratedNote {
  note: string;
  secretHex: string;
  nullifierHex: string;
  commitmentHex: string;
}

export interface ParsedNote {
  denomination: string;
  secretHex: string;
  nullifierHex: string;
  commitmentHex: string;
}

export interface WithdrawProofResult {
  proofHex: string;
  rootHex: string;
  nullifierHashHex: string;
  proofBytes: number;
  proveMs: number;
  securityBits: number;
  johnsonSecurityBits: number;
  bciks20SecurityBits: number;
  profile: string;
}
"#;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedNote {
    pub note: String,
    pub secret_hex: String,
    pub nullifier_hex: String,
    pub commitment_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedNote {
    pub denomination: String,
    pub secret_hex: String,
    pub nullifier_hex: String,
    pub commitment_hex: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawProofResult {
    pub proof_hex: String,
    pub root_hex: String,
    pub nullifier_hash_hex: String,
    pub proof_bytes: u32,
    pub prove_ms: f64,
    pub security_bits: u32,
    pub johnson_security_bits: f64,
    pub bciks20_security_bits: f64,
    pub profile: String,
}

/// Automatically install `console_error_panic_hook` when the WASM module initializes.
#[wasm_bindgen(start)]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}

// ---------------------------------------------------------------------------
// Internal helpers (pure Rust, unit-testable on native targets as well as WASM)
// ---------------------------------------------------------------------------

fn to_js_err(msg: impl Into<String>) -> JsValue {
    JsValue::from_str(&msg.into())
}

fn format_bytes32_hex(bytes: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn format_field8_hex(limbs: [F; 8]) -> String {
    format_bytes32_hex(&pack_digest(limbs))
}

fn strip_hex_prefix(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
}

fn parse_address(s: &str, label: &str) -> Result<[u8; 20], String> {
    let clean = strip_hex_prefix(s);
    if clean.len() != 40 {
        return Err(format!(
            "invalid {label}: expected 20-byte (40 hex chars) address, got {} hex chars",
            clean.len()
        ));
    }
    let raw = hex::decode(clean).map_err(|e| format!("invalid {label} hex: {e}"))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_field8_hex(s: &str, label: &str) -> Result<[F; 8], String> {
    let clean = strip_hex_prefix(s);
    if clean.len() != 64 {
        return Err(format!(
            "invalid {label}: expected 32-byte (64 hex chars) KoalaBear digest, got {} hex chars",
            clean.len()
        ));
    }
    let raw = hex::decode(clean).map_err(|e| format!("invalid {label} hex: {e}"))?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw);
    unpack_digest(&bytes).ok_or_else(|| {
        format!(
            "invalid {label}: non-canonical KoalaBear limb (each big-endian u32 limb must be < {MODULUS})"
        )
    })
}

fn parse_fee_wei(fee_wei: &str) -> Result<u128, String> {
    let trimmed = fee_wei.trim();
    if trimmed.is_empty() {
        return Err("invalid fee_wei: empty string".to_string());
    }
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex_str.is_empty() {
            return Err("invalid fee_wei: empty hex value".to_string());
        }
        u128::from_str_radix(hex_str, 16)
            .map_err(|e| format!("invalid hex fee_wei '{trimmed}': {e}"))
    } else {
        trimmed
            .parse::<u128>()
            .map_err(|e| format!("invalid decimal fee_wei '{trimmed}': {e}"))
    }
}

/// Resolve numeric profile selector:
/// - `100` | `102` | `105` -> `alpha_default` (`5/7/33/20` over Ext6;
///   101.87b proven BCIKS20 / 102.50b Johnson / 173.55b conj; `Deploy.s.sol` default, 124,124 B)
/// - `95` | `115` -> `alpha_rate8` (`3/8/54/20` over Ext6;
///   100.53b proven BCIKS20 / 101.00b Johnson / 173.55b conj; 185,428 B)
fn config_for_security_bits(security_bits: u32) -> Result<(&'static str, ProverConfig), String> {
    match security_bits {
        100 | 102 | 105 => Ok(("alpha_default", ProverConfig::v0_2_default())),
        95 | 115 => Ok(("alpha_rate8", ProverConfig::alpha_rate8())),
        other => Err(format!(
            "unsupported security_bits {other}: expected 100/102/105 (alpha_default 5/7/33/20) or 95/115 (alpha_rate8 3/8/54/20)"
        )),
    }
}

/// Resolve named profile selector (`alpha_default` / `v0_2_default` / `alpha_rate8`).
fn config_for_profile(profile: &str) -> Result<(&'static str, ProverConfig), String> {
    match profile.trim().to_ascii_lowercase().as_str() {
        "alpha_default" | "alpha-default" | "v0_2_default" | "v0.2" | "mainnet" | "rate32"
        | "rate16" | "default" | "100" | "100bit" | "102" | "105" | "105bit" => {
            Ok(("alpha_default", ProverConfig::v0_2_default()))
        }
        "alpha_rate8" | "alpha-rate8" | "rate8" | "95" | "115" | "115bit" => {
            Ok(("alpha_rate8", ProverConfig::alpha_rate8()))
        }
        other => Err(format!(
            "unsupported profile '{other}': expected 'alpha_default' (5/7/33/20) or 'alpha_rate8' (3/8/54/20)"
        )),
    }
}

/// Draw a cryptographically secure seed from the platform CSPRNG
/// (`crypto.getRandomValues` in the browser via `getrandom` `wasm_js` backend).
fn csprng_seeded() -> Result<StdRng, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("CSPRNG failure: {e}"))?;
    Ok(StdRng::from_seed(seed))
}

/// Draw 8 uniform canonical KoalaBear limbs (`0 <= limb < 2_130_706_433`) directly
/// from `getrandom::fill` via unbiased rejection sampling.
fn csprng_field8() -> Result<[F; 8], String> {
    let mut out = [F::ZERO; 8];
    let mut buf = [0u8; 4];
    for limb in &mut out {
        loop {
            getrandom::fill(&mut buf).map_err(|e| format!("CSPRNG failure: {e}"))?;
            let v = u32::from_be_bytes(buf) & 0x7fff_ffff;
            if v < MODULUS {
                *limb = F::from_canonical(v);
                break;
            }
        }
    }
    Ok(out)
}

fn generate_note_from_limbs(
    denomination_label: &str,
    secret: [F; 8],
    nullifier: [F; 8],
) -> Result<GeneratedNote, String> {
    let denom = denomination_label.trim();
    if denom.is_empty() {
        return Err("denomination_label must not be empty".to_string());
    }
    if denom.chars().any(char::is_whitespace) {
        return Err("denomination_label must not contain whitespace".to_string());
    }

    // Domain-separated 2-permutation Poseidon2 sponge commitment (Audit C-01 + C-04)
    let commitment = commit_note(secret, nullifier);
    if commitment == [F::ZERO; 8] || commitment == zero_leaf() {
        return Err("degenerate note commitment rejected by pool rules".to_string());
    }

    let secret_hex = format_field8_hex(secret);
    let nullifier_hex = format_field8_hex(nullifier);
    let commitment_hex = format_field8_hex(commitment);
    let note = format!("{NOTE_PREFIX}{denom}-{secret_hex}-{nullifier_hex}");

    Ok(GeneratedNote {
        note,
        secret_hex,
        nullifier_hex,
        commitment_hex,
    })
}

fn parse_note_limbs(note: &str) -> Result<(String, [F; 8], [F; 8], [F; 8]), String> {
    let trimmed = note.trim();
    let rest = trimmed
        .strip_prefix(NOTE_PREFIX)
        .ok_or_else(|| format!("invalid note: must start with '{NOTE_PREFIX}'"))?;

    let (before_nul, nul_part) = rest.rsplit_once('-').ok_or_else(|| {
        "invalid note: expected 'zerocurve-eth-<denomination>-<secretHex>-<nullifierHex>'"
            .to_string()
    })?;
    let (denom, sec_part) = before_nul.rsplit_once('-').ok_or_else(|| {
        "invalid note: expected 'zerocurve-eth-<denomination>-<secretHex>-<nullifierHex>'"
            .to_string()
    })?;

    if denom.is_empty() || denom.chars().any(char::is_whitespace) {
        return Err("invalid note: denomination must be non-empty without whitespace".to_string());
    }

    let secret = parse_field8_hex(sec_part, "note secret")?;
    let nullifier = parse_field8_hex(nul_part, "note nullifier")?;
    let commitment = commit_note(secret, nullifier);

    Ok((denom.to_string(), secret, nullifier, commitment))
}

pub fn parse_note_inner(note: &str) -> Result<ParsedNote, String> {
    let (denomination, secret, nullifier, commitment) = parse_note_limbs(note)?;
    Ok(ParsedNote {
        denomination,
        secret_hex: format_field8_hex(secret),
        nullifier_hex: format_field8_hex(nullifier),
        commitment_hex: format_field8_hex(commitment),
    })
}

pub fn compute_nullifier_hash_inner(
    nullifier_hex: &str,
    chain_id: u64,
    pool_address: &str,
) -> Result<String, String> {
    let nullifier = parse_field8_hex(nullifier_hex, "nullifier_hex")?;
    let pool_addr = parse_address(pool_address, "pool_address")?;
    let nul_hash = hash_nullifier(nullifier, chain_id, pool_addr);
    Ok(format_field8_hex(nul_hash))
}

pub fn build_merkle_root_inner(commitments_hex: &[String]) -> Result<String, String> {
    if commitments_hex.len() > MAX_LEAVES {
        return Err(format!(
            "Merkle tree capacity exceeded: got {} leaves, max is {}",
            commitments_hex.len(),
            MAX_LEAVES
        ));
    }
    if commitments_hex.is_empty() {
        let zeros = merkle_zeros(MERKLE_DEPTH);
        return Ok(format_field8_hex(zeros[MERKLE_DEPTH]));
    }

    let mut leaves = Vec::with_capacity(commitments_hex.len());
    for (i, c) in commitments_hex.iter().enumerate() {
        leaves.push(parse_field8_hex(c, &format!("commitments_hex[{i}]"))?);
    }

    let (root, _siblings) = build_incremental_tree_path(&leaves, 0, MERKLE_DEPTH);
    Ok(format_field8_hex(root))
}

#[allow(clippy::too_many_arguments)]
fn prove_withdraw_with_config(
    note: &str,
    commitments_hex: &[String],
    leaf_index: u32,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    profile_name: &'static str,
    cfg: &ProverConfig,
    rng: &mut impl Rng,
) -> Result<WithdrawProofResult, String> {
    let (_denom, secret, nullifier, commitment) = parse_note_limbs(note)?;

    if commitments_hex.is_empty() {
        return Err("commitments_hex must not be empty".to_string());
    }
    if commitments_hex.len() > MAX_LEAVES {
        return Err(format!(
            "Merkle tree capacity exceeded: got {} leaves, max is {}",
            commitments_hex.len(),
            MAX_LEAVES
        ));
    }
    let idx = leaf_index as usize;
    if idx >= commitments_hex.len() {
        return Err(format!(
            "leaf_index {leaf_index} out of bounds for {} commitments",
            commitments_hex.len()
        ));
    }

    let mut leaves = Vec::with_capacity(commitments_hex.len());
    for (i, c) in commitments_hex.iter().enumerate() {
        leaves.push(parse_field8_hex(c, &format!("commitments_hex[{i}]"))?);
    }

    if leaves[idx] != commitment {
        return Err(format!(
            "note commitment {} does not match commitments_hex[{leaf_index}] {}",
            format_field8_hex(commitment),
            format_field8_hex(leaves[idx])
        ));
    }

    let recipient_addr = parse_address(recipient, "recipient")?;
    let relayer_addr = parse_address(relayer, "relayer")?;
    let pool_addr = parse_address(pool_address, "pool_address")?;
    let fee = parse_fee_wei(fee_wei)?;

    let (_root_f, siblings) = build_incremental_tree_path(&leaves, idx, MERKLE_DEPTH);
    let witness = WithdrawWitness {
        secret,
        nullifier,
        leaf_index,
        merkle_siblings: siblings,
    };

    let t0 = now_ms();
    let out = zk_prove_withdraw(
        cfg,
        &witness,
        recipient_addr,
        relayer_addr,
        fee,
        chain_id,
        pool_addr,
        rng,
    )
    .map_err(|e| format!("prover error: {e}"))?;
    let prove_ms = (now_ms() - t0).max(0.0);

    let proof_bytes = u32::try_from(out.proof_bytes.len())
        .map_err(|_| "proof size overflowed u32".to_string())?;

    let johnson = (cfg.johnson_query_security_bits_f64() * 100.0).round() / 100.0;
    let bciks20 = (cfg.bciks20_proven_security_bits_f64() * 100.0).round() / 100.0;

    Ok(WithdrawProofResult {
        proof_hex: format!("0x{}", hex::encode(&out.proof_bytes)),
        root_hex: format_bytes32_hex(&out.public_inputs.root),
        nullifier_hash_hex: format_bytes32_hex(&out.public_inputs.nullifier_hash),
        proof_bytes,
        prove_ms,
        security_bits: cfg.conjectured_security_bits() as u32,
        johnson_security_bits: johnson,
        bciks20_security_bits: bciks20,
        profile: profile_name.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn prove_withdraw_with_rng(
    note: &str,
    commitments_hex: &[String],
    leaf_index: u32,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    security_bits: u32,
    rng: &mut impl Rng,
) -> Result<WithdrawProofResult, String> {
    let (profile_name, cfg) = config_for_security_bits(security_bits)?;
    prove_withdraw_with_config(
        note,
        commitments_hex,
        leaf_index,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        profile_name,
        &cfg,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prove_withdraw_profile_with_rng(
    note: &str,
    commitments_hex: &[String],
    leaf_index: u32,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    profile: &str,
    rng: &mut impl Rng,
) -> Result<WithdrawProofResult, String> {
    let (profile_name, cfg) = config_for_profile(profile)?;
    prove_withdraw_with_config(
        note,
        commitments_hex,
        leaf_index,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        profile_name,
        &cfg,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_raw_bytes_with_config(
    proof_bytes: &[u8],
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    cfg: &ProverConfig,
) -> Result<bool, String> {
    let root = pack_digest(parse_field8_hex(root_hex, "root_hex")?);
    let nullifier_hash = pack_digest(parse_field8_hex(nullifier_hash_hex, "nullifier_hash_hex")?);
    let recipient_addr = parse_address(recipient, "recipient")?;
    let relayer_addr = parse_address(relayer, "relayer")?;
    let pool_addr = parse_address(pool_address, "pool_address")?;
    let fee = parse_fee_wei(fee_wei)?;

    let pub_in = PublicInputs {
        root,
        nullifier_hash,
        recipient: recipient_addr,
        relayer: relayer_addr,
        fee,
        chain_id,
        pool_address: pool_addr,
    };

    Ok(zk_verify_proof_bytes(cfg, proof_bytes, &pub_in).is_ok())
}

#[allow(clippy::too_many_arguments)]
fn verify_proof_with_config(
    proof_hex: &str,
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    cfg: &ProverConfig,
) -> Result<bool, String> {
    let proof_bytes = hex::decode(strip_hex_prefix(proof_hex))
        .map_err(|e| format!("invalid proof_hex: {e}"))?;
    verify_raw_bytes_with_config(
        &proof_bytes,
        root_hex,
        nullifier_hash_hex,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        cfg,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_proof_bytes_inner(
    proof_bytes: &[u8],
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
) -> Result<bool, String> {
    let cfg = ProverConfig::v0_2_default();
    verify_raw_bytes_with_config(
        proof_bytes,
        root_hex,
        nullifier_hash_hex,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        &cfg,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_proof_inner(
    proof_hex: &str,
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    security_bits: u32,
) -> Result<bool, String> {
    let (_name, cfg) = config_for_security_bits(security_bits)?;
    verify_proof_with_config(
        proof_hex,
        root_hex,
        nullifier_hash_hex,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        &cfg,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_proof_profile_inner(
    proof_hex: &str,
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    profile: &str,
) -> Result<bool, String> {
    let (_name, cfg) = config_for_profile(profile)?;
    verify_proof_with_config(
        proof_hex,
        root_hex,
        nullifier_hash_hex,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        &cfg,
    )
}

#[cfg(target_arch = "wasm32")]
fn now_ms() -> f64 {
    js_sys::Date::now()
}

#[cfg(not(target_arch = "wasm32"))]
fn now_ms() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// Exported WASM / JS / TS bindings
// ---------------------------------------------------------------------------

/// Generate a fresh private ZeroCurve deposit note using browser CSPRNG (`crypto.getRandomValues`).
///
/// Uses the Wave 2A domain-separated 2-permutation Poseidon2 sponge (`IV_COMMIT`).
/// Format: `zerocurve-eth-<denomination>-0x<secretHex>-0x<nullifierHex>`
/// Returns `{ note, secretHex, nullifierHex, commitmentHex }`.
#[wasm_bindgen(unchecked_return_type = "GeneratedNote")]
pub fn generate_note(denomination_label: &str) -> Result<JsValue, JsValue> {
    console_error_panic_hook::set_once();
    loop {
        let secret = csprng_field8().map_err(to_js_err)?;
        let nullifier = csprng_field8().map_err(to_js_err)?;
        let commitment = commit_note(secret, nullifier);
        if commitment == [F::ZERO; 8] || commitment == zero_leaf() {
            continue;
        }
        let generated =
            generate_note_from_limbs(denomination_label, secret, nullifier).map_err(to_js_err)?;
        return serde_wasm_bindgen::to_value(&generated).map_err(|e| to_js_err(e.to_string()));
    }
}

/// Validate and parse a ZeroCurve note string, enforcing canonical KoalaBear limbs (`< 2130706433`).
///
/// Computes commitment via the Wave 2A domain-separated 2-permutation Poseidon2 sponge (`IV_COMMIT`).
/// Returns `{ denomination, secretHex, nullifierHex, commitmentHex }`.
#[wasm_bindgen(unchecked_return_type = "ParsedNote")]
pub fn parse_note(note: &str) -> Result<JsValue, JsValue> {
    console_error_panic_hook::set_once();
    let parsed = parse_note_inner(note).map_err(to_js_err)?;
    serde_wasm_bindgen::to_value(&parsed).map_err(|e| to_js_err(e.to_string()))
}

/// Compute the domain-separated Davies-Meyer Poseidon2-KoalaBear16 nullifier hash
/// bound to `(chain_id, pool_address)`.
#[wasm_bindgen]
pub fn compute_nullifier_hash(
    nullifier_hex: &str,
    chain_id: u64,
    pool_address: &str,
) -> Result<String, JsValue> {
    console_error_panic_hook::set_once();
    compute_nullifier_hash_inner(nullifier_hex, chain_id, pool_address).map_err(to_js_err)
}

/// Build the Depth-20 Davies-Meyer Poseidon2-KoalaBear16 incremental Merkle root
/// matching `IncrementalMerkleTree.sol` (including `ZERO_VALUE`).
#[wasm_bindgen]
pub fn build_merkle_root(commitments_hex: Vec<String>) -> Result<String, JsValue> {
    console_error_panic_hook::set_once();
    build_merkle_root_inner(&commitments_hex).map_err(to_js_err)
}

/// Generate a curve-free KoalaBear/Ext6 ZK-STARK withdrawal proof (27-col AIR, 3-layer ZK blinding).
///
/// Supports:
/// - `security_bits = 100 | 105`: `alpha_default` (`Deploy.s.sol` default: `5/7/34/20`, 120,756 B)
/// - `security_bits = 95 | 115`: `alpha_rate8` (`3/8/50/20`, 160,916 B)
///
/// Returns `{ proofHex, rootHex, nullifierHashHex, proofBytes, proveMs, securityBits, johnsonSecurityBits, bciks20SecurityBits, profile }`.
#[wasm_bindgen(unchecked_return_type = "WithdrawProofResult")]
#[allow(clippy::too_many_arguments)]
pub fn prove_withdraw(
    note: &str,
    commitments_hex: Vec<String>,
    leaf_index: u32,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    security_bits: u32,
) -> Result<JsValue, JsValue> {
    console_error_panic_hook::set_once();
    let mut rng = csprng_seeded().map_err(to_js_err)?;
    let res = prove_withdraw_with_rng(
        note,
        &commitments_hex,
        leaf_index,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        security_bits,
        &mut rng,
    )
    .map_err(to_js_err)?;
    serde_wasm_bindgen::to_value(&res).map_err(|e| to_js_err(e.to_string()))
}

/// Generate a withdrawal proof selecting the hardened Wave 2A profile by name
/// (`"alpha_default"` for `5/7/34/20` or `"alpha_rate8"` for `3/8/50/20`).
#[wasm_bindgen(unchecked_return_type = "WithdrawProofResult")]
#[allow(clippy::too_many_arguments)]
pub fn prove_withdraw_profile(
    note: &str,
    commitments_hex: Vec<String>,
    leaf_index: u32,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    profile: &str,
) -> Result<JsValue, JsValue> {
    console_error_panic_hook::set_once();
    let mut rng = csprng_seeded().map_err(to_js_err)?;
    let res = prove_withdraw_profile_with_rng(
        note,
        &commitments_hex,
        leaf_index,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        profile,
        &mut rng,
    )
    .map_err(to_js_err)?;
    serde_wasm_bindgen::to_value(&res).map_err(|e| to_js_err(e.to_string()))
}

/// Verify a serialized ZeroCurve ZK-STARK withdrawal proof locally against the 7 public inputs.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_proof(
    proof_hex: &str,
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    security_bits: u32,
) -> Result<bool, JsValue> {
    console_error_panic_hook::set_once();
    verify_proof_inner(
        proof_hex,
        root_hex,
        nullifier_hash_hex,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        security_bits,
    )
    .map_err(to_js_err)
}

/// Verify a raw `124,124 B` ZeroCurve v0.2 (`5/7/33/20`, Ext6) binary proof directly from
/// a `Uint8Array` against `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)`.
/// Designed for sub-2ms local pre-verification in the Node.js relayer before `eth_call` (R3-04).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_proof_bytes(
    proof_bytes: &[u8],
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
) -> Result<bool, JsValue> {
    console_error_panic_hook::set_once();
    verify_proof_bytes_inner(
        proof_bytes,
        root_hex,
        nullifier_hash_hex,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
    )
    .map_err(to_js_err)
}

/// Verify a serialized ZeroCurve ZK-STARK withdrawal proof by profile name
/// (`"alpha_default"` or `"alpha_rate8"`).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_proof_profile(
    proof_hex: &str,
    root_hex: &str,
    nullifier_hash_hex: &str,
    recipient: &str,
    relayer: &str,
    fee_wei: &str,
    chain_id: u64,
    pool_address: &str,
    profile: &str,
) -> Result<bool, JsValue> {
    console_error_panic_hook::set_once();
    verify_proof_profile_inner(
        proof_hex,
        root_hex,
        nullifier_hash_hex,
        recipient,
        relayer,
        fee_wei,
        chain_id,
        pool_address,
        profile,
    )
    .map_err(to_js_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use serde::Deserialize;
    use stark_eth_pool_prover::poseidon2::{compress, domain_tag};

    #[derive(Deserialize)]
    struct VectorJson {
        log_blowup: usize,
        fri_num_queries: usize,
        fri_pow_bits: usize,
        proof_size_bytes: u32,
        commitment: String,
        root: String,
        nullifier_hash: String,
        recipient: String,
        relayer: String,
        fee: String,
        chain_id: u64,
        pool_address: String,
        proof: String,
    }

    #[test]
    fn test_generate_and_parse_note_roundtrip_and_domain_separation() {
        let secret = csprng_field8().expect("csprng_field8");
        let nullifier = csprng_field8().expect("csprng_field8");
        let gen = generate_note_from_limbs("0.1", secret, nullifier).expect("generate note");

        assert!(gen.note.starts_with("zerocurve-eth-0.1-0x"));
        assert_eq!(gen.secret_hex.len(), 66);
        assert_eq!(gen.nullifier_hex.len(), 66);
        assert_eq!(gen.commitment_hex.len(), 66);

        // Audit C-01 + C-04: commitment MUST use 2-perm sponge (`commit_note`), NOT Merkle `compress`
        assert_eq!(gen.commitment_hex, format_field8_hex(commit_note(secret, nullifier)));
        assert_ne!(gen.commitment_hex, format_field8_hex(compress(secret, nullifier)));

        let parsed = parse_note_inner(&gen.note).expect("parse generated note");
        assert_eq!(parsed.denomination, "0.1");
        assert_eq!(parsed.secret_hex, gen.secret_hex);
        assert_eq!(parsed.nullifier_hex, gen.nullifier_hex);
        assert_eq!(parsed.commitment_hex, gen.commitment_hex);

        // Also accept notes without 0x prefixes inside the note string
        let no_0x = format!(
            "zerocurve-eth-1-{}-{}",
            gen.secret_hex.trim_start_matches("0x"),
            gen.nullifier_hex.trim_start_matches("0x")
        );
        let parsed_no_0x = parse_note_inner(&no_0x).expect("parse without 0x");
        assert_eq!(parsed_no_0x.denomination, "1");
        assert_eq!(parsed_no_0x.commitment_hex, gen.commitment_hex);
    }

    #[test]
    fn test_parse_note_rejects_non_canonical_koalabear_limbs() {
        let valid_zero = "0x0000000000000000000000000000000000000000000000000000000000000000";
        // 0x7f000001 == MODULUS (2130706433) -> MUST be rejected
        let at_modulus = "0x7f00000100000000000000000000000000000000000000000000000000000000";
        let above_modulus = "0xffffffff00000000000000000000000000000000000000000000000000000000";
        let max_canonical = "0x7f00000000000000000000000000000000000000000000000000000000000000";

        assert!(parse_note_inner(&format!("zerocurve-eth-1-{at_modulus}-{valid_zero}")).is_err());
        assert!(parse_note_inner(&format!("zerocurve-eth-1-{valid_zero}-{at_modulus}")).is_err());
        assert!(
            parse_note_inner(&format!("zerocurve-eth-1-{above_modulus}-{valid_zero}")).is_err()
        );
        assert!(parse_note_inner(&format!("zerocurve-eth-1-{max_canonical}-{valid_zero}")).is_ok());

        // Bad prefix / truncated / malformed
        assert!(parse_note_inner("tornado-eth-1-0x00-0x00").is_err());
        assert!(parse_note_inner(&format!("zerocurve-eth--{valid_zero}-{valid_zero}")).is_err());
        assert!(parse_note_inner("zerocurve-eth-1-0x1234-0x5678").is_err());
    }

    #[test]
    fn test_merkle_root_and_proof_parity_with_wave2a_vectors() {
        // Empty depth-20 tree root MUST equal Wave 2A IncrementalMerkleTree.sol zeros(20)
        // under nothing-up-my-sleeve ZERO_LEAF + Davies-Meyer feed-forward compression!
        let empty_root = build_merkle_root_inner(&[]).expect("empty root");
        assert_eq!(
            empty_root,
            "0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0"
        );

        // Single-leaf root & full STARK verification parity against ZeroCurve v0.2 CLI test vectors!
        for (path, profile, expected_size) in [
            ("../test-vectors/e2e_withdraw.json", "alpha_default", 124_124u32),
            (
                "../test-vectors/e2e_withdraw_115bit.json",
                "alpha_rate8",
                185_428u32,
            ),
        ] {
            let raw = std::fs::read_to_string(path).expect("read test vector");
            let v: VectorJson = serde_json::from_str(&raw).expect("parse test vector");
            assert_eq!(v.proof_size_bytes, expected_size, "size mismatch for {path}");
            assert_eq!(v.fri_pow_bits, 20, "expected 20-bit PoW in {path}");
            if profile == "alpha_default" {
                assert_eq!((v.log_blowup, v.fri_num_queries), (5, 33));
                // Hard regression check: Ethereum L1/Sepolia 128 KiB (131,072 B) P2P txpool cap
                assert!(v.proof_size_bytes + 512 <= 131_072);
            } else {
                assert_eq!((v.log_blowup, v.fri_num_queries), (3, 54));
            }

            let root = build_merkle_root_inner(&[v.commitment.clone()]).expect("single-leaf root");
            assert_eq!(root, v.root, "Merkle root mismatch for {path}");

            let raw_proof_bytes = hex::decode(strip_hex_prefix(&v.proof)).unwrap();
            assert_eq!(raw_proof_bytes.len() as u32, v.proof_size_bytes);
            let ok = verify_proof_profile_inner(
                &v.proof,
                &v.root,
                &v.nullifier_hash,
                &v.recipient,
                &v.relayer,
                &v.fee,
                v.chain_id,
                &v.pool_address,
                profile,
            )
            .expect("verify_proof_profile_inner");
            assert!(ok, "ZeroCurve v0.2 CLI proof verification failed for {path}");

            if profile == "alpha_default" {
                let ok_raw = verify_proof_bytes_inner(
                    &raw_proof_bytes,
                    &v.root,
                    &v.nullifier_hash,
                    &v.recipient,
                    &v.relayer,
                    &v.fee,
                    v.chain_id,
                    &v.pool_address,
                )
                .expect("verify_proof_bytes_inner");
                assert!(ok_raw, "verify_proof_bytes_inner failed for v0.2 default vector");

                let mut tampered_raw = raw_proof_bytes.clone();
                tampered_raw[100] ^= 0x01;
                let bad_raw = verify_proof_bytes_inner(
                    &tampered_raw,
                    &v.root,
                    &v.nullifier_hash,
                    &v.recipient,
                    &v.relayer,
                    &v.fee,
                    v.chain_id,
                    &v.pool_address,
                )
                .expect("verify tampered raw");
                assert!(!bad_raw, "tampered raw proof unexpectedly verified");
            }

            // Tampering 1 byte of the proof MUST fail verification
            let mut tampered = hex::decode(strip_hex_prefix(&v.proof)).unwrap();
            tampered[100] ^= 0x01;
            let tampered_hex = format!("0x{}", hex::encode(&tampered));
            let tampered_ok = verify_proof_profile_inner(
                &tampered_hex,
                &v.root,
                &v.nullifier_hash,
                &v.recipient,
                &v.relayer,
                &v.fee,
                v.chain_id,
                &v.pool_address,
                profile,
            )
            .expect("verify tampered");
            assert!(!tampered_ok, "tampered proof unexpectedly verified for {path}");
        }

        // Multi-leaf tree (5 leaves) matches incremental insertion step-by-step
        let mut rng = StdRng::seed_from_u64(12345);
        let mut leaves = Vec::new();
        for _ in 0..5 {
            let mut l = [F::ZERO; 8];
            for x in &mut l {
                *x = F::from_canonical(rng.random_range(0..MODULUS));
            }
            leaves.push(l);
        }
        let hexes: Vec<String> = leaves.iter().map(|&l| format_field8_hex(l)).collect();
        let root_from_wrapper = build_merkle_root_inner(&hexes).expect("5-leaf root");

        let zeros = merkle_zeros(MERKLE_DEPTH);
        let mut filled = zeros[..MERKLE_DEPTH].to_vec();
        let mut last_root = zeros[MERKLE_DEPTH];
        for (idx_usize, &leaf) in leaves.iter().enumerate() {
            let mut cur_idx = idx_usize;
            let mut cur_hash = leaf;
            for level in 0..MERKLE_DEPTH {
                let (left, right) = if (cur_idx & 1) == 0 {
                    filled[level] = cur_hash;
                    (cur_hash, zeros[level])
                } else {
                    (filled[level], cur_hash)
                };
                cur_hash = compress(left, right);
                cur_idx >>= 1;
            }
            last_root = cur_hash;
        }
        assert_eq!(root_from_wrapper, format_field8_hex(last_root));
    }

    #[test]
    fn test_compute_nullifier_hash_parity_with_prover_zk() {
        let nullifier = [
            F::from_canonical(1),
            F::from_canonical(2),
            F::from_canonical(3),
            F::from_canonical(4),
            F::from_canonical(5),
            F::from_canonical(6),
            F::from_canonical(7),
            F::from_canonical(8),
        ];
        let nullifier_hex = format_field8_hex(nullifier);
        let chain_id = 11155111u64; // Sepolia
        let pool = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
        let pool_addr = parse_address(pool, "pool").unwrap();

        // Davies-Meyer feed-forward compress(nullifier, domain_tag(chain_id, pool_addr))
        let expected = format_field8_hex(compress(nullifier, domain_tag(chain_id, pool_addr)));
        let actual =
            compute_nullifier_hash_inner(&nullifier_hex, chain_id, pool).expect("nullifier hash");
        assert_eq!(actual, expected);

        // Different chain_id produces different nullifier hash (anti-replay)
        let other_chain =
            compute_nullifier_hash_inner(&nullifier_hex, 1, pool).expect("mainnet nullifier hash");
        assert_ne!(actual, other_chain);
    }

    #[test]
    fn test_prove_withdraw_alpha_profiles_exact_parity_with_prover_zk() {
        // Multi-leaf deposit set (3 leaves, prove withdrawal for leaf_index = 2)
        let mut rng_setup = StdRng::seed_from_u64(99);
        let mut make_f8 = || {
            let mut a = [F::ZERO; 8];
            for x in &mut a {
                *x = F::from_canonical(rng_setup.random_range(0..MODULUS));
            }
            a
        };

        let c0 = format_field8_hex(commit_note(make_f8(), make_f8()));
        let c1 = format_field8_hex(commit_note(make_f8(), make_f8()));
        let secret = make_f8();
        let nullifier = make_f8();
        let gen = generate_note_from_limbs("1", secret, nullifier).expect("note");
        let commitments = vec![c0, c1, gen.commitment_hex.clone()];

        let recipient = "0x111122223333444455556666777788889999aAaa";
        let relayer = "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB";
        let fee_wei = "10000000000000000";
        let chain_id = 31337u64;
        let pool_address = "0x5FbDB2315678afecb367f032d93F642f64180aa3";

        // v0.2 Default profile (`5/7/33/20`, 124,124 bytes, 101.87b BCIKS20) — verify byte-for-byte parity with direct prover-zk!
        let mut rng_wrapper_def = StdRng::seed_from_u64(777);
        let res_def = prove_withdraw_with_rng(
            &gen.note,
            &commitments,
            2,
            recipient,
            relayer,
            fee_wei,
            chain_id,
            pool_address,
            100,
            &mut rng_wrapper_def,
        )
        .expect("alpha_default proof");
        assert_eq!(res_def.profile, "alpha_default");
        assert_eq!(res_def.security_bits, 173);
        assert_eq!(res_def.johnson_security_bits, 102.5);
        assert!(res_def.bciks20_security_bits >= 101.8);
        assert_eq!(res_def.proof_bytes, 124_124);
        assert!(res_def.proof_bytes + 512 <= 131_072);
        assert_eq!(
            res_def.root_hex,
            build_merkle_root_inner(&commitments).unwrap()
        );
        assert_eq!(
            res_def.nullifier_hash_hex,
            compute_nullifier_hash_inner(&gen.nullifier_hex, chain_id, pool_address).unwrap()
        );

        // Direct prover-zk call with identical seed -> MUST produce identical proof bytes!
        let mut rng_direct_def = StdRng::seed_from_u64(777);
        let parsed_leaves: Vec<[F; 8]> = commitments
            .iter()
            .map(|c| parse_field8_hex(c, "c").unwrap())
            .collect();
        let (_root_f, siblings) = build_incremental_tree_path(&parsed_leaves, 2, MERKLE_DEPTH);
        let witness = WithdrawWitness {
            secret,
            nullifier,
            leaf_index: 2,
            merkle_siblings: siblings,
        };
        let direct = zk_prove_withdraw(
            &ProverConfig::alpha_default(),
            &witness,
            parse_address(recipient, "r").unwrap(),
            parse_address(relayer, "rel").unwrap(),
            10_000_000_000_000_000u128,
            chain_id,
            parse_address(pool_address, "pool").unwrap(),
            &mut rng_direct_def,
        )
        .expect("direct prover-zk alpha_default");
        assert_eq!(
            res_def.proof_hex,
            format!("0x{}", hex::encode(&direct.proof_bytes))
        );
        assert!(verify_proof_inner(
            &res_def.proof_hex,
            &res_def.root_hex,
            &res_def.nullifier_hash_hex,
            recipient,
            relayer,
            fee_wei,
            chain_id,
            pool_address,
            100,
        )
        .unwrap());

        // v0.2 Rate-8 profile (`3/8/54/20`, 185,428 bytes, 100.53b BCIKS20)
        let mut rng_wrapper_r8 = StdRng::seed_from_u64(888);
        let res_r8 = prove_withdraw_profile_with_rng(
            &gen.note,
            &commitments,
            2,
            recipient,
            relayer,
            fee_wei,
            chain_id,
            pool_address,
            "alpha_rate8",
            &mut rng_wrapper_r8,
        )
        .expect("alpha_rate8 proof");
        assert_eq!(res_r8.profile, "alpha_rate8");
        assert_eq!(res_r8.security_bits, 173);
        assert_eq!(res_r8.johnson_security_bits, 101.0);
        assert!(res_r8.bciks20_security_bits >= 100.5);
        assert_eq!(res_r8.proof_bytes, 185_428);
        assert!(verify_proof_profile_inner(
            &res_r8.proof_hex,
            &res_r8.root_hex,
            &res_r8.nullifier_hash_hex,
            recipient,
            relayer,
            fee_wei,
            chain_id,
            pool_address,
            "alpha_rate8",
        )
        .unwrap());

        // Mismatched leaf_index MUST error cleanly
        let mut rng_err = StdRng::seed_from_u64(1);
        assert!(prove_withdraw_with_rng(
            &gen.note,
            &commitments,
            0, // wrong leaf index for this note!
            recipient,
            relayer,
            fee_wei,
            chain_id,
            pool_address,
            100,
            &mut rng_err,
        )
        .is_err());

        // Unsupported security_bits / profile MUST error cleanly
        assert!(prove_withdraw_with_rng(
            &gen.note,
            &commitments,
            2,
            recipient,
            relayer,
            fee_wei,
            chain_id,
            pool_address,
            128,
            &mut rng_err,
        )
        .is_err());
        assert!(prove_withdraw_profile_with_rng(
            &gen.note,
            &commitments,
            2,
            recipient,
            relayer,
            fee_wei,
            chain_id,
            pool_address,
            "bogus_profile",
            &mut rng_err,
        )
        .is_err());
    }
}
