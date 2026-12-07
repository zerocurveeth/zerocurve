use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use rand::Rng;
use serde::{Deserialize, Serialize};
use stark_eth_pool_prover::air::{WithdrawWitness, ZK_BLINDING_ROWS};
use stark_eth_pool_prover::field::{F, MODULUS};
use stark_eth_pool_prover::poseidon2::{
    build_incremental_tree_path, commit_note, hash_nullifier, pack_digest, unpack_digest,
    MERKLE_DEPTH,
};
use stark_eth_pool_prover::prover::{prove_withdraw, ProverConfig};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser)]
#[command(name = "stark-pool-prover")]
#[command(about = "Curve-free KoalaBear/Ext6 ZK-STARK prover CLI for ZeroCurve v0.2")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a random private deposit note (8x KoalaBear secret + nullifier) and its domain-separated commitment/nullifierHash
    Note {
        #[arg(long, default_value_t = 31337)]
        chain_id: u64,
        #[arg(long, default_value = "0x0000000000000000000000000000000000000000")]
        pool_address: String,
    },
    /// Compute the Depth-20 Poseidon2 Davies-Meyer Merkle root for a list of deposit commitments
    Root {
        /// Comma-separated hex commitments OR path to a file (newline/comma-separated hex or JSON array)
        #[arg(long)]
        commitments: String,
    },
    /// Generate a real Depth-20 3-layer ZK-STARK withdrawal proof and write JSON vector for Ethereum L1 verification
    Prove {
        /// Optional hex secret (32 bytes = 8 canonical KoalaBear limbs); random if omitted
        #[arg(long)]
        secret: Option<String>,
        /// Optional hex nullifier (32 bytes = 8 canonical KoalaBear limbs); random if omitted
        #[arg(long)]
        nullifier: Option<String>,
        /// Optional deposit commitments list for multi-leaf Merkle trees: comma-separated hex OR file path
        /// (newline/comma-separated hex or JSON array of hex bytes32). Defaults to a 1-leaf tree `[commitment]`.
        #[arg(long)]
        commitments: Option<String>,
        /// Zero-based leaf index of this note inside `--commitments` (default 0)
        #[arg(long, default_value_t = 0)]
        leaf_index: u32,
        /// Recipient Ethereum address (0x + 40 hex chars)
        #[arg(long, default_value = "0x111122223333444455556666777788889999aAaa")]
        recipient: String,
        /// Relayer Ethereum address (0x + 40 hex chars)
        #[arg(long, default_value = "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB")]
        relayer: String,
        /// Relayer fee in wei
        #[arg(long, default_value_t = 10_000_000_000_000_000)]
        fee: u128,
        /// EVM chain ID (block.chainid)
        #[arg(long, default_value_t = 31337)]
        chain_id: u64,
        /// Pool contract address (0x + 40 hex chars)
        #[arg(long, default_value = "0x5FbDB2315678afecb367f032d93F642f64180aa3")]
        pool_address: String,
        /// LDE log2 blowup factor (default 5 => rate 1/32, fits under Ethereum 128 KiB P2P txpool cap)
        #[arg(long, default_value_t = 5)]
        log_blowup: usize,
        /// FRI folding rounds (default 7 => final poly len 8)
        #[arg(long, default_value_t = 7)]
        fri_rounds: usize,
        /// FRI query count (default 33 => 101.87-bit proven BCIKS20 / 173.55-bit conjectured, 124,124 B)
        #[arg(long, default_value_t = 33)]
        fri_queries: usize,
        /// FRI PoW grinding bits (default 20)
        #[arg(long, default_value_t = 20)]
        fri_pow_bits: usize,
        /// Output path for E2E JSON test vector
        #[arg(long, default_value = "../test-vectors/e2e_withdraw.json")]
        out: PathBuf,
    },
}

#[derive(Serialize, Deserialize)]
struct NoteJson {
    secret: String,
    nullifier: String,
    commitment: String,
    nullifier_hash: String,
    chain_id: u64,
    pool_address: String,
}

#[derive(Serialize, Deserialize)]
struct WithdrawVectorJson {
    security_bits_conjectured: usize,
    security_bits_johnson_query: f64,
    security_bits_bciks20_proven: f64,
    log_trace_len: usize,
    log_blowup: usize,
    fri_num_rounds: usize,
    fri_num_queries: usize,
    fri_pow_bits: usize,
    effective_digest_bytes: usize,
    domain_shift: u32,
    ext_degree: usize,
    zk_blinding_rows: usize,
    leaf_index: u32,
    proving_time_ms: u128,
    proof_size_bytes: usize,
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

fn parse_address(s: &str) -> Result<[u8; 20]> {
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(clean).context("invalid address hex")?;
    if raw.len() != 20 {
        return Err(anyhow!("address must be 20 bytes, got {}", raw.len()));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_field8_hex(s: &str) -> Result<[F; 8]> {
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let raw = hex::decode(clean).context("invalid bytes32 hex")?;
    if raw.len() != 32 {
        return Err(anyhow!("expected 32 bytes, got {}", raw.len()));
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&raw);
    unpack_digest(&b).ok_or_else(|| anyhow!("non-canonical KoalaBear limb in bytes32"))
}

fn parse_commitments_arg(arg: &str) -> Result<Vec<[F; 8]>> {
    let trimmed = arg.trim();
    let content = if Path::new(trimmed).is_file() {
        fs::read_to_string(trimmed)
            .with_context(|| format!("failed to read commitments file {}", trimmed))?
    } else {
        trimmed.to_string()
    };

    let content_trimmed = content.trim();
    if content_trimmed.is_empty() {
        bail!("commitments list is empty");
    }

    // Support JSON array of hex strings (e.g. `["0x...", "0x..."]`)
    if content_trimmed.starts_with('[') {
        let items: Vec<String> = serde_json::from_str(content_trimmed)
            .context("invalid JSON array in commitments input")?;
        if items.is_empty() {
            bail!("commitments JSON array is empty");
        }
        return items.iter().map(|s| parse_field8_hex(s)).collect();
    }

    // Otherwise support comma/whitespace/newline-separated hex strings
    let mut out = Vec::new();
    for tok in content_trimmed.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim();
        if !t.is_empty() {
            out.push(parse_field8_hex(t)?);
        }
    }
    if out.is_empty() {
        bail!("no commitments parsed");
    }
    Ok(out)
}

fn random_field8(rng: &mut impl Rng) -> [F; 8] {
    let mut out = [F::ZERO; 8];
    for x in &mut out {
        *x = F::from_canonical(rng.random_range(0..MODULUS));
    }
    out
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut rng = rand::rng();

    match cli.command {
        Commands::Note {
            chain_id,
            pool_address,
        } => {
            let pool_addr = parse_address(&pool_address)?;
            let secret = random_field8(&mut rng);
            let nullifier = random_field8(&mut rng);
            let commitment = commit_note(secret, nullifier);
            let nul_hash = hash_nullifier(nullifier, chain_id, pool_addr);

            let note = NoteJson {
                secret: format!("0x{}", hex::encode(pack_digest(secret))),
                nullifier: format!("0x{}", hex::encode(pack_digest(nullifier))),
                commitment: format!("0x{}", hex::encode(pack_digest(commitment))),
                nullifier_hash: format!("0x{}", hex::encode(pack_digest(nul_hash))),
                chain_id,
                pool_address: format!("0x{}", hex::encode(pool_addr)),
            };
            println!("{}", serde_json::to_string_pretty(&note)?);
        }
        Commands::Root { commitments } => {
            let leaves = parse_commitments_arg(&commitments)?;
            let (root_f, _) = build_incremental_tree_path(&leaves, 0, MERKLE_DEPTH);
            println!("0x{}", hex::encode(pack_digest(root_f)));
        }
        Commands::Prove {
            secret,
            nullifier,
            commitments,
            leaf_index,
            recipient,
            relayer,
            fee,
            chain_id,
            pool_address,
            log_blowup,
            fri_rounds,
            fri_queries,
            fri_pow_bits,
            out,
        } => {
            let secret_f = match secret {
                Some(s) => parse_field8_hex(&s)?,
                None => random_field8(&mut rng),
            };
            let nullifier_f = match nullifier {
                Some(n) => parse_field8_hex(&n)?,
                None => random_field8(&mut rng),
            };
            let recipient_addr = parse_address(&recipient)?;
            let relayer_addr = parse_address(&relayer)?;
            let pool_addr = parse_address(&pool_address)?;

            let commitment_f = commit_note(secret_f, nullifier_f);
            let leaves = match commitments {
                Some(c_arg) => parse_commitments_arg(&c_arg)?,
                None => vec![commitment_f],
            };

            let target_idx = leaf_index as usize;
            if target_idx >= leaves.len() {
                bail!(
                    "leaf_index {} out of bounds for {} commitment(s)",
                    leaf_index,
                    leaves.len()
                );
            }
            if leaves[target_idx] != commitment_f {
                bail!(
                    "commitment at leaf_index {} ({}) does not match commit_note(secret, nullifier) ({})",
                    leaf_index,
                    hex::encode(pack_digest(leaves[target_idx])),
                    hex::encode(pack_digest(commitment_f))
                );
            }

            let (_root_f, siblings) =
                build_incremental_tree_path(&leaves, target_idx, MERKLE_DEPTH);

            let witness = WithdrawWitness {
                secret: secret_f,
                nullifier: nullifier_f,
                leaf_index,
                merkle_siblings: siblings,
            };

            let cfg = ProverConfig {
                log_blowup,
                fri_num_rounds: fri_rounds,
                fri_num_queries: fri_queries,
                fri_pow_bits,
                domain_shift: F(3),
            };

            let t0 = Instant::now();
            let proof_out = prove_withdraw(
                &cfg,
                &witness,
                recipient_addr,
                relayer_addr,
                fee,
                chain_id,
                pool_addr,
                &mut rng,
            )?;
            let elapsed_ms = t0.elapsed().as_millis();

            let vector = WithdrawVectorJson {
                security_bits_conjectured: cfg.conjectured_security_bits(),
                security_bits_johnson_query: (cfg.johnson_query_security_bits_f64() * 100.0).round()
                    / 100.0,
                security_bits_bciks20_proven: (cfg.bciks20_proven_security_bits_f64() * 100.0)
                    .round()
                    / 100.0,
                log_trace_len: 10,
                log_blowup,
                fri_num_rounds: fri_rounds,
                fri_num_queries: fri_queries,
                fri_pow_bits,
                effective_digest_bytes: 32,
                domain_shift: 3,
                ext_degree: 6,
                zk_blinding_rows: ZK_BLINDING_ROWS,
                leaf_index,
                proving_time_ms: elapsed_ms,
                proof_size_bytes: proof_out.proof_bytes.len(),
                commitment: format!("0x{}", hex::encode(proof_out.commitment)),
                root: format!("0x{}", hex::encode(proof_out.public_inputs.root)),
                nullifier_hash: format!("0x{}", hex::encode(proof_out.public_inputs.nullifier_hash)),
                recipient: format!("0x{}", hex::encode(recipient_addr)),
                relayer: format!("0x{}", hex::encode(relayer_addr)),
                fee: fee.to_string(),
                chain_id,
                pool_address: format!("0x{}", hex::encode(pool_addr)),
                proof: format!("0x{}", hex::encode(&proof_out.proof_bytes)),
            };

            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, serde_json::to_string_pretty(&vector)?)?;

            eprintln!(
                "Generated & locally verified ZK-STARK proof (leaf={}, conj={}b, johnson_q={:.1}b, bciks20={:.1}b) in {} ms ({} bytes) -> {}",
                leaf_index,
                vector.security_bits_conjectured,
                vector.security_bits_johnson_query,
                vector.security_bits_bciks20_proven,
                elapsed_ms,
                vector.proof_size_bytes,
                out.display()
            );
        }
    }

    Ok(())
}
