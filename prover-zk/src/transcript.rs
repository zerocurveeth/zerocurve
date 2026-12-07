//! Pure Keccak-256 Fiat-Shamir challenger matching `contracts/src/verifier/KeccakTranscript.sol`
//! byte-for-byte.

use crate::field::{EF6, F, MODULUS};
use rayon::prelude::*;
use tiny_keccak::{Hasher, Keccak};

#[derive(Clone, Debug)]
pub struct KeccakTranscript {
    input_buf: Vec<u8>,
    output_block: [u8; 32],
    output_index: usize,
}

impl KeccakTranscript {
    pub fn init(domain_separator: &[u8]) -> Self {
        let mut s = Self {
            input_buf: Vec::with_capacity(256),
            output_block: [0u8; 32],
            output_index: 0,
        };
        if !domain_separator.is_empty() {
            s.observe_bytes(domain_separator);
        }
        s
    }

    pub fn observe_bytes(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.output_index = 0;
        self.input_buf.extend_from_slice(data);
    }

    pub fn observe_bytes32(&mut self, value: &[u8; 32]) {
        self.output_index = 0;
        self.input_buf.extend_from_slice(value);
    }

    pub fn observe_address(&mut self, addr: &[u8; 20]) {
        self.output_index = 0;
        self.input_buf.extend_from_slice(addr);
    }

    pub fn observe_uint256_u128(&mut self, value: u128) {
        let mut be = [0u8; 32];
        be[16..32].copy_from_slice(&value.to_be_bytes());
        self.observe_bytes32(&be);
    }

    pub fn observe_uint256_u64(&mut self, value: u64) {
        let mut be = [0u8; 32];
        be[24..32].copy_from_slice(&value.to_be_bytes());
        self.observe_bytes32(&be);
    }

    pub fn observe_base(&mut self, value: F) {
        self.output_index = 0;
        self.input_buf.extend_from_slice(&value.0.to_le_bytes());
    }

    pub fn observe_ext6(&mut self, value: EF6) {
        self.output_index = 0;
        self.input_buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn debug_input_hash(&self) -> [u8; 32] {
        keccak256(&self.input_buf)
    }

    fn flush(&mut self) {
        let digest = keccak256(&self.input_buf);
        self.input_buf.clear();
        self.input_buf.extend_from_slice(&digest);
        self.output_block = digest;
        self.output_index = 32;
    }

    fn sample_u32(&mut self) -> u32 {
        if self.output_index < 4 {
            self.flush();
        }
        let start = self.output_index - 4;
        self.output_index = start;
        u32::from_be_bytes([
            self.output_block[start],
            self.output_block[start + 1],
            self.output_block[start + 2],
            self.output_block[start + 3],
        ])
    }

    pub fn sample_base(&mut self) -> F {
        loop {
            let v = self.sample_u32() & 0x7fff_ffff;
            if v < MODULUS {
                return F::from_canonical(v);
            }
        }
    }

    pub fn sample_ext6(&mut self) -> EF6 {
        EF6([
            self.sample_base(),
            self.sample_base(),
            self.sample_base(),
            self.sample_base(),
            self.sample_base(),
            self.sample_base(),
        ])
    }

    pub fn sample_bits(&mut self, bits: usize) -> usize {
        if bits == 0 {
            return 0;
        }
        assert!(bits <= 30);
        let mask = (1u32 << bits) - 1;
        (self.sample_u32() & mask) as usize
    }

    pub fn check_witness(&mut self, bits: usize, witness: F) -> bool {
        if bits == 0 {
            return true;
        }
        self.observe_base(witness);
        self.sample_bits(bits) == 0
    }

    /// Parallel multi-core PoW witness search matching `KeccakTranscript.checkWitness`.
    pub fn grind_pow(&mut self, bits: usize) -> F {
        if bits == 0 {
            return F::ZERO;
        }
        assert!(bits <= 28);
        let mask = (1u32 << bits) - 1;
        let base_buf = self.input_buf.clone();
        let chunk_size = 1u32 << 14;
        let max_chunks = (MODULUS / chunk_size) + 1;

        let found = (0..max_chunks).into_par_iter().find_map_first(|chunk_idx| {
            let start = chunk_idx * chunk_size;
            let end = (start + chunk_size).min(MODULUS);
            let mut buf = Vec::with_capacity(base_buf.len() + 4);
            buf.extend_from_slice(&base_buf);
            buf.extend_from_slice(&[0u8; 4]);
            let tail = base_buf.len();

            for w in start..end {
                buf[tail..tail + 4].copy_from_slice(&w.to_le_bytes());
                let digest = keccak256(&buf);
                let word = u32::from_be_bytes([digest[28], digest[29], digest[30], digest[31]]);
                if (word & mask) == 0 {
                    return Some(w);
                }
            }
            None
        });

        let witness = F::from_canonical(found.expect("PoW witness not found"));
        assert!(self.check_witness(bits, witness));
        witness
    }
}

#[inline]
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}
