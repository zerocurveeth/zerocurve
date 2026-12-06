//! Pure Keccak-256 binary Merkle tree matching `StarkVerifier._hashCalldataLimbsLeaf`
//! and `StarkVerifier._verifyMerklePathCalldata` bit-for-bit.

use crate::field::{EF4, F};
use crate::transcript::keccak256;
use rayon::prelude::*;

pub struct KeccakMerkleTree {
    pub levels: Vec<Vec<[u8; 32]>>,
}

impl KeccakMerkleTree {
    pub fn from_leaves(leaves: Vec<[u8; 32]>) -> Self {
        assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
        let depth = leaves.len().trailing_zeros() as usize;
        let mut levels = Vec::with_capacity(depth + 1);
        levels.push(leaves);

        for d in 0..depth {
            let prev = &levels[d];
            let next: Vec<[u8; 32]> = (0..prev.len() / 2)
                .into_par_iter()
                .map(|i| compress_node(&prev[2 * i], &prev[2 * i + 1]))
                .collect();
            levels.push(next);
        }

        Self { levels }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    pub fn open(&self, mut index: usize) -> Vec<[u8; 32]> {
        let depth = self.levels.len() - 1;
        let mut path = Vec::with_capacity(depth);
        for d in 0..depth {
            path.push(self.levels[d][index ^ 1]);
            index >>= 1;
        }
        path
    }
}

/// Hash a slice of base KoalaBear elements as `keccak256(0x00 || be_u32(v_0) || ...)`.
pub fn hash_leaf_base(values: &[F]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + values.len() * 4);
    buf.push(0x00);
    for v in values {
        buf.extend_from_slice(&v.0.to_be_bytes());
    }
    keccak256(&buf)
}

/// Hash a slice of EF4 elements as `keccak256(0x00 || be_ext4(v_0) || ...)`.
pub fn hash_leaf_ext4(values: &[EF4]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + values.len() * 16);
    buf.push(0x00);
    for v in values {
        buf.extend_from_slice(&v.to_be_bytes());
    }
    keccak256(&buf)
}

#[inline]
pub fn compress_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    keccak256(&buf)
}

pub fn verify_path(
    leaf: &[u8; 32],
    mut index: usize,
    path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    let mut cur = *leaf;
    for sib in path {
        if (index & 1) == 0 {
            cur = compress_node(&cur, sib);
        } else {
            cur = compress_node(sib, &cur);
        }
        index >>= 1;
    }
    &cur == expected_root
}
