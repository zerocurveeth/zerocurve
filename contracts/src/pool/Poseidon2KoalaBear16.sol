// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title Poseidon2KoalaBear16
/// @notice Gas-optimized Solidity implementation of Plonky3's width-16 Poseidon2 permutation
///         over the KoalaBear prime field (p = 2^31 - 2^24 + 1 = 2130706433 = 0x7f000001).
/// @dev Matches Plonky3 `p3_koala_bear::default_koalabear_poseidon2_16()` bit-for-bit:
///      - Prime modulus: P = 0x7f000001 (2^31 - 2^24 + 1)
///      - State width: 16 field elements
///      - S-box: x^3 mod P
///      - Rounds: 4 initial external + 20 internal + 4 final external (RF = 8, RP = 20)
///      - Initial external linear layer applied before the first round
///      - External 4x4 MDS matrix: [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] with outer circulant
///      - Internal diffusion matrix: 1 + Diag(V), where
///        V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/8, 1/2^24, -1/2^8, -1/8, -1/16, -1/2^24]
///      - Round constants: Plonky3 Grain LFSR constants (`KOALABEAR_POSEIDON2_RC_16_*`)
///      - 2-to-1 compression: Plonky3 `TruncatedPermutation<Poseidon2KoalaBear<16>, 2, 8, 16>`
library Poseidon2KoalaBear16 {
    /// @notice KoalaBear prime field modulus p = 2^31 - 2^24 + 1.
    uint256 internal constant MODULUS = 0x7f000001; // 2,130,706,433

    /// @notice Permutation state width in KoalaBear field elements.
    uint256 internal constant WIDTH = 16;

    /// @notice Digest length in KoalaBear field elements (8 * 31 = 248 bits).
    uint256 internal constant DIGEST_LEN = 8;

    /// @notice Reverted when a field element is not canonical (>= MODULUS).
    error NonCanonicalFieldElement(uint256 value);

    // -------------------------------------------------------------------------
    // Plonky3 Grain LFSR round constants packed 8 x uint32 per uint256
    // (lane i in bits [32*i .. 32*i + 31], little-endian lane order).
    // Source: Plonky3 koala-bear/src/poseidon2.rs (default_koalabear_poseidon2_16)
    // -------------------------------------------------------------------------

    uint256 private constant RC_INIT_0_LO = 0x679f91f53e4990c6662b60e81970b7d57ebbc12b12e41941113670457ee56a48;
    uint256 private constant RC_INIT_0_HI = 0x5b2e26605e6fd3e75e5d59985f25b07118fa587228a0081a00874ad4350813bb;
    uint256 private constant RC_INIT_1_LO = 0x61d6165b0ea53af91982c70f43d486d557470d001edd7ac53fe6182b6f1837bf;
    uint256 private constant RC_INIT_1_HI = 0x5cef1c621f51faf31a0109f608256cef2d2cb9472950e5312dec352c51639c00;
    uint256 private constant RC_INIT_2_LO = 0x06c65a0228852bb22c22cc3f38900cd10ff49b0d133d5a1e33d916263d65e50e;
    uint256 private constant RC_INIT_2_HI = 0x64dac34e5001be8218d6830a6dd212a05248149a15e16bc068016e1a7b2cf7bc;
    uint256 private constant RC_INIT_3_LO = 0x3cc987df7873dbd943bb297e245f8e493fe028a50c921632426583a05902b287;
    uint256 private constant RC_INIT_3_HI = 0x760e7fdf73726ac703d6da84481837a203a4cf55512a8e36640a8dcd286bb4ce;

    uint256 private constant RC_FINAL_0_LO = 0x165b60c616e269f5485cd4c2343e56281b9133fa27e85a3b259a5d6143e7dc24;
    uint256 private constant RC_FINAL_0_HI = 0x5e3f119454153bf55fc4177f5a821dba77344dc5174331f9124f81f925f683d9;
    uint256 private constant RC_FINAL_1_LO = 0x5e3d3551463335fb03f4238d6846166a3c90bbc668256c9b088c84a33bdbf191;
    uint256 private constant RC_FINAL_1_HI = 0x62731c6f24f007f334bcca8008fc60b56c87edb2596293f332d06cc06e59ae6f;
    uint256 private constant RC_FINAL_2_LO = 0x770075e47b2c373018e1146716d2273456e94edc585c1e780ca409bb1e1db6c6;
    uint256 private constant RC_FINAL_2_HI = 0x77f15048559c5fa85b62ae7d7d5311c6477cb3ed4fb1fbb722be3db535d1b18c;
    uint256 private constant RC_FINAL_3_LO = 0x658094213b5a88502edf69c94e0ac7112247171b77ec311f490fef6a3211570b;
    uint256 private constant RC_FINAL_3_HI = 0x3466c7ca33ad78335e7ab57b617e181e5b413dff6bf9d4ed362019a75619b4aa;

    uint256 private constant RC_INT_0 = 0x45744faa154077a54406137545a7ccdb106a4573722cb3167d40afd654dfeb5d;
    uint256 private constant RC_INT_1 = 0x46b8758a46a0df58373df84c69cb62995694903c47c7093c3794e83f4eb5e5ee;
    uint256 private constant RC_INT_2 = 0x000000000000000000000000000000001e66cec21af423570b09d2333241ebcb;

    /// @notice Execute the width-16 KoalaBear Poseidon2 permutation on 16 field elements.
    /// @dev Input elements are reduced modulo P before permutation. Output elements are canonical (< P).
    /// @param input 16 KoalaBear field elements.
    /// @return output Permuted 16 KoalaBear field elements.
    function permute(uint32[16] memory input) internal pure returns (uint32[16] memory output) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            for { let off := 0 } lt(off, 512) { off := add(off, 32) } {
                mstore(add(output, off), mod(mload(add(input, off)), p))
            }
        }
        _permuteInPlace(output);
    }

    /// @notice Execute Davies-Meyer feed-forward 2-to-1 Poseidon2 compression on two 8-element digests.
    /// @dev Places `left` in state[0..8], `right` in state[8..16], permutes, and returns
    ///      `(state[0..8] + left[0..8] + right[0..8]) mod P` (prevents permutation inversion, Audit C-01).
    /// @param left Left 8-element KoalaBear digest.
    /// @param right Right 8-element KoalaBear digest.
    /// @return digest Compressed 8-element KoalaBear digest.
    function compress(uint32[8] memory left, uint32[8] memory right) internal pure returns (uint32[8] memory digest) {
        uint32[16] memory state;
        assembly ("memory-safe") {
            let p := 0x7f000001
            for { let off := 0 } lt(off, 256) { off := add(off, 32) } {
                mstore(add(state, off), mod(mload(add(left, off)), p))
                mstore(add(state, add(off, 256)), mod(mload(add(right, off)), p))
            }
        }
        _permuteInPlace(state);
        assembly ("memory-safe") {
            let p := 0x7f000001
            for { let off := 0 } lt(off, 256) { off := add(off, 32) } {
                let l := mod(mload(add(left, off)), p)
                let r := mod(mload(add(right, off)), p)
                mstore(add(digest, off), mod(add(mload(add(state, off)), add(l, r)), p))
            }
        }
    }

    /// @notice Pack 8 canonical KoalaBear field elements into a single bytes32 (big-endian 8 x uint32).
    /// @dev Element 0 occupies bits [255..224], element 7 occupies bits [31..0].
    ///      Reverts if any element is >= MODULUS. Masks each loaded lane to 32 bits (Audit S-09).
    function packDigest(uint32[8] memory digest) internal pure returns (bytes32 packed) {
        for (uint256 i = 0; i < 8;) {
            uint256 el = digest[i];
            if (el >= MODULUS) revert NonCanonicalFieldElement(el);
            unchecked {
                ++i;
            }
        }
        assembly ("memory-safe") {
            let mask := 0xffffffff
            packed := or(
                or(
                    or(shl(224, and(mload(digest), mask)), shl(192, and(mload(add(digest, 32)), mask))),
                    or(shl(160, and(mload(add(digest, 64)), mask)), shl(128, and(mload(add(digest, 96)), mask)))
                ),
                or(
                    or(shl(96, and(mload(add(digest, 128)), mask)), shl(64, and(mload(add(digest, 160)), mask))),
                    or(shl(32, and(mload(add(digest, 192)), mask)), and(mload(add(digest, 224)), mask))
                )
            )
        }
    }

    /// @notice Unpack a bytes32 (big-endian 8 x uint32) into 8 canonical KoalaBear field elements.
    /// @dev Reverts if any 32-bit lane is >= MODULUS.
    function unpackDigest(bytes32 word) internal pure returns (uint32[8] memory digest) {
        uint256 raw = uint256(word);
        for (uint256 i = 0; i < 8;) {
            uint256 shift;
            unchecked {
                shift = 224 - (i << 5);
            }
            uint256 el = (raw >> shift) & 0xffffffff;
            if (el >= MODULUS) revert NonCanonicalFieldElement(el);
            digest[i] = uint32(el);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Returns true iff all 8 big-endian uint32 lanes of `word` are strictly less than MODULUS.
    function isCanonicalDigest(bytes32 word) internal pure returns (bool valid) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            valid := 1
            for { let shift := 0 } lt(shift, 256) { shift := add(shift, 32) } {
                if iszero(lt(and(shr(shift, word), 0xffffffff), p)) {
                    valid := 0
                    break
                }
            }
        }
    }

    /// @notice 2-to-1 Poseidon2 compression directly on bytes32-packed 8-element digests.
    /// @dev Reverts if either input contains a non-canonical 32-bit limb (>= MODULUS).
    ///      Uses the big-endian 8 x uint32 packing layout (element 0 in MSB).
    function compressBytes32(bytes32 left, bytes32 right) internal pure returns (bytes32 out) {
        uint32[16] memory state;
        uint256 badElement;
        bool hasBad;
        assembly ("memory-safe") {
            let p := 0x7f000001
            let v := and(shr(224, left), 0xffffffff)
            if iszero(lt(v, p)) { hasBad := 1 badElement := v }
            mstore(state, v)
            v := and(shr(192, left), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 32), v)
            v := and(shr(160, left), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 64), v)
            v := and(shr(128, left), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 96), v)
            v := and(shr(96, left), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 128), v)
            v := and(shr(64, left), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 160), v)
            v := and(shr(32, left), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 192), v)
            v := and(left, 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 224), v)

            v := and(shr(224, right), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 256), v)
            v := and(shr(192, right), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 288), v)
            v := and(shr(160, right), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 320), v)
            v := and(shr(128, right), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 352), v)
            v := and(shr(96, right), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 384), v)
            v := and(shr(64, right), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 416), v)
            v := and(shr(32, right), 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 448), v)
            v := and(right, 0xffffffff)
            if and(iszero(hasBad), iszero(lt(v, p))) { hasBad := 1 badElement := v }
            mstore(add(state, 480), v)
        }
        if (hasBad) revert NonCanonicalFieldElement(badElement);

        _permuteInPlace(state);

        // Apply Davies-Meyer feed-forward: out[i] = (state[i] + left[i] + right[i]) mod P (Audit C-01)
        assembly ("memory-safe") {
            let p := 0x7f000001
            let mask := 0xffffffff
            let o0 := mod(add(mload(state), add(and(shr(224, left), mask), and(shr(224, right), mask))), p)
            let o1 := mod(add(mload(add(state, 32)), add(and(shr(192, left), mask), and(shr(192, right), mask))), p)
            let o2 := mod(add(mload(add(state, 64)), add(and(shr(160, left), mask), and(shr(160, right), mask))), p)
            let o3 := mod(add(mload(add(state, 96)), add(and(shr(128, left), mask), and(shr(128, right), mask))), p)
            let o4 := mod(add(mload(add(state, 128)), add(and(shr(96, left), mask), and(shr(96, right), mask))), p)
            let o5 := mod(add(mload(add(state, 160)), add(and(shr(64, left), mask), and(shr(64, right), mask))), p)
            let o6 := mod(add(mload(add(state, 192)), add(and(shr(32, left), mask), and(shr(32, right), mask))), p)
            let o7 := mod(add(mload(add(state, 224)), add(and(left, mask), and(right, mask))), p)
            out := or(
                or(
                    or(shl(224, o0), shl(192, o1)),
                    or(shl(160, o2), shl(128, o3))
                ),
                or(
                    or(shl(96, o4), shl(64, o5)),
                    or(shl(32, o6), o7)
                )
            )
        }
    }

    /// @dev In-place width-16 KoalaBear Poseidon2 permutation.
    ///      Requires all 16 words in `state` to be canonical (< MODULUS).
    ///      Guarantees all 16 words in `state` remain canonical (< MODULUS) on return.
    function _permuteInPlace(uint32[16] memory state) private pure {
        assembly ("memory-safe") {
            function mdsChunk(base) -> y0, y1, y2, y3 {
                let x0 := mload(base)
                let x1 := mload(add(base, 32))
                let x2 := mload(add(base, 64))
                let x3 := mload(add(base, 96))

                let t01 := add(x0, x1)
                let t23 := add(x2, x3)
                let t0123 := add(t01, t23)
                let t01123 := add(t0123, x1)
                let t01233 := add(t0123, x3)

                y0 := add(t01123, t01)
                y1 := add(t01123, shl(1, x2))
                y2 := add(t01233, t23)
                y3 := add(t01233, shl(1, x0))

                mstore(base, y0)
                mstore(add(base, 32), y1)
                mstore(add(base, 64), y2)
                mstore(add(base, 96), y3)
            }

            // Unreduced MDS light layer: outputs are < 35 * P < 2^37, safe to feed into next S-box (t^3 < 2^111).
            function mdsLightUnreduced(ptr) {
                let y0, y1, y2, y3 := mdsChunk(ptr)
                let s0 := y0
                let s1 := y1
                let s2 := y2
                let s3 := y3

                y0, y1, y2, y3 := mdsChunk(add(ptr, 128))
                s0 := add(s0, y0)
                s1 := add(s1, y1)
                s2 := add(s2, y2)
                s3 := add(s3, y3)

                y0, y1, y2, y3 := mdsChunk(add(ptr, 256))
                s0 := add(s0, y0)
                s1 := add(s1, y1)
                s2 := add(s2, y2)
                s3 := add(s3, y3)

                y0, y1, y2, y3 := mdsChunk(add(ptr, 384))
                s0 := add(s0, y0)
                s1 := add(s1, y1)
                s2 := add(s2, y2)
                s3 := add(s3, y3)

                mstore(ptr,           add(mload(ptr),           s0))
                mstore(add(ptr, 32),  add(mload(add(ptr, 32)),  s1))
                mstore(add(ptr, 64),  add(mload(add(ptr, 64)),  s2))
                mstore(add(ptr, 96),  add(mload(add(ptr, 96)),  s3))
                mstore(add(ptr, 128), add(mload(add(ptr, 128)), s0))
                mstore(add(ptr, 160), add(mload(add(ptr, 160)), s1))
                mstore(add(ptr, 192), add(mload(add(ptr, 192)), s2))
                mstore(add(ptr, 224), add(mload(add(ptr, 224)), s3))
                mstore(add(ptr, 256), add(mload(add(ptr, 256)), s0))
                mstore(add(ptr, 288), add(mload(add(ptr, 288)), s1))
                mstore(add(ptr, 320), add(mload(add(ptr, 320)), s2))
                mstore(add(ptr, 352), add(mload(add(ptr, 352)), s3))
                mstore(add(ptr, 384), add(mload(add(ptr, 384)), s0))
                mstore(add(ptr, 416), add(mload(add(ptr, 416)), s1))
                mstore(add(ptr, 448), add(mload(add(ptr, 448)), s2))
                mstore(add(ptr, 480), add(mload(add(ptr, 480)), s3))
            }

            // Reduced MDS light layer: outputs are canonical (< P).
            function mdsLightReduced(ptr) {
                let p := 0x7f000001
                let y0, y1, y2, y3 := mdsChunk(ptr)
                let s0 := y0
                let s1 := y1
                let s2 := y2
                let s3 := y3

                y0, y1, y2, y3 := mdsChunk(add(ptr, 128))
                s0 := add(s0, y0)
                s1 := add(s1, y1)
                s2 := add(s2, y2)
                s3 := add(s3, y3)

                y0, y1, y2, y3 := mdsChunk(add(ptr, 256))
                s0 := add(s0, y0)
                s1 := add(s1, y1)
                s2 := add(s2, y2)
                s3 := add(s3, y3)

                y0, y1, y2, y3 := mdsChunk(add(ptr, 384))
                s0 := add(s0, y0)
                s1 := add(s1, y1)
                s2 := add(s2, y2)
                s3 := add(s3, y3)

                mstore(ptr,           mod(add(mload(ptr),           s0), p))
                mstore(add(ptr, 32),  mod(add(mload(add(ptr, 32)),  s1), p))
                mstore(add(ptr, 64),  mod(add(mload(add(ptr, 64)),  s2), p))
                mstore(add(ptr, 96),  mod(add(mload(add(ptr, 96)),  s3), p))
                mstore(add(ptr, 128), mod(add(mload(add(ptr, 128)), s0), p))
                mstore(add(ptr, 160), mod(add(mload(add(ptr, 160)), s1), p))
                mstore(add(ptr, 192), mod(add(mload(add(ptr, 192)), s2), p))
                mstore(add(ptr, 224), mod(add(mload(add(ptr, 224)), s3), p))
                mstore(add(ptr, 256), mod(add(mload(add(ptr, 256)), s0), p))
                mstore(add(ptr, 288), mod(add(mload(add(ptr, 288)), s1), p))
                mstore(add(ptr, 320), mod(add(mload(add(ptr, 320)), s2), p))
                mstore(add(ptr, 352), mod(add(mload(add(ptr, 352)), s3), p))
                mstore(add(ptr, 384), mod(add(mload(add(ptr, 384)), s0), p))
                mstore(add(ptr, 416), mod(add(mload(add(ptr, 416)), s1), p))
                mstore(add(ptr, 448), mod(add(mload(add(ptr, 448)), s2), p))
                mstore(add(ptr, 480), mod(add(mload(add(ptr, 480)), s3), p))
            }

            function sbox8(base, cPack) {
                let p := 0x7f000001
                let t := add(mload(base), and(cPack, 0xffffffff))
                mstore(base, mod(mul(mul(t, t), t), p))
                t := add(mload(add(base, 32)), and(shr(32, cPack), 0xffffffff))
                mstore(add(base, 32), mod(mul(mul(t, t), t), p))
                t := add(mload(add(base, 64)), and(shr(64, cPack), 0xffffffff))
                mstore(add(base, 64), mod(mul(mul(t, t), t), p))
                t := add(mload(add(base, 96)), and(shr(96, cPack), 0xffffffff))
                mstore(add(base, 96), mod(mul(mul(t, t), t), p))
                t := add(mload(add(base, 128)), and(shr(128, cPack), 0xffffffff))
                mstore(add(base, 128), mod(mul(mul(t, t), t), p))
                t := add(mload(add(base, 160)), and(shr(160, cPack), 0xffffffff))
                mstore(add(base, 160), mod(mul(mul(t, t), t), p))
                t := add(mload(add(base, 192)), and(shr(192, cPack), 0xffffffff))
                mstore(add(base, 192), mod(mul(mul(t, t), t), p))
                t := add(mload(add(base, 224)), shr(224, cPack))
                mstore(add(base, 224), mod(mul(mul(t, t), t), p))
            }

            function intRound(ptr, rc) {
                let p := 0x7f000001
                let s0 := add(mload(ptr), rc)
                s0 := mod(mul(mul(s0, s0), s0), p)

                let partSum := add(
                    add(
                        add(mload(add(ptr, 32)), mload(add(ptr, 64))),
                        add(mload(add(ptr, 96)), mload(add(ptr, 128)))
                    ),
                    add(
                        add(mload(add(ptr, 160)), mload(add(ptr, 192))),
                        add(mload(add(ptr, 224)), mload(add(ptr, 256)))
                    )
                )
                partSum := add(
                    partSum,
                    add(
                        add(
                            add(mload(add(ptr, 288)), mload(add(ptr, 320))),
                            add(mload(add(ptr, 352)), mload(add(ptr, 384)))
                        ),
                        add(
                            add(mload(add(ptr, 416)), mload(add(ptr, 448))),
                            mload(add(ptr, 480))
                        )
                    )
                )
                let fullSum := add(partSum, s0)

                // s[0] = partSum - s0 (mod p) = (fullSum - 2 * s0) mod p
                mstore(ptr, mod(add(partSum, sub(p, s0)), p))

                // V[1..15] mod p:
                // [1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/8, 1/2^24, -1/2^8, -1/8, -1/16, -1/2^24]
                let slot := add(ptr, 32)
                mstore(slot, mod(add(fullSum, mload(slot)), p))
                slot := add(ptr, 64)
                mstore(slot, mod(add(fullSum, shl(1, mload(slot))), p))
                slot := add(ptr, 96)
                mstore(slot, mod(add(fullSum, mul(0x3f800001, mload(slot))), p))
                slot := add(ptr, 128)
                mstore(slot, mod(add(fullSum, mul(3, mload(slot))), p))
                slot := add(ptr, 160)
                mstore(slot, mod(add(fullSum, shl(2, mload(slot))), p))
                slot := add(ptr, 192)
                mstore(slot, mod(add(fullSum, mul(0x3f800000, mload(slot))), p))
                slot := add(ptr, 224)
                mstore(slot, mod(add(fullSum, mul(0x7efffffe, mload(slot))), p))
                slot := add(ptr, 256)
                mstore(slot, mod(add(fullSum, mul(0x7efffffd, mload(slot))), p))
                slot := add(ptr, 288)
                mstore(slot, mod(add(fullSum, mul(0x7e810001, mload(slot))), p))
                slot := add(ptr, 320)
                mstore(slot, mod(add(fullSum, mul(0x6f200001, mload(slot))), p))
                slot := add(ptr, 352)
                mstore(slot, mod(add(fullSum, mul(0x7effff82, mload(slot))), p))
                slot := add(ptr, 384)
                mstore(slot, mod(add(fullSum, mul(0x007f0000, mload(slot))), p))
                slot := add(ptr, 416)
                mstore(slot, mod(add(fullSum, mul(0x0fe00000, mload(slot))), p))
                slot := add(ptr, 448)
                mstore(slot, mod(add(fullSum, mul(0x07f00000, mload(slot))), p))
                slot := add(ptr, 480)
                mstore(slot, mod(add(fullSum, mul(0x0000007f, mload(slot))), p))
            }

            // 1. Initial external linear layer
            mdsLightUnreduced(state)

            // 2. 4 initial external rounds
            sbox8(state, RC_INIT_0_LO)
            sbox8(add(state, 256), RC_INIT_0_HI)
            mdsLightUnreduced(state)

            sbox8(state, RC_INIT_1_LO)
            sbox8(add(state, 256), RC_INIT_1_HI)
            mdsLightUnreduced(state)

            sbox8(state, RC_INIT_2_LO)
            sbox8(add(state, 256), RC_INIT_2_HI)
            mdsLightUnreduced(state)

            sbox8(state, RC_INIT_3_LO)
            sbox8(add(state, 256), RC_INIT_3_HI)
            mdsLightReduced(state)

            // 3. 20 internal (partial) rounds
            let rcPack := RC_INT_0
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                intRound(state, and(rcPack, 0xffffffff))
                rcPack := shr(32, rcPack)
            }
            rcPack := RC_INT_1
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                intRound(state, and(rcPack, 0xffffffff))
                rcPack := shr(32, rcPack)
            }
            rcPack := RC_INT_2
            for { let i := 0 } lt(i, 4) { i := add(i, 1) } {
                intRound(state, and(rcPack, 0xffffffff))
                rcPack := shr(32, rcPack)
            }

            // 4. 4 final external rounds
            sbox8(state, RC_FINAL_0_LO)
            sbox8(add(state, 256), RC_FINAL_0_HI)
            mdsLightUnreduced(state)

            sbox8(state, RC_FINAL_1_LO)
            sbox8(add(state, 256), RC_FINAL_1_HI)
            mdsLightUnreduced(state)

            sbox8(state, RC_FINAL_2_LO)
            sbox8(add(state, 256), RC_FINAL_2_HI)
            mdsLightUnreduced(state)

            sbox8(state, RC_FINAL_3_LO)
            sbox8(add(state, 256), RC_FINAL_3_HI)
            mdsLightReduced(state)
        }
    }
}
