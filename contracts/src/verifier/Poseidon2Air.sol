// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";
import { KoalaBearExt4 } from "./KoalaBearExt4.sol";

/// @title Poseidon2Air
/// @notice Audit-hardened curve-free AIR constraint evaluator over KoalaBearExt4 for StarkPool v0.1's
///         Depth-20 Poseidon2-KoalaBear16 Privacy Pool withdrawal circuit.
/// @dev Trace layout: N = 1024 rows (32 blocks x 32 rows/block), width W = 27 columns:
///      - cols 0..15:  Poseidon2-KoalaBear16 width-16 state (Plonky3 default_koalabear_poseidon2_16)
///      - cols 16..23: aux[0..7] carrying nullifier (rows 0..63) and Merkle feed-forward L+R (Blocks 3..22)
///      - col  24:     path_bit (boolean Merkle left/right child selector; CSPRNG bits on unused active rows)
///      - col  25:     active (1 on active rows 0..735, 0 on ZK blinding rows 736..1023)
///      - col  26:     is_merkle (1 on Merkle blocks 3..22 rows 96..735, 0 elsewhere)
///      Block schedule:
///      - Block 0      (rows   0.. 31): nullifierHash = compress_ff(nullifier, domainTag(chainId, poolAddress))
///      - Block 1..2   (rows  32.. 95): commitment    = 2-perm sponge P((P(secret || IV_COMMIT)[0..8] + nullifier) || cap)[0..8]
///      - Blocks 3..22 (rows  96..735): 20-level Davies-Meyer feed-forward Merkle path from commitment to root
///      - Blocks 23..31(rows 736..1023): 288 unconstrained CSPRNG ZK blinding rows
///      Quotient layout: 5 overlapping chunks Q_0..Q_4 (stride 896, overlap 128) + 1 FRI masking col M.
library Poseidon2Air {
    uint256 internal constant LOG_TRACE_LEN = 10;
    uint256 internal constant TRACE_LEN = 1024;
    uint256 internal constant TRACE_WIDTH = 27;
    uint256 internal constant QUOTIENT_CHUNKS = 5;
    uint256 internal constant QUOTIENT_STRIDE = 896;
    uint256 internal constant QUOTIENT_COLS = 6; // Q_0..Q_4 + dedicated FRI/DEEP masking polynomial M
    uint32 internal constant MERKLE_DEPTH = 20;

    uint256 internal constant COL_AUX_START = 16;
    uint256 internal constant COL_PATH_BIT = 24;
    uint256 internal constant COL_ACTIVE = 25;
    uint256 internal constant COL_IS_MERKLE = 26;

    // Exact powers of g = twoAdicGenerator(10) = 0x334d48c7 in KoalaBear
    uint256 internal constant G_TRACE = 0x334d48c7;
    uint256 internal constant OMEGA_32 = 0x0a28f031; // g^32 = twoAdicGenerator(5)
    uint256 internal constant G_29 = 0x3b59316c;
    uint256 internal constant G_31 = 0x3f7850c6;
    uint256 internal constant G_32 = 0x0a28f031;
    uint256 internal constant G_61 = 0x638843af;
    uint256 internal constant G_62 = 0x636407e8;
    uint256 internal constant G_63 = 0x7e9d3b2f;
    uint256 internal constant G_95 = 0x1acb5a93;
    uint256 internal constant G_96 = 0x5af0e6ec;
    uint256 internal constant G_734 = 0x147725c3;
    uint256 internal constant G_735 = 0x2c9fd580;
    uint256 internal constant G_736 = 0x3bc4488e;
    uint256 internal constant G_1023 = 0x274e1d35;
    uint256 internal constant INV_32 = 2_064_121_857;
    uint256 internal constant INV_1024 = 2_128_625_665;

    // Canonical 240-bit commitment sponge capacity IV derived from
    // keccak256("STARK-ETH-POOL-COMMITMENT-V0.1") with 30-bit masked big-endian limbs (Audit C-01 + C-04).
    bytes32 internal constant IV_COMMIT_PACKED =
        bytes32(0x1ee08a2c14c4972a38791a0c29de3aa11db90dca0fff86831729a3121d9ef107);

    // Exact Plonky3 Grain LFSR round constants (8 x uint32 LE-packed per uint256),
    // matching Poseidon2KoalaBear16.sol bit-for-bit.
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

    error NonCanonicalDigest(bytes32 digest);

    struct PublicContext {
        bytes32 root;
        bytes32 nullifierHash;
        uint256 chainId;
        address poolAddress;
    }

    struct _Basis {
        uint256[32] p; // Periodic Lagrange selectors P_0(z) .. P_31(z)
        uint256 l0;
        uint256 l29;
        uint256 l32;
        uint256 l61;
        uint256 l62;
        uint256 l63;
        uint256 l96;
        uint256 l734;
        uint256 l736;
        uint256 zPowStride; // z^896
        uint256 zH; // z^1024 - 1
    }

    /// @notice Derive the canonical 8-element KoalaBear domain tag for nullifier binding.
    /// @dev 240-bit collision resistant (8 x 30-bit limbs < 2^30 < MODULUS).
    function domainTagExt4(uint256 chainId, address poolAddress)
        internal
        pure
        returns (uint256[8] memory tag)
    {
        bytes32 raw = keccak256(
            abi.encodePacked("STARK-ETH-POOL-NULLIFIER-V0.1", chainId, poolAddress)
        );
        uint256 v = uint256(raw);
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                uint256 lane = (v >> (224 - (i << 5))) & 0x3fffffff;
                tag[i] = lane << 224;
            }
        }
    }

    /// @notice Unpack a canonical 8-element KoalaBear digest (big-endian 8 x uint32) into Ext4 elements.
    function unpackCanonicalDigestToExt4(bytes32 digest)
        internal
        pure
        returns (uint256[8] memory lanes)
    {
        uint256 raw = uint256(digest);
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                uint256 el = (raw >> (224 - (i << 5))) & 0xffffffff;
                if (el >= KoalaBear.MODULUS) {
                    revert NonCanonicalDigest(digest);
                }
                lanes[i] = el << 224;
            }
        }
    }

    /// @notice Evaluate all Depth-20 Privacy Pool AIR constraints at OOD point `z` in F_{p^4}
    ///         and compare against Z_H(z) * sum_{k=0..4} z^(896*k) * Q_k(z).
    function evaluateConstraintsAtOod(
        uint256[27] memory traceCurr,
        uint256[27] memory traceNext,
        uint256[6] memory qCols,
        PublicContext memory ctx,
        uint256 z,
        uint256 alpha
    ) internal pure returns (uint256 constraintEval, uint256 quotientCheck) {
        _Basis memory basis = _computeBasis(z);

        // Quotient reconstruction across 5 overlapping chunks Q_0..Q_4 (stride = 896);
        // qCols[5] is the dedicated FRI/DEEP masking polynomial M(z) (excluded from AIR identity).
        uint256 qEval = qCols[4];
        qEval = KoalaBearExt4.add(KoalaBearExt4.mul(qEval, basis.zPowStride), qCols[3]);
        qEval = KoalaBearExt4.add(KoalaBearExt4.mul(qEval, basis.zPowStride), qCols[2]);
        qEval = KoalaBearExt4.add(KoalaBearExt4.mul(qEval, basis.zPowStride), qCols[1]);
        qEval = KoalaBearExt4.add(KoalaBearExt4.mul(qEval, basis.zPowStride), qCols[0]);
        quotientCheck = KoalaBearExt4.mul(basis.zH, qEval);

        uint256 acc = _evalControlAndBoundary(traceCurr, traceNext, ctx, basis, z, alpha);
        acc = _evalSpongeAndMerkleAux(traceCurr, traceNext, basis, alpha, acc);
        acc = _evalPoseidon2Transitions(traceCurr, traceNext, basis, alpha, acc);
        acc = _evalCarryAndMerkleChain(traceCurr, traceNext, ctx, basis, z, alpha, acc);

        constraintEval = acc;
    }

    function _evalControlAndBoundary(
        uint256[27] memory tc,
        uint256[27] memory tn,
        PublicContext memory ctx,
        _Basis memory basis,
        uint256 z,
        uint256 alpha
    ) private pure returns (uint256 acc) {
        uint256 active = tc[COL_ACTIVE];
        uint256 isMerkle = tc[COL_IS_MERKLE];
        uint256 oneMinusMerkle = KoalaBearExt4.sub(KoalaBearExt4.ONE, isMerkle);
        uint256 pathBit = tc[COL_PATH_BIT];

        // 1. Control booleanity: active, is_merkle, active * path_bit
        acc = _fold(acc, alpha, KoalaBearExt4.mul(active, KoalaBearExt4.sub(KoalaBearExt4.ONE, active)));
        acc = _fold(acc, alpha, KoalaBearExt4.mul(isMerkle, oneMinusMerkle));
        acc = _fold(
            acc,
            alpha,
            KoalaBearExt4.mul(
                active, KoalaBearExt4.mul(pathBit, KoalaBearExt4.sub(KoalaBearExt4.ONE, pathBit))
            )
        );

        // 2. active schedule: 1 on rows 0..735, 0 on rows 736..1023
        acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l0, KoalaBearExt4.sub(active, KoalaBearExt4.ONE)));
        acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l736, active));
        uint256 zMinusG735 = KoalaBearExt4.sub(z, KoalaBearExt4.fromBase(G_735));
        uint256 zMinusG1023 = KoalaBearExt4.sub(z, KoalaBearExt4.fromBase(G_1023));
        acc = _fold(
            acc,
            alpha,
            KoalaBearExt4.mul(
                KoalaBearExt4.mul(zMinusG735, zMinusG1023), KoalaBearExt4.sub(tn[COL_ACTIVE], active)
            )
        );

        // 3. is_merkle schedule: 0 on rows 0..95 & 736..1023, 1 on rows 96..735
        acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l0, isMerkle));
        acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l96, KoalaBearExt4.sub(isMerkle, KoalaBearExt4.ONE)));
        acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l736, isMerkle));
        uint256 zMinusG95 = KoalaBearExt4.sub(z, KoalaBearExt4.fromBase(G_95));
        acc = _fold(
            acc,
            alpha,
            KoalaBearExt4.mul(
                KoalaBearExt4.mul(zMinusG95, zMinusG735), KoalaBearExt4.sub(tn[COL_IS_MERKLE], isMerkle)
            )
        );

        // 4. Block 0: Nullifier hash with Davies-Meyer feed-forward
        uint256[8] memory tag = domainTagExt4(ctx.chainId, ctx.poolAddress);
        uint256[8] memory nulLanes = unpackCanonicalDigestToExt4(ctx.nullifierHash);
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l0, KoalaBearExt4.sub(tc[8 + i], tag[i])));
            }
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(
                    acc,
                    alpha,
                    KoalaBearExt4.mul(basis.l0, KoalaBearExt4.sub(tc[COL_AUX_START + i], tc[i]))
                );
            }
            for (uint256 i = 0; i < 8; ++i) {
                uint256 ffOut = KoalaBearExt4.add(KoalaBearExt4.add(tc[i], tc[COL_AUX_START + i]), tag[i]);
                acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l29, KoalaBearExt4.sub(ffOut, nulLanes[i])));
            }

            // 5. Aux carry on non-Merkle active rows (0..62 and 64..94)
            uint256 zMinusG63 = KoalaBearExt4.sub(z, KoalaBearExt4.fromBase(G_63));
            uint256 nulCarrySel = KoalaBearExt4.mul(
                KoalaBearExt4.mul(active, oneMinusMerkle), KoalaBearExt4.mul(zMinusG63, zMinusG95)
            );
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(
                    acc,
                    alpha,
                    KoalaBearExt4.mul(
                        nulCarrySel, KoalaBearExt4.sub(tn[COL_AUX_START + i], tc[COL_AUX_START + i])
                    )
                );
            }
        }
    }

    function _evalSpongeAndMerkleAux(
        uint256[27] memory tc,
        uint256[27] memory tn,
        _Basis memory basis,
        uint256 alpha,
        uint256 acc
    ) private pure returns (uint256) {
        // 6. Commitment Sponge Block 1 -> Block 2
        uint256[8] memory ivCommit = unpackCanonicalDigestToExt4(IV_COMMIT_PACKED);
        uint256 capCarrySel = KoalaBearExt4.add(basis.l61, basis.l62);
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l32, KoalaBearExt4.sub(tc[8 + i], ivCommit[i])));
            }
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(capCarrySel, KoalaBearExt4.sub(tn[8 + i], tc[8 + i])));
            }
            for (uint256 i = 0; i < 8; ++i) {
                uint256 absorbed = KoalaBearExt4.add(tc[i], tc[COL_AUX_START + i]);
                acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l63, KoalaBearExt4.sub(tn[i], absorbed)));
            }
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l63, KoalaBearExt4.sub(tn[8 + i], tc[8 + i])));
            }

            // 7. Merkle Davies-Meyer feed-forward aux capture (Step 0) & carry (Steps 0..28)
            uint256 isMerkle = tc[COL_IS_MERKLE];
            uint256 merkleCapSel = KoalaBearExt4.mul(isMerkle, basis.p[0]);
            for (uint256 i = 0; i < 8; ++i) {
                uint256 lrSum = KoalaBearExt4.add(tc[i], tc[8 + i]);
                acc = _fold(
                    acc,
                    alpha,
                    KoalaBearExt4.mul(merkleCapSel, KoalaBearExt4.sub(tc[COL_AUX_START + i], lrSum))
                );
            }
            uint256 notTail = KoalaBearExt4.sub(
                KoalaBearExt4.ONE,
                KoalaBearExt4.add(KoalaBearExt4.add(basis.p[29], basis.p[30]), basis.p[31])
            );
            uint256 merkleAuxCarrySel = KoalaBearExt4.mul(isMerkle, notTail);
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(
                    acc,
                    alpha,
                    KoalaBearExt4.mul(
                        merkleAuxCarrySel, KoalaBearExt4.sub(tn[COL_AUX_START + i], tc[COL_AUX_START + i])
                    )
                );
            }
        }
        return acc;
    }

    function _evalPoseidon2Transitions(
        uint256[27] memory tc,
        uint256[27] memory tn,
        _Basis memory basis,
        uint256 alpha,
        uint256 acc
    ) private pure returns (uint256) {
        uint256 active = tc[COL_ACTIVE];

        // 8. Step 0: Initial External MDS light layer (NO S-box, NO RC)
        {
            uint256[16] memory initState;
            unchecked {
                for (uint256 j = 0; j < 16; ++j) {
                    initState[j] = tc[j];
                }
            }
            uint256[16] memory initOut = _mdsLight16(initState);
            uint256 initSel = KoalaBearExt4.mul(active, basis.p[0]);
            unchecked {
                for (uint256 j = 0; j < 16; ++j) {
                    acc = _fold(
                        acc, alpha, KoalaBearExt4.mul(initSel, KoalaBearExt4.sub(tn[j], initOut[j]))
                    );
                }
            }
        }

        // 9. External rounds (steps 1..4 and 25..28)
        {
            uint256 isExt = KoalaBearExt4.add(
                KoalaBearExt4.add(
                    KoalaBearExt4.add(basis.p[1], basis.p[2]),
                    KoalaBearExt4.add(basis.p[3], basis.p[4])
                ),
                KoalaBearExt4.add(
                    KoalaBearExt4.add(basis.p[25], basis.p[26]),
                    KoalaBearExt4.add(basis.p[27], basis.p[28])
                )
            );
            uint256[16] memory extRc = _evalExternalRoundConstants(basis.p);
            uint256[16] memory sboxOut;
            unchecked {
                for (uint256 j = 0; j < 16; ++j) {
                    sboxOut[j] = _cubeExt4(KoalaBearExt4.add(tc[j], extRc[j]));
                }
            }
            uint256[16] memory extOut = _mdsLight16(sboxOut);
            uint256 extSel = KoalaBearExt4.mul(active, isExt);
            unchecked {
                for (uint256 j = 0; j < 16; ++j) {
                    acc = _fold(
                        acc, alpha, KoalaBearExt4.mul(extSel, KoalaBearExt4.sub(tn[j], extOut[j]))
                    );
                }
            }
        }

        // 10. Internal rounds (steps 5..24)
        {
            uint256 isInt = 0;
            uint256 rcInt0 = 0;
            unchecked {
                for (uint256 r = 0; r < 20; ++r) {
                    uint256 ps = basis.p[5 + r];
                    isInt = KoalaBearExt4.add(isInt, ps);
                    rcInt0 = KoalaBearExt4.add(rcInt0, KoalaBearExt4.mulBase(ps, _getInternalRc(r)));
                }
            }
            uint256[16] memory intOut = _internalRoundStep(tc, rcInt0);
            uint256 intSel = KoalaBearExt4.mul(active, isInt);
            unchecked {
                for (uint256 j = 0; j < 16; ++j) {
                    acc = _fold(
                        acc, alpha, KoalaBearExt4.mul(intSel, KoalaBearExt4.sub(tn[j], intOut[j]))
                    );
                }
            }
        }

        return acc;
    }

    function _evalCarryAndMerkleChain(
        uint256[27] memory tc,
        uint256[27] memory tn,
        PublicContext memory ctx,
        _Basis memory basis,
        uint256 z,
        uint256 alpha,
        uint256 acc
    ) private pure returns (uint256) {
        uint256 active = tc[COL_ACTIVE];
        uint256 isMerkle = tc[COL_IS_MERKLE];
        uint256 oneMinusMerkle = KoalaBearExt4.sub(KoalaBearExt4.ONE, isMerkle);

        // 11. Step 29 -> 30 -> 31 digest finalization & carry
        uint256 nonMerkle29 = KoalaBearExt4.mul(KoalaBearExt4.mul(active, oneMinusMerkle), basis.p[29]);
        uint256 merkle29 = KoalaBearExt4.mul(isMerkle, basis.p[29]);
        uint256 carry30 = KoalaBearExt4.mul(active, basis.p[30]);
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(nonMerkle29, KoalaBearExt4.sub(tn[i], tc[i])));
                acc = _fold(
                    acc,
                    alpha,
                    KoalaBearExt4.mul(
                        merkle29, KoalaBearExt4.sub(tn[i], KoalaBearExt4.add(tc[i], tc[COL_AUX_START + i]))
                    )
                );
                acc = _fold(acc, alpha, KoalaBearExt4.mul(carry30, KoalaBearExt4.sub(tn[i], tc[i])));
            }
        }

        // 12. Inter-block Merkle chaining at Step 31 of Blocks 2..21 (rows 95..703)
        uint256 zMinusG31 = KoalaBearExt4.sub(z, KoalaBearExt4.fromBase(G_31));
        uint256 zMinusG63 = KoalaBearExt4.sub(z, KoalaBearExt4.fromBase(G_63));
        uint256 zMinusG735 = KoalaBearExt4.sub(z, KoalaBearExt4.fromBase(G_735));
        uint256 chainSel = KoalaBearExt4.mul(
            KoalaBearExt4.mul(active, basis.p[31]),
            KoalaBearExt4.mul(KoalaBearExt4.mul(zMinusG31, zMinusG63), zMinusG735)
        );
        uint256 pathBit = tc[COL_PATH_BIT];
        uint256 selLeft = KoalaBearExt4.mul(chainSel, KoalaBearExt4.sub(KoalaBearExt4.ONE, pathBit));
        uint256 selRight = KoalaBearExt4.mul(chainSel, pathBit);

        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(selLeft, KoalaBearExt4.sub(tn[i], tc[i])));
            }
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(selRight, KoalaBearExt4.sub(tn[8 + i], tc[i])));
            }

            // 13. Row 734 (Block 22 Step 30): state[0..7] == publicInputs.root
            uint256[8] memory rootLanes = unpackCanonicalDigestToExt4(ctx.root);
            for (uint256 i = 0; i < 8; ++i) {
                acc = _fold(acc, alpha, KoalaBearExt4.mul(basis.l734, KoalaBearExt4.sub(tc[i], rootLanes[i])));
            }
        }

        return acc;
    }

    /// @notice Compute all 32 periodic Lagrange selectors P_0(z)..P_31(z) and 9 boundary
    ///         Lagrange selectors using ONE Ext4 batch inversion.
    function _computeBasis(uint256 z) private pure returns (_Basis memory b) {
        // zeta = z^32 (5 squarings), z128 = zeta^4, z256 = z128^2, z512 = z256^2,
        // zPowStride = z^896 = z512 * z256 * z128, zPowN = z^1024 = z512^2
        uint256 zeta = z;
        unchecked {
            for (uint256 i = 0; i < 5; ++i) {
                zeta = KoalaBearExt4.square(zeta);
            }
        }
        uint256 z128 = KoalaBearExt4.square(KoalaBearExt4.square(zeta));
        uint256 z256 = KoalaBearExt4.square(z128);
        uint256 z512 = KoalaBearExt4.square(z256);
        b.zPowStride = KoalaBearExt4.mul(KoalaBearExt4.mul(z512, z256), z128);
        uint256 zPowN = KoalaBearExt4.square(z512);
        b.zH = KoalaBearExt4.sub(zPowN, KoalaBearExt4.ONE);

        // Collect 41 denominators for single Montgomery batch inversion
        uint256[41] memory denoms;
        uint256[41] memory prefix;
        uint256[32] memory omegaPows;

        uint256 wPow = 1;
        unchecked {
            for (uint256 s = 0; s < 32; ++s) {
                omegaPows[s] = wPow;
                denoms[s] = KoalaBearExt4.sub(zeta, wPow << 224);
                wPow = KoalaBear.mul(wPow, OMEGA_32);
            }
        }
        denoms[32] = KoalaBearExt4.sub(z, KoalaBearExt4.ONE);
        denoms[33] = KoalaBearExt4.sub(z, G_29 << 224);
        denoms[34] = KoalaBearExt4.sub(z, G_32 << 224);
        denoms[35] = KoalaBearExt4.sub(z, G_61 << 224);
        denoms[36] = KoalaBearExt4.sub(z, G_62 << 224);
        denoms[37] = KoalaBearExt4.sub(z, G_63 << 224);
        denoms[38] = KoalaBearExt4.sub(z, G_96 << 224);
        denoms[39] = KoalaBearExt4.sub(z, G_734 << 224);
        denoms[40] = KoalaBearExt4.sub(z, G_736 << 224);

        prefix[0] = denoms[0];
        unchecked {
            for (uint256 i = 1; i < 41; ++i) {
                prefix[i] = KoalaBearExt4.mul(prefix[i - 1], denoms[i]);
            }
        }

        // Single Ext4 inversion for all 41 denominators!
        uint256 invAll = KoalaBearExt4.inv(prefix[40]);
        uint256[41] memory invs;
        unchecked {
            for (uint256 i = 40; i > 0; --i) {
                invs[i] = KoalaBearExt4.mul(invAll, prefix[i - 1]);
                invAll = KoalaBearExt4.mul(invAll, denoms[i]);
            }
        }
        invs[0] = invAll;

        uint256 zHInv32 = KoalaBearExt4.mulBase(b.zH, INV_32);
        unchecked {
            for (uint256 s = 0; s < 32; ++s) {
                b.p[s] = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[s], omegaPows[s]), zHInv32);
            }
        }

        uint256 zHInvN = KoalaBearExt4.mulBase(b.zH, INV_1024);
        b.l0 = KoalaBearExt4.mul(invs[32], zHInvN);
        b.l29 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[33], G_29), zHInvN);
        b.l32 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[34], G_32), zHInvN);
        b.l61 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[35], G_61), zHInvN);
        b.l62 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[36], G_62), zHInvN);
        b.l63 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[37], G_63), zHInvN);
        b.l96 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[38], G_96), zHInvN);
        b.l734 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[39], G_734), zHInvN);
        b.l736 = KoalaBearExt4.mul(KoalaBearExt4.mulBase(invs[40], G_736), zHInvN);
    }

    function _evalExternalRoundConstants(uint256[32] memory p)
        private
        pure
        returns (uint256[16] memory rc)
    {
        _accumPackedRc8(rc, 0, RC_INIT_0_LO, p[1]);
        _accumPackedRc8(rc, 8, RC_INIT_0_HI, p[1]);
        _accumPackedRc8(rc, 0, RC_INIT_1_LO, p[2]);
        _accumPackedRc8(rc, 8, RC_INIT_1_HI, p[2]);
        _accumPackedRc8(rc, 0, RC_INIT_2_LO, p[3]);
        _accumPackedRc8(rc, 8, RC_INIT_2_HI, p[3]);
        _accumPackedRc8(rc, 0, RC_INIT_3_LO, p[4]);
        _accumPackedRc8(rc, 8, RC_INIT_3_HI, p[4]);

        _accumPackedRc8(rc, 0, RC_FINAL_0_LO, p[25]);
        _accumPackedRc8(rc, 8, RC_FINAL_0_HI, p[25]);
        _accumPackedRc8(rc, 0, RC_FINAL_1_LO, p[26]);
        _accumPackedRc8(rc, 8, RC_FINAL_1_HI, p[26]);
        _accumPackedRc8(rc, 0, RC_FINAL_2_LO, p[27]);
        _accumPackedRc8(rc, 8, RC_FINAL_2_HI, p[27]);
        _accumPackedRc8(rc, 0, RC_FINAL_3_LO, p[28]);
        _accumPackedRc8(rc, 8, RC_FINAL_3_HI, p[28]);
    }

    function _accumPackedRc8(
        uint256[16] memory rc,
        uint256 baseOffset,
        uint256 packedWord,
        uint256 weight
    ) private pure {
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                uint256 c = (packedWord >> (i << 5)) & 0xffffffff;
                rc[baseOffset + i] = KoalaBearExt4.add(
                    rc[baseOffset + i], KoalaBearExt4.mulBase(weight, c)
                );
            }
        }
    }

    function _getInternalRc(uint256 round) private pure returns (uint256) {
        unchecked {
            if (round < 8) {
                return (RC_INT_0 >> (round << 5)) & 0xffffffff;
            }
            if (round < 16) {
                return (RC_INT_1 >> ((round - 8) << 5)) & 0xffffffff;
            }
            return (RC_INT_2 >> ((round - 16) << 5)) & 0xffffffff;
        }
    }

    function _mdsLight16(uint256[16] memory s) private pure returns (uint256[16] memory out) {
        uint256[4] memory colSums;
        unchecked {
            for (uint256 chunk = 0; chunk < 4; ++chunk) {
                uint256 b = chunk * 4;
                (uint256 y0, uint256 y1, uint256 y2, uint256 y3) =
                    _mds4(s[b], s[b + 1], s[b + 2], s[b + 3]);
                out[b] = y0;
                out[b + 1] = y1;
                out[b + 2] = y2;
                out[b + 3] = y3;
                colSums[0] = KoalaBearExt4.add(colSums[0], y0);
                colSums[1] = KoalaBearExt4.add(colSums[1], y1);
                colSums[2] = KoalaBearExt4.add(colSums[2], y2);
                colSums[3] = KoalaBearExt4.add(colSums[3], y3);
            }
            for (uint256 chunk = 0; chunk < 4; ++chunk) {
                uint256 b = chunk * 4;
                out[b] = KoalaBearExt4.add(out[b], colSums[0]);
                out[b + 1] = KoalaBearExt4.add(out[b + 1], colSums[1]);
                out[b + 2] = KoalaBearExt4.add(out[b + 2], colSums[2]);
                out[b + 3] = KoalaBearExt4.add(out[b + 3], colSums[3]);
            }
        }
    }

    function _internalRoundStep(uint256[27] memory tc, uint256 rcInt0)
        private
        pure
        returns (uint256[16] memory out)
    {
        uint256[16] memory s;
        s[0] = _cubeExt4(KoalaBearExt4.add(tc[0], rcInt0));
        uint256 sum = s[0];
        unchecked {
            for (uint256 i = 1; i < 16; ++i) {
                s[i] = tc[i];
                sum = KoalaBearExt4.add(sum, s[i]);
            }
        }

        uint256[16] memory diag = [
            uint256(KoalaBear.MODULUS - 2),
            uint256(1),
            uint256(2),
            uint256(KoalaBear.INV_TWO),
            uint256(3),
            uint256(4),
            uint256(KoalaBear.MODULUS - KoalaBear.INV_TWO),
            uint256(KoalaBear.MODULUS - 3),
            uint256(KoalaBear.MODULUS - 4),
            uint256(2_122_383_361),
            uint256(1_864_368_129),
            uint256(2_130_706_306),
            uint256(8_323_072),
            uint256(266_338_304),
            uint256(133_169_152),
            uint256(127)
        ];

        unchecked {
            for (uint256 i = 0; i < 16; ++i) {
                out[i] = KoalaBearExt4.add(sum, KoalaBearExt4.mulBase(s[i], diag[i]));
            }
        }
    }

    function _mds4(uint256 x0, uint256 x1, uint256 x2, uint256 x3)
        private
        pure
        returns (uint256 y0, uint256 y1, uint256 y2, uint256 y3)
    {
        uint256 t01 = KoalaBearExt4.add(x0, x1);
        uint256 t23 = KoalaBearExt4.add(x2, x3);
        uint256 t0123 = KoalaBearExt4.add(t01, t23);
        uint256 t01123 = KoalaBearExt4.add(t0123, x1);
        uint256 t01233 = KoalaBearExt4.add(t0123, x3);

        y0 = KoalaBearExt4.add(t01123, t01);
        y1 = KoalaBearExt4.add(t01123, KoalaBearExt4.add(x2, x2));
        y2 = KoalaBearExt4.add(t01233, t23);
        y3 = KoalaBearExt4.add(t01233, KoalaBearExt4.add(x0, x0));
    }

    function _cubeExt4(uint256 x) private pure returns (uint256) {
        return KoalaBearExt4.mul(KoalaBearExt4.square(x), x);
    }

    function _fold(uint256 acc, uint256 alpha, uint256 c) private pure returns (uint256) {
        return KoalaBearExt4.add(KoalaBearExt4.mul(acc, alpha), c);
    }
}
