// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { IStarkVerifier } from "../interfaces/IStarkVerifier.sol";
import { KoalaBear } from "./KoalaBear.sol";
import { KoalaBearExt4 } from "./KoalaBearExt4.sol";
import { KeccakTranscript } from "./KeccakTranscript.sol";
import { FriWhirCore } from "./FriWhirCore.sol";
import { Poseidon2Air } from "./Poseidon2Air.sol";

/// @title StarkVerifier
/// @notice Audit-hardened curve-free Ethereum L1 Solidity ZK-STARK verifier implementing `IStarkVerifier`
///         for StarkPool v0.1's Depth-20 Poseidon2-KoalaBear16 Privacy Pool.
/// @dev ZERO BN254, ZERO elliptic curves, ZERO mock checks.
///      Features:
///      - Davies-Meyer feed-forward Merkle & nullifier hashes + 2-perm commitment sponge (`Poseidon2Air`)
///      - Full 3-layer ZK blinding (288 trace rows + 5 overlapping quotient chunks + dedicated FRI mask M(X))
///      - Degree-tightened DEEP-ALI (`X * D(X)`) closing off-by-1 degree slack (Audit C-10)
///      - Full OOD domain exclusion (`z == 0`, `z in H`, `z in D_0`, `g*z in D_0`, Audit C-05)
///      - RFC-6962 `0x00`/`0x01` 32-byte Keccak Merkle decommitments + PoW grinding + strict range checks
///      Default Alpha hardened profile:
///        LOG_TRACE_LEN=10 (N=1024), LOG_BLOWUP=4 (rate 1/16, |D_0|=16384),
///        FRI_NUM_ROUNDS=8 (final poly len=4), FRI_NUM_QUERIES=40, FRI_POW_BITS=20
///        (100-bit proven Johnson query+PoW / 73.0-bit strict BCIKS20 / 111.6-bit conjectured).
contract StarkVerifier is IStarkVerifier {
    using KeccakTranscript for KeccakTranscript.State;

    bytes public constant DOMAIN_SEPARATOR = "STARK-ETH-POOL-V0.1-KOALABEAR-KECCAK";

    uint32 public constant override MERKLE_TREE_LEVELS = Poseidon2Air.MERKLE_DEPTH; // 20
    uint256 public constant LOG_TRACE_LEN = Poseidon2Air.LOG_TRACE_LEN; // 10
    uint256 public constant TRACE_WIDTH = Poseidon2Air.TRACE_WIDTH; // 27
    uint256 public constant QUOTIENT_CHUNKS = Poseidon2Air.QUOTIENT_CHUNKS; // 5
    uint256 public constant QUOTIENT_COLS = Poseidon2Air.QUOTIENT_COLS; // 6 (Q_0..Q_4 + M)

    uint256 public immutable LOG_BLOWUP;
    uint256 public immutable LOG_LDE_LEN;
    uint256 public immutable FRI_NUM_ROUNDS;
    uint256 public immutable FRI_NUM_QUERIES;
    uint256 public immutable FRI_POW_BITS;
    uint256 public immutable EFFECTIVE_DIGEST_BYTES;
    uint256 public immutable DOMAIN_SHIFT;
    uint256 public immutable INV_DOMAIN_SHIFT;
    uint256 public immutable FINAL_POLY_LEN;
    uint256 public immutable EXPECTED_PROOF_LEN;

    error InvalidConfig();
    error InvalidProofLength(uint256 expected, uint256 actual);
    error InvalidOodPoint(uint256 z);
    error AirConstraintMismatch(uint256 expected, uint256 actual);
    error InvalidPowWitness();
    error TraceMerkleFailed(uint256 queryIdx);
    error QuotientMerkleFailed(uint256 queryIdx);
    error FriMerkleFailed(uint256 queryIdx, uint256 round);
    error FriFoldMismatch(uint256 queryIdx, uint256 round, uint256 expected, uint256 actual);
    error FinalPolyMismatch(uint256 queryIdx, uint256 expected, uint256 actual);
    error FieldElementOutOfRange(uint256 value);

    struct _DeepPrecomp {
        uint256 z;
        uint256 gz;
        uint256 gamma;
        uint256[27] gammaEven; // gamma^(2*j) for j=0..26
        uint256[6] gammaQ; // gamma^(2*27 + k) for k=0..5 (Q_0..Q_4 + FRI mask M)
        uint256 sumZConst; // sum_j gamma^(2j)*T_j(z) + sum_k gamma^(54+k)*QCol_k(z)
        uint256 sumGZConst; // sum_j gamma^(2j+1)*T_j(gz)
    }

    struct _FriRuntime {
        bytes32 traceRoot;
        bytes32 quotientRoot;
        bytes32[] friRoots; // length FRI_NUM_ROUNDS - 1 (rounds 1..R-1)
        uint256[] betas; // length FRI_NUM_ROUNDS
        uint256[] finalPoly; // length FINAL_POLY_LEN
        uint256[] omegas; // twoAdicGenerator(LOG_LDE_LEN - r) for r=0..R
        uint256[] shifts; // DOMAIN_SHIFT^(2^r) for r=0..R
    }

    constructor(
        uint256 logTraceLen,
        uint256 logBlowup,
        uint256 friNumRounds,
        uint256 friNumQueries,
        uint256 friPowBits,
        uint256 effectiveDigestBytes,
        uint256 domainShift
    ) {
        if (
            logTraceLen != LOG_TRACE_LEN || logBlowup == 0
                || LOG_TRACE_LEN + logBlowup > KoalaBear.TWO_ADICITY || friNumRounds < 2
                || friNumRounds > LOG_TRACE_LEN || friNumQueries == 0 || friPowBits == 0
                || friPowBits > 28 || (friNumQueries * logBlowup + friPowBits) < 80
                || effectiveDigestBytes != 32 || domainShift == 0
                || domainShift >= KoalaBear.MODULUS
        ) {
            revert InvalidConfig();
        }
        uint256 logLde = LOG_TRACE_LEN + logBlowup;
        // Audit S-05 / C-09: ensure LDE coset D_0 = domainShift * <omega_lde> is strictly disjoint from H_LDE (>= H)
        if (KoalaBear.pow(domainShift, uint256(1) << logLde) == 1) {
            revert InvalidConfig();
        }

        LOG_BLOWUP = logBlowup;
        LOG_LDE_LEN = logLde;
        FRI_NUM_ROUNDS = friNumRounds;
        FRI_NUM_QUERIES = friNumQueries;
        FRI_POW_BITS = friPowBits;
        EFFECTIVE_DIGEST_BYTES = effectiveDigestBytes;
        DOMAIN_SHIFT = domainShift;
        INV_DOMAIN_SHIFT = KoalaBear.inv(domainShift);
        uint256 finalLen = uint256(1) << (LOG_TRACE_LEN - friNumRounds);
        FINAL_POLY_LEN = finalLen;

        // Compute exact fixed compact binary proof length:
        // Header: traceRoot(32) + quotientRoot(32) + traceOodCurr(27*16) + traceOodNext(27*16)
        //         + qOod(6*16) + friRoots((R-1)*32) + finalPoly(finalLen*16) + powWitness(4)
        uint256 headerBytes =
            64 + (TRACE_WIDTH * 2 + QUOTIENT_COLS) * 16 + (friNumRounds - 1) * 32 + finalLen * 16
                + 4;

        // Per query:
        // - traceRowLo(27*4) + traceRowHi(27*4) + tracePath((logLde-1)*32)
        // - qRowLo(6*16) + qRowHi(6*16) + qPath((logLde-1)*32)
        // - for r=1..R-1: evalLo(16) + evalHi(16) + friPath((logLde-1-r)*32)
        uint256 depth0 = logLde - 1;
        uint256 perQuery = (TRACE_WIDTH * 8) + (depth0 * 32) + (QUOTIENT_COLS * 32) + (depth0 * 32);
        unchecked {
            for (uint256 r = 1; r < friNumRounds; ++r) {
                perQuery += 32 + (depth0 - r) * 32;
            }
        }
        EXPECTED_PROOF_LEN = headerBytes + friNumQueries * perQuery;
    }

    /// @inheritdoc IStarkVerifier
    function verifyProof(bytes calldata proof, PublicInputs calldata publicInputs)
        external
        view
        override
        returns (bool valid)
    {
        if (proof.length != EXPECTED_PROOF_LEN) {
            revert InvalidProofLength(EXPECTED_PROOF_LEN, proof.length);
        }

        // 1. Initialize transcript & absorb ALL 7 public inputs (anti-frontrun + anti-replay)
        KeccakTranscript.State memory tr = KeccakTranscript.init(DOMAIN_SEPARATOR);
        _absorbPublicInputs(tr, publicInputs);

        uint256 cursor = 0;
        _FriRuntime memory rt;

        // 2. Trace root -> alpha
        rt.traceRoot = _readBytes32(proof, cursor);
        cursor += 32;
        tr.observeBytes32(rt.traceRoot);
        uint256 alpha = tr.sampleExt4();

        // 3. Quotient+Mask root -> OOD point z (Audit C-05: reject 0, H, D_0, and g^-1 * D_0)
        rt.quotientRoot = _readBytes32(proof, cursor);
        cursor += 32;
        tr.observeBytes32(rt.quotientRoot);
        uint256 z = tr.sampleExt4();
        if (
            z == 0 || _isInTraceDomain(z) || _isInLdeDomain(z)
                || _isInLdeDomain(KoalaBearExt4.mulBase(z, Poseidon2Air.G_TRACE))
        ) {
            revert InvalidOodPoint(z);
        }

        // 4. Read & observe OOD evaluations T(z), T(g*z), Q_0..Q_4(z), M(z)
        uint256[27] memory traceOodCurr;
        uint256[27] memory traceOodNext;
        uint256[6] memory qOod;
        unchecked {
            for (uint256 i = 0; i < TRACE_WIDTH; ++i) {
                uint256 v = _readExt4(proof, cursor);
                cursor += 16;
                tr.observeExt4(v);
                traceOodCurr[i] = v;
            }
            for (uint256 i = 0; i < TRACE_WIDTH; ++i) {
                uint256 v = _readExt4(proof, cursor);
                cursor += 16;
                tr.observeExt4(v);
                traceOodNext[i] = v;
            }
            for (uint256 i = 0; i < QUOTIENT_COLS; ++i) {
                uint256 v = _readExt4(proof, cursor);
                cursor += 16;
                tr.observeExt4(v);
                qOod[i] = v;
            }
        }

        // 5. Evaluate full Depth-20 Privacy Pool Poseidon2 AIR constraints at OOD point z
        {
            Poseidon2Air.PublicContext memory ctx = Poseidon2Air.PublicContext({
                root: publicInputs.root,
                nullifierHash: publicInputs.nullifierHash,
                chainId: publicInputs.chainId,
                poolAddress: publicInputs.poolAddress
            });
            (uint256 airEval, uint256 quotientCheck) =
                Poseidon2Air.evaluateConstraintsAtOod(traceOodCurr, traceOodNext, qOod, ctx, z, alpha);
            if (airEval != quotientCheck) {
                revert AirConstraintMismatch(quotientCheck, airEval);
            }
        }

        // 6. Sample DEEP batching challenge gamma & precompute factored OOD constants
        _DeepPrecomp memory dp = _buildDeepPrecomp(z, tr.sampleExt4(), traceOodCurr, traceOodNext, qOod);

        // 7. FRI commit phase (round 0 uses direct DEEP oracle; rounds 1..R-1 commit Merkle roots)
        cursor = _readAndObserveFriCommitments(proof, cursor, tr, rt);

        // 8. Check PoW grinding witness (Audit S-05: strictly bound & canonical)
        uint256 powWitness = _readUint32(proof, cursor);
        cursor += 4;
        if (FRI_POW_BITS == 0) {
            if (powWitness != 0) revert InvalidPowWitness();
        } else if (!tr.checkWitness(FRI_POW_BITS, powWitness)) {
            revert InvalidPowWitness();
        }

        // 9. Verify all FRI_NUM_QUERIES queries (trace Merkle + quotient Merkle + DEEP + FRI folding + final poly)
        uint256 halfLog = LOG_LDE_LEN - 1;
        for (uint256 q = 0; q < FRI_NUM_QUERIES; ++q) {
            uint256 cosetIdx = tr.sampleBits(halfLog);
            cursor = _verifySingleQuery(proof, cursor, q, cosetIdx, dp, rt);
        }

        return true;
    }

    function _absorbPublicInputs(KeccakTranscript.State memory tr, PublicInputs calldata pub)
        private
        pure
    {
        Poseidon2Air.unpackCanonicalDigestToExt4(pub.root);
        Poseidon2Air.unpackCanonicalDigestToExt4(pub.nullifierHash);

        tr.observeBytes32(pub.root);
        tr.observeBytes32(pub.nullifierHash);
        tr.observeAddress(pub.recipient);
        tr.observeAddress(pub.relayer);
        tr.observeUint256(pub.fee);
        tr.observeUint256(pub.chainId);
        tr.observeAddress(pub.poolAddress);
    }

    function _buildDeepPrecomp(
        uint256 z,
        uint256 gamma,
        uint256[27] memory traceOodCurr,
        uint256[27] memory traceOodNext,
        uint256[6] memory qOod
    ) private pure returns (_DeepPrecomp memory dp) {
        dp.z = z;
        dp.gz = KoalaBearExt4.mulBase(z, Poseidon2Air.G_TRACE);
        dp.gamma = gamma;

        uint256 gammaSq = KoalaBearExt4.square(gamma);
        uint256 gEven = KoalaBearExt4.ONE;
        uint256 sumZ = 0;
        uint256 sumGZ = 0;

        unchecked {
            for (uint256 j = 0; j < TRACE_WIDTH; ++j) {
                dp.gammaEven[j] = gEven;
                sumZ = KoalaBearExt4.add(sumZ, KoalaBearExt4.mul(gEven, traceOodCurr[j]));
                uint256 gOdd = KoalaBearExt4.mul(gEven, gamma);
                sumGZ = KoalaBearExt4.add(sumGZ, KoalaBearExt4.mul(gOdd, traceOodNext[j]));
                gEven = KoalaBearExt4.mul(gEven, gammaSq);
            }
            uint256 gCur = gEven; // gamma^(2 * 27)
            for (uint256 k = 0; k < QUOTIENT_COLS; ++k) {
                dp.gammaQ[k] = gCur;
                sumZ = KoalaBearExt4.add(sumZ, KoalaBearExt4.mul(gCur, qOod[k]));
                gCur = KoalaBearExt4.mul(gCur, gamma);
            }
        }
        dp.sumZConst = sumZ;
        dp.sumGZConst = sumGZ;
    }

    function _readAndObserveFriCommitments(
        bytes calldata proof,
        uint256 cursor,
        KeccakTranscript.State memory tr,
        _FriRuntime memory rt
    ) private view returns (uint256) {
        uint256 R = FRI_NUM_ROUNDS;
        rt.friRoots = new bytes32[](R - 1);
        rt.betas = new uint256[](R);
        rt.finalPoly = new uint256[](FINAL_POLY_LEN);
        rt.omegas = new uint256[](R + 1);
        rt.shifts = new uint256[](R + 1);

        // Round 0 folding challenge beta_0 (binds directly to DEEP oracle from trace+quotient+mask+OOD+gamma)
        rt.betas[0] = tr.sampleExt4();

        unchecked {
            for (uint256 r = 1; r < R; ++r) {
                bytes32 layerRoot = _readBytes32(proof, cursor);
                cursor += 32;
                rt.friRoots[r - 1] = layerRoot;
                tr.observeBytes32(layerRoot);
                rt.betas[r] = tr.sampleExt4();
            }
            for (uint256 i = 0; i < FINAL_POLY_LEN; ++i) {
                uint256 c = _readExt4(proof, cursor);
                cursor += 16;
                tr.observeExt4(c);
                rt.finalPoly[i] = c;
            }
            uint256 sh = DOMAIN_SHIFT;
            for (uint256 r = 0; r <= R; ++r) {
                rt.omegas[r] = KoalaBear.twoAdicGenerator(LOG_LDE_LEN - r);
                rt.shifts[r] = sh;
                sh = KoalaBear.square(sh);
            }
        }
        return cursor;
    }

    function _verifySingleQuery(
        bytes calldata proof,
        uint256 cursor,
        uint256 q,
        uint256 idx0,
        _DeepPrecomp memory dp,
        _FriRuntime memory rt
    ) private view returns (uint256) {
        uint256 depth0 = LOG_LDE_LEN - 1;

        // 1. Trace coset pair (54 x uint32 = 216 bytes) + Merkle path (depth0 x 32 bytes)
        uint256 traceLoOff = cursor;
        uint256 traceHiOff = cursor + 108;
        bytes32 traceLeaf = _hashCalldataLimbsLeaf(proof, traceLoOff, 54);
        cursor += 216;
        if (!_verifyMerklePathCalldata(traceLeaf, idx0, proof, cursor, depth0, rt.traceRoot)) {
            revert TraceMerkleFailed(q);
        }
        cursor += depth0 * 32;

        // 2. Quotient+Mask coset pair (12 Ext4 = 48 x uint32 = 192 bytes) + Merkle path (depth0 x 32 bytes)
        uint256 qLoOff = cursor;
        uint256 qHiOff = cursor + 96;
        bytes32 qLeaf = _hashCalldataLimbsLeaf(proof, qLoOff, 48);
        cursor += 192;
        if (!_verifyMerklePathCalldata(qLeaf, idx0, proof, cursor, depth0, rt.quotientRoot)) {
            revert QuotientMerkleFailed(q);
        }
        cursor += depth0 * 32;

        // 3. Recompute degree-tightened DEEP evaluations X*D(X) at x and -x directly from verified rows,
        //    then execute FRI Round 0 fold!
        uint256 x0 = KoalaBear.mul(rt.shifts[0], KoalaBear.pow(rt.omegas[0], idx0));
        uint256 expectedFold;
        {
            uint256 deepLo = _computeDeepFromCalldata(proof, traceLoOff, qLoOff, x0, dp);
            uint256 deepHi =
                _computeDeepFromCalldata(proof, traceHiOff, qHiOff, KoalaBear.neg(x0), dp);
            expectedFold = FriWhirCore.friFoldPair(deepLo, deepHi, x0, rt.betas[0]);
        }

        // 4. FRI Rounds 1 .. R-1: Merkle path + consistency with expectedFold + fold to next layer
        uint256 idx = idx0;
        uint256 R = FRI_NUM_ROUNDS;
        unchecked {
            for (uint256 r = 1; r < R; ++r) {
                uint256 depthR = depth0 - r;
                uint256 halfSize = uint256(1) << depthR;
                uint256 cosetIdx = idx % halfSize;

                bytes32 friLeaf = _hashCalldataLimbsLeaf(proof, cursor, 8);
                uint256 y0 = _readExt4Unchecked(proof, cursor);
                uint256 y1 = _readExt4Unchecked(proof, cursor + 16);
                cursor += 32;

                if (
                    !_verifyMerklePathCalldata(
                        friLeaf, cosetIdx, proof, cursor, depthR, rt.friRoots[r - 1]
                    )
                ) {
                    revert FriMerkleFailed(q, r);
                }
                cursor += depthR * 32;

                uint256 openedVal = (idx < halfSize) ? y0 : y1;
                if (openedVal != expectedFold) {
                    revert FriFoldMismatch(q, r, expectedFold, openedVal);
                }

                uint256 xR = KoalaBear.mul(rt.shifts[r], KoalaBear.pow(rt.omegas[r], cosetIdx));
                expectedFold = FriWhirCore.friFoldPair(y0, y1, xR, rt.betas[r]);
                idx = cosetIdx;
            }
        }

        // 5. Final polynomial check at x_final = shift_R * omega_R^idx
        uint256 xFinal = KoalaBear.mul(rt.shifts[R], KoalaBear.pow(rt.omegas[R], idx));
        uint256 expectedFinal = FriWhirCore.evalPolyAtBase(rt.finalPoly, xFinal);
        if (expectedFold != expectedFinal) {
            revert FinalPolyMismatch(q, expectedFinal, expectedFold);
        }

        return cursor;
    }

    /// @notice Factored degree-tightened DEEP evaluation `x * D(x)` directly from calldata.
    function _computeDeepFromCalldata(
        bytes calldata proof,
        uint256 traceOff,
        uint256 qOff,
        uint256 xBase,
        _DeepPrecomp memory dp
    ) private pure returns (uint256) {
        uint256 tComb = 0;
        uint256[27] memory gEven = dp.gammaEven;

        // Linear combination of 27 base-field trace values with Ext4 gamma^(2j) weights
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff
            let a0 := 0
            let a1 := 0
            let a2 := 0
            let a3 := 0
            let src := add(proof.offset, traceOff)
            let gPtr := gEven
            for { let j := 0 } lt(j, 27) { j := add(j, 1) } {
                let tv := shr(224, calldataload(add(src, shl(2, j))))
                let g := mload(add(gPtr, shl(5, j)))
                a0 := add(a0, mul(shr(224, g), tv))
                a1 := add(a1, mul(and(shr(192, g), mask), tv))
                a2 := add(a2, mul(and(shr(160, g), mask), tv))
                a3 := add(a3, mul(and(shr(128, g), mask), tv))
            }
            // Max accumulator <= 27 * (2^31)^2 < 2^67, zero overflow in uint256!
            tComb := or(
                or(shl(224, mod(a0, M)), shl(192, mod(a1, M))),
                or(shl(160, mod(a2, M)), shl(128, mod(a3, M)))
            )
        }

        // Linear combination of 6 Ext4 quotient+mask column values with gamma^(54+k) weights
        uint256 qComb = 0;
        unchecked {
            for (uint256 k = 0; k < QUOTIENT_COLS; ++k) {
                uint256 qv = _readExt4Unchecked(proof, qOff + (k << 4));
                qComb = KoalaBearExt4.add(qComb, KoalaBearExt4.mul(dp.gammaQ[k], qv));
            }
        }

        uint256 xExt = xBase << 224;
        uint256 numZ = KoalaBearExt4.sub(KoalaBearExt4.add(tComb, qComb), dp.sumZConst);
        uint256 numGZ = KoalaBearExt4.sub(KoalaBearExt4.mul(dp.gamma, tComb), dp.sumGZConst);

        // Batch-invert (x - z) and (x - gz) using 1 Ext4 inversion + 3 muls!
        uint256 dZ = KoalaBearExt4.sub(xExt, dp.z);
        uint256 dGZ = KoalaBearExt4.sub(xExt, dp.gz);
        uint256 invProd = KoalaBearExt4.inv(KoalaBearExt4.mul(dZ, dGZ));
        uint256 invDZ = KoalaBearExt4.mul(invProd, dGZ);
        uint256 invDGZ = KoalaBearExt4.mul(invProd, dZ);

        uint256 rawDeep =
            KoalaBearExt4.add(KoalaBearExt4.mul(numZ, invDZ), KoalaBearExt4.mul(numGZ, invDGZ));
        // Audit C-10: multiply by x to tighten deg(D) <= N - 2 (strict deg(T_j), deg(Q_k), deg(M) <= N - 1)
        return KoalaBearExt4.mulBase(rawDeep, xBase);
    }

    /// @notice Validate `numLimbs` big-endian uint32 canonical KoalaBear limbs in calldata and
    ///         compute `keccak256(0x00 || rawBytes)` directly with zero heap allocation.
    function _hashCalldataLimbsLeaf(bytes calldata proof, uint256 offset, uint256 numLimbs)
        private
        pure
        returns (bytes32 digest)
    {
        assembly ("memory-safe") {
            let byteLen := shl(2, numLimbs)
            let src := add(proof.offset, offset)
            let ptr := mload(0x40)
            mstore8(ptr, 0x00)
            calldatacopy(add(ptr, 1), src, byteLen)

            // Validate every 32-bit limb < 0x7f000001 (Audit S-01 / C-11: exact FieldElementOutOfRange selector 0xaf036cfb)
            let modulus := 0x7f000001
            for { let i := 0 } lt(i, byteLen) { i := add(i, 4) } {
                let v := shr(224, calldataload(add(src, i)))
                if iszero(lt(v, modulus)) {
                    mstore(0x00, 0xaf036cfb00000000000000000000000000000000000000000000000000000000)
                    mstore(0x04, v)
                    revert(0x00, 0x24)
                }
            }

            digest := keccak256(ptr, add(byteLen, 1))
        }
    }

    /// @notice Verify a 32-byte Keccak Merkle path directly from calldata with domain separator 0x01.
    function _verifyMerklePathCalldata(
        bytes32 leafHash,
        uint256 index,
        bytes calldata proof,
        uint256 pathOffset,
        uint256 depth,
        bytes32 expectedRoot
    ) private pure returns (bool ok) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x01)
            let cur := leafHash
            let idx := index
            let src := add(proof.offset, pathOffset)
            let end := add(src, shl(5, depth))
            for { } lt(src, end) { src := add(src, 32) } {
                let sib := calldataload(src)
                switch and(idx, 1)
                case 0 {
                    mstore(add(ptr, 1), cur)
                    mstore(add(ptr, 33), sib)
                }
                default {
                    mstore(add(ptr, 1), sib)
                    mstore(add(ptr, 33), cur)
                }
                cur := keccak256(ptr, 65)
                idx := shr(1, idx)
            }
            ok := eq(cur, expectedRoot)
        }
    }

    function _readBytes32(bytes calldata data, uint256 offset) private pure returns (bytes32 out) {
        assembly ("memory-safe") {
            out := calldataload(add(data.offset, offset))
        }
    }

    function _readUint32(bytes calldata data, uint256 offset) private pure returns (uint256 out) {
        assembly ("memory-safe") {
            out := shr(224, calldataload(add(data.offset, offset)))
        }
    }

    function _readExt4(bytes calldata data, uint256 offset) private pure returns (uint256 packed) {
        assembly ("memory-safe") {
            packed := and(calldataload(add(data.offset, offset)), not(sub(shl(128, 1), 1)))
        }
        KoalaBearExt4.validate(packed);
    }

    function _readExt4Unchecked(bytes calldata data, uint256 offset)
        private
        pure
        returns (uint256 packed)
    {
        assembly ("memory-safe") {
            packed := and(calldataload(add(data.offset, offset)), not(sub(shl(128, 1), 1)))
        }
    }

    function _isInTraceDomain(uint256 z) private pure returns (bool) {
        uint256 cur = z;
        unchecked {
            for (uint256 i = 0; i < LOG_TRACE_LEN; ++i) {
                cur = KoalaBearExt4.square(cur);
            }
        }
        return cur == KoalaBearExt4.ONE;
    }

    function _isInLdeDomain(uint256 pt) private view returns (bool) {
        uint256 cur = KoalaBearExt4.mulBase(pt, INV_DOMAIN_SHIFT);
        uint256 logLde = LOG_LDE_LEN;
        unchecked {
            for (uint256 i = 0; i < logLde; ++i) {
                cur = KoalaBearExt4.square(cur);
            }
        }
        return cur == KoalaBearExt4.ONE;
    }
}
