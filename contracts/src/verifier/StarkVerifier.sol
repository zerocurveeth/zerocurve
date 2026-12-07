// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { IStarkVerifier } from "../interfaces/IStarkVerifier.sol";
import { KoalaBear } from "./KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "./KoalaBearExt6.sol";
import { KeccakTranscript } from "./KeccakTranscript.sol";
import { FriWhirCore } from "./FriWhirCore.sol";
import { Poseidon2Air } from "./Poseidon2Air.sol";

/// @title StarkVerifier
/// @notice Mainnet-grade curve-free Ethereum L1 Solidity ZK-STARK verifier implementing `IStarkVerifier`
///         for ZeroCurve v0.2's Depth-20 Poseidon2-KoalaBear16 Privacy Pool over F_{p^6}.
/// @dev ZERO BN254, ZERO elliptic curves, ZERO mock checks.
///      Features:
///      - Sextic cyclotomic challenge field F_{p^6} = F_p[X]/(X^6 - X^3 + 1) over KoalaBear
///      - Full config transcript binding (R2-04): all 8 verifier config constants absorbed before public inputs
///      - Pole-free degree-tightened DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (R2-03, closes 1/X pole)
///      - Strict Johnson constructor floor `(friNumQueries * logBlowup + 2 * friPowBits) >= 200` (OPUS-07)
///      - Davies-Meyer feed-forward Merkle & nullifier hashes + 2-perm commitment sponge (`Poseidon2Air`)
///      - Full 3-layer ZK blinding (288 trace rows + 5 overlapping quotient chunks + dedicated FRI mask M(X))
///      - Full OOD domain exclusion (`z == 0`, `z in H`, `z in D_0`, `g*z in D_0`, Audit C-05)
///      - RFC-6962 `0x00`/`0x01` 32-byte Keccak Merkle decommitments + PoW grinding + strict range checks
///      Default v0.2 Mainnet / L1-P2P profile:
///        LOG_TRACE_LEN=10 (N=1024), LOG_BLOWUP=5 (rate 1/32, |D_0|=32768),
///        FRI_NUM_ROUNDS=7 (final poly len=8), FRI_NUM_QUERIES=33, FRI_POW_BITS=20, EXT_DEGREE=6
///        (101.87-bit strict proven BCIKS20 / 102.50-bit Johnson query+PoW / 173.55-bit conjectured;
///         124,124 B proof, ~124,524 B signed EIP-1559 RLP tx < 131,072 B DevP2P 128 KiB cap).
contract StarkVerifier is IStarkVerifier {
    using KeccakTranscript for KeccakTranscript.State;

    bytes public constant DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2";

    uint32 public constant override MERKLE_TREE_LEVELS = Poseidon2Air.MERKLE_DEPTH; // 20
    uint256 public constant LOG_TRACE_LEN = Poseidon2Air.LOG_TRACE_LEN; // 10
    uint256 public constant TRACE_WIDTH = Poseidon2Air.TRACE_WIDTH; // 27
    uint256 public constant QUOTIENT_CHUNKS = Poseidon2Air.QUOTIENT_CHUNKS; // 5
    uint256 public constant QUOTIENT_COLS = Poseidon2Air.QUOTIENT_COLS; // 6 (Q_0..Q_4 + M)
    uint256 public constant EXT_DEGREE = KoalaBearExt6.DEGREE; // 6
    uint256 public constant EXT_BYTES = KoalaBearExt6.EXT_BYTES; // 24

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
        Ext6 z;
        Ext6 gz;
        Ext6 gamma;
        Ext6 lambdaDeg; // non-zero R2-03 degree-tightening challenge for (1 + lambdaDeg * X) * D(X)
        Ext6[27] gammaEven; // gamma^(2*j) for j=0..26
        Ext6[6] gammaQ; // gamma^(2*27 + k) for k=0..5 (Q_0..Q_4 + FRI mask M)
        Ext6 sumZConst; // sum_j gamma^(2j)*T_j(z) + sum_k gamma^(54+k)*QCol_k(z)
        Ext6 sumGZConst; // sum_j gamma^(2j+1)*T_j(gz)
    }

    struct _FriRuntime {
        bytes32 traceRoot;
        bytes32 quotientRoot;
        bytes32[] friRoots; // length FRI_NUM_ROUNDS - 1 (rounds 1..R-1)
        Ext6[] betas; // length FRI_NUM_ROUNDS
        Ext6[] finalPoly; // length FINAL_POLY_LEN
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
        // OPUS-07: Strict >= 100-bit proven Johnson query+PoW floor: (q * logBlowup + 2 * powBits) >= 200
        if (
            logTraceLen != LOG_TRACE_LEN || logBlowup == 0
                || LOG_TRACE_LEN + logBlowup > KoalaBear.TWO_ADICITY || friNumRounds < 2
                || friNumRounds > LOG_TRACE_LEN || friNumQueries == 0 || friPowBits == 0
                || friPowBits > 28 || (friNumQueries * logBlowup + 2 * friPowBits) < 200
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

        // Compute exact fixed compact binary proof length (24 bytes per Ext6):
        // Header: traceRoot(32) + quotientRoot(32) + traceOodCurr(27*24) + traceOodNext(27*24)
        //         + qOod(6*24) + friRoots((R-1)*32) + finalPoly(finalLen*24) + powWitness(4)
        uint256 headerBytes =
            64 + (TRACE_WIDTH * 2 + QUOTIENT_COLS) * EXT_BYTES + (friNumRounds - 1) * 32
                + finalLen * EXT_BYTES + 4;

        // Per query:
        // - traceRowLo(27*4) + traceRowHi(27*4) + tracePath((logLde-1)*32)
        // - qRowLo(6*24) + qRowHi(6*24) + qPath((logLde-1)*32)
        // - for r=1..R-1: evalLo(24) + evalHi(24) + friPath((logLde-1-r)*32)
        uint256 depth0 = logLde - 1;
        uint256 perQuery =
            (TRACE_WIDTH * 8) + (depth0 * 32) + (QUOTIENT_COLS * 2 * EXT_BYTES) + (depth0 * 32);
        unchecked {
            for (uint256 r = 1; r < friNumRounds; ++r) {
                perQuery += (2 * EXT_BYTES) + (depth0 - r) * 32;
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

        // 1. Initialize transcript, bind ALL 8 verifier config constants (R2-04), then absorb all 7 public inputs
        KeccakTranscript.State memory tr = KeccakTranscript.init(DOMAIN_SEPARATOR);
        _absorbConfig(tr);
        _absorbPublicInputs(tr, publicInputs);

        uint256 cursor = 0;
        _FriRuntime memory rt;

        // 2. Trace root -> alpha
        rt.traceRoot = _readBytes32(proof, cursor);
        cursor += 32;
        tr.observeBytes32(rt.traceRoot);
        Ext6 alpha = tr.sampleExt6();

        // 3. Quotient+Mask root -> OOD point z (Audit C-05: reject 0, H, D_0, and g^-1 * D_0)
        rt.quotientRoot = _readBytes32(proof, cursor);
        cursor += 32;
        tr.observeBytes32(rt.quotientRoot);
        Ext6 z = tr.sampleExt6();
        if (
            Ext6.unwrap(z) == 0 || _isInTraceDomain(z) || _isInLdeDomain(z)
                || _isInLdeDomain(KoalaBearExt6.mulBase(z, Poseidon2Air.G_TRACE))
        ) {
            revert InvalidOodPoint(Ext6.unwrap(z));
        }

        // 4. Read & observe OOD evaluations T(z), T(g*z), Q_0..Q_4(z), M(z)
        Ext6[27] memory traceOodCurr;
        Ext6[27] memory traceOodNext;
        Ext6[6] memory qOod;
        unchecked {
            for (uint256 i = 0; i < TRACE_WIDTH; ++i) {
                Ext6 v = _readExt6(proof, cursor);
                cursor += EXT_BYTES;
                tr.observeExt6(v);
                traceOodCurr[i] = v;
            }
            for (uint256 i = 0; i < TRACE_WIDTH; ++i) {
                Ext6 v = _readExt6(proof, cursor);
                cursor += EXT_BYTES;
                tr.observeExt6(v);
                traceOodNext[i] = v;
            }
            for (uint256 i = 0; i < QUOTIENT_COLS; ++i) {
                Ext6 v = _readExt6(proof, cursor);
                cursor += EXT_BYTES;
                tr.observeExt6(v);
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
            (Ext6 airEval, Ext6 quotientCheck) =
                Poseidon2Air.evaluateConstraintsAtOod(traceOodCurr, traceOodNext, qOod, ctx, z, alpha);
            if (Ext6.unwrap(airEval) != Ext6.unwrap(quotientCheck)) {
                revert AirConstraintMismatch(Ext6.unwrap(quotientCheck), Ext6.unwrap(airEval));
            }
        }

        // 6. Sample DEEP batching challenge gamma & non-zero degree-tightening challenge lambdaDeg (R2-03)
        Ext6 gamma = tr.sampleExt6();
        Ext6 lambdaDeg = tr.sampleExt6();
        while (Ext6.unwrap(lambdaDeg) == 0) {
            lambdaDeg = tr.sampleExt6();
        }
        _DeepPrecomp memory dp =
            _buildDeepPrecomp(z, gamma, lambdaDeg, traceOodCurr, traceOodNext, qOod);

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

    function _absorbConfig(KeccakTranscript.State memory tr) private view {
        tr.observeUint256(LOG_TRACE_LEN);
        tr.observeUint256(LOG_BLOWUP);
        tr.observeUint256(FRI_NUM_ROUNDS);
        tr.observeUint256(FRI_NUM_QUERIES);
        tr.observeUint256(FRI_POW_BITS);
        tr.observeUint256(EFFECTIVE_DIGEST_BYTES);
        tr.observeUint256(DOMAIN_SHIFT);
        tr.observeUint256(EXT_DEGREE);
    }

    function _absorbPublicInputs(KeccakTranscript.State memory tr, PublicInputs calldata pub)
        private
        pure
    {
        Poseidon2Air.unpackCanonicalDigestToExt6(pub.root);
        Poseidon2Air.unpackCanonicalDigestToExt6(pub.nullifierHash);

        tr.observeBytes32(pub.root);
        tr.observeBytes32(pub.nullifierHash);
        tr.observeAddress(pub.recipient);
        tr.observeAddress(pub.relayer);
        tr.observeUint256(pub.fee);
        tr.observeUint256(pub.chainId);
        tr.observeAddress(pub.poolAddress);
    }

    function _buildDeepPrecomp(
        Ext6 z,
        Ext6 gamma,
        Ext6 lambdaDeg,
        Ext6[27] memory traceOodCurr,
        Ext6[27] memory traceOodNext,
        Ext6[6] memory qOod
    ) private pure returns (_DeepPrecomp memory dp) {
        dp.z = z;
        dp.gz = KoalaBearExt6.mulBase(z, Poseidon2Air.G_TRACE);
        dp.gamma = gamma;
        dp.lambdaDeg = lambdaDeg;

        Ext6 gammaSq = KoalaBearExt6.square(gamma);
        Ext6 gEven = KoalaBearExt6.ONE;
        Ext6 sumZ = KoalaBearExt6.ZERO;
        Ext6 sumGZ = KoalaBearExt6.ZERO;

        unchecked {
            for (uint256 j = 0; j < TRACE_WIDTH; ++j) {
                dp.gammaEven[j] = gEven;
                sumZ = KoalaBearExt6.add(sumZ, KoalaBearExt6.mul(gEven, traceOodCurr[j]));
                Ext6 gOdd = KoalaBearExt6.mul(gEven, gamma);
                sumGZ = KoalaBearExt6.add(sumGZ, KoalaBearExt6.mul(gOdd, traceOodNext[j]));
                gEven = KoalaBearExt6.mul(gEven, gammaSq);
            }
            Ext6 gCur = gEven; // gamma^(2 * 27)
            for (uint256 k = 0; k < QUOTIENT_COLS; ++k) {
                dp.gammaQ[k] = gCur;
                sumZ = KoalaBearExt6.add(sumZ, KoalaBearExt6.mul(gCur, qOod[k]));
                gCur = KoalaBearExt6.mul(gCur, gamma);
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
        rt.betas = new Ext6[](R);
        rt.finalPoly = new Ext6[](FINAL_POLY_LEN);
        rt.omegas = new uint256[](R + 1);
        rt.shifts = new uint256[](R + 1);

        // Round 0 folding challenge beta_0 (binds directly to DEEP oracle from trace+quotient+mask+OOD+gamma+lambdaDeg)
        rt.betas[0] = tr.sampleExt6();

        unchecked {
            for (uint256 r = 1; r < R; ++r) {
                bytes32 layerRoot = _readBytes32(proof, cursor);
                cursor += 32;
                rt.friRoots[r - 1] = layerRoot;
                tr.observeBytes32(layerRoot);
                rt.betas[r] = tr.sampleExt6();
            }
            for (uint256 i = 0; i < FINAL_POLY_LEN; ++i) {
                Ext6 c = _readExt6(proof, cursor);
                cursor += EXT_BYTES;
                tr.observeExt6(c);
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

        // 2. Quotient+Mask coset pair (12 Ext6 = 72 x uint32 = 288 bytes) + Merkle path (depth0 x 32 bytes)
        uint256 qLoOff = cursor;
        uint256 qHiOff = cursor + 144;
        bytes32 qLeaf = _hashCalldataLimbsLeaf(proof, qLoOff, 72);
        cursor += 288;
        if (!_verifyMerklePathCalldata(qLeaf, idx0, proof, cursor, depth0, rt.quotientRoot)) {
            revert QuotientMerkleFailed(q);
        }
        cursor += depth0 * 32;

        // 3. Recompute pole-free degree-tightened DEEP evaluations `(1 + lambdaDeg * X) * D(X)` at x and -x,
        //    then execute FRI Round 0 fold!
        uint256 x0 = KoalaBear.mul(rt.shifts[0], KoalaBear.pow(rt.omegas[0], idx0));
        Ext6 expectedFold;
        {
            Ext6 deepLo = _computeDeepFromCalldata(proof, traceLoOff, qLoOff, x0, dp);
            Ext6 deepHi =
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

                bytes32 friLeaf = _hashCalldataLimbsLeaf(proof, cursor, 12);
                Ext6 y0 = _readExt6Unchecked(proof, cursor);
                Ext6 y1 = _readExt6Unchecked(proof, cursor + EXT_BYTES);
                cursor += 2 * EXT_BYTES;

                if (
                    !_verifyMerklePathCalldata(
                        friLeaf, cosetIdx, proof, cursor, depthR, rt.friRoots[r - 1]
                    )
                ) {
                    revert FriMerkleFailed(q, r);
                }
                cursor += depthR * 32;

                Ext6 openedVal = (idx < halfSize) ? y0 : y1;
                if (Ext6.unwrap(openedVal) != Ext6.unwrap(expectedFold)) {
                    revert FriFoldMismatch(q, r, Ext6.unwrap(expectedFold), Ext6.unwrap(openedVal));
                }

                uint256 xR = KoalaBear.mul(rt.shifts[r], KoalaBear.pow(rt.omegas[r], cosetIdx));
                expectedFold = FriWhirCore.friFoldPair(y0, y1, xR, rt.betas[r]);
                idx = cosetIdx;
            }
        }

        // 5. Final polynomial check at x_final = shift_R * omega_R^idx
        uint256 xFinal = KoalaBear.mul(rt.shifts[R], KoalaBear.pow(rt.omegas[R], idx));
        Ext6 expectedFinal = FriWhirCore.evalPolyAtBase(rt.finalPoly, xFinal);
        if (Ext6.unwrap(expectedFold) != Ext6.unwrap(expectedFinal)) {
            revert FinalPolyMismatch(q, Ext6.unwrap(expectedFinal), Ext6.unwrap(expectedFold));
        }

        return cursor;
    }

    /// @notice Factored pole-free degree-tightened DEEP evaluation `(1 + lambdaDeg * x) * D(x)` directly from calldata.
    function _computeDeepFromCalldata(
        bytes calldata proof,
        uint256 traceOff,
        uint256 qOff,
        uint256 xBase,
        _DeepPrecomp memory dp
    ) private pure returns (Ext6) {
        Ext6 tComb;
        Ext6[27] memory gEven = dp.gammaEven;

        // Linear combination of 27 base-field trace values with Ext6 gamma^(2j) weights
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff
            let a0 := 0
            let a1 := 0
            let a2 := 0
            let a3 := 0
            let a4 := 0
            let a5 := 0
            let src := add(proof.offset, traceOff)
            let gPtr := gEven
            for { let j := 0 } lt(j, 27) { j := add(j, 1) } {
                let tv := shr(224, calldataload(add(src, shl(2, j))))
                let g := mload(add(gPtr, shl(5, j)))
                a0 := add(a0, mul(and(g, mask), tv))
                a1 := add(a1, mul(and(shr(32, g), mask), tv))
                a2 := add(a2, mul(and(shr(64, g), mask), tv))
                a3 := add(a3, mul(and(shr(96, g), mask), tv))
                a4 := add(a4, mul(and(shr(128, g), mask), tv))
                a5 := add(a5, mul(and(shr(160, g), mask), tv))
            }
            // Max accumulator <= 27 * (2^31)^2 < 2^67, zero overflow in uint256!
            tComb := or(
                or(
                    or(mod(a0, M), shl(32, mod(a1, M))),
                    or(shl(64, mod(a2, M)), shl(96, mod(a3, M)))
                ),
                or(shl(128, mod(a4, M)), shl(160, mod(a5, M)))
            )
        }

        // Linear combination of 6 Ext6 quotient+mask column values with gamma^(54+k) weights
        Ext6 qComb = KoalaBearExt6.ZERO;
        unchecked {
            for (uint256 k = 0; k < QUOTIENT_COLS; ++k) {
                Ext6 qv = _readExt6Unchecked(proof, qOff + k * EXT_BYTES);
                qComb = KoalaBearExt6.add(qComb, KoalaBearExt6.mul(dp.gammaQ[k], qv));
            }
        }

        Ext6 xExt = Ext6.wrap(xBase);
        Ext6 numZ = KoalaBearExt6.sub(KoalaBearExt6.add(tComb, qComb), dp.sumZConst);
        Ext6 numGZ = KoalaBearExt6.sub(KoalaBearExt6.mul(dp.gamma, tComb), dp.sumGZConst);

        // Batch-invert (x - z) and (x - gz) using 1 Ext6 inversion + 3 muls!
        Ext6 dZ = KoalaBearExt6.sub(xExt, dp.z);
        Ext6 dGZ = KoalaBearExt6.sub(xExt, dp.gz);
        Ext6 invProd = KoalaBearExt6.inv(KoalaBearExt6.mul(dZ, dGZ));
        Ext6 invDZ = KoalaBearExt6.mul(invProd, dGZ);
        Ext6 invDGZ = KoalaBearExt6.mul(invProd, dZ);

        Ext6 rawDeep =
            KoalaBearExt6.add(KoalaBearExt6.mul(numZ, invDZ), KoalaBearExt6.mul(numGZ, invDGZ));
        // R2-03: multiply by (1 + lambdaDeg * x) to tighten deg(D) <= N - 2 without introducing a 1/X pole!
        Ext6 degFactor = KoalaBearExt6.add(KoalaBearExt6.ONE, KoalaBearExt6.mulBase(dp.lambdaDeg, xBase));
        return KoalaBearExt6.mul(rawDeep, degFactor);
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

    function _readExt6(bytes calldata data, uint256 offset) private pure returns (Ext6 packed) {
        packed = _readExt6Unchecked(data, offset);
        KoalaBearExt6.validate(packed);
    }

    /// @dev Decode 24 big-endian wire bytes (6 x u32 BE) into low-192-bit packed Ext6 layout.
    function _readExt6Unchecked(bytes calldata data, uint256 offset)
        private
        pure
        returns (Ext6 packed)
    {
        assembly ("memory-safe") {
            let w := calldataload(add(data.offset, offset))
            let mask := 0xffffffff
            packed := or(
                or(
                    or(shr(224, w), shl(32, and(shr(192, w), mask))),
                    or(shl(64, and(shr(160, w), mask)), shl(96, and(shr(128, w), mask)))
                ),
                or(shl(128, and(shr(96, w), mask)), shl(160, and(shr(64, w), mask)))
            )
        }
    }

    function _isInTraceDomain(Ext6 z) private pure returns (bool) {
        Ext6 cur = z;
        unchecked {
            for (uint256 i = 0; i < LOG_TRACE_LEN; ++i) {
                cur = KoalaBearExt6.square(cur);
            }
        }
        return Ext6.unwrap(cur) == Ext6.unwrap(KoalaBearExt6.ONE);
    }

    function _isInLdeDomain(Ext6 pt) private view returns (bool) {
        Ext6 cur = KoalaBearExt6.mulBase(pt, INV_DOMAIN_SHIFT);
        uint256 logLde = LOG_LDE_LEN;
        unchecked {
            for (uint256 i = 0; i < logLde; ++i) {
                cur = KoalaBearExt6.square(cur);
            }
        }
        return Ext6.unwrap(cur) == Ext6.unwrap(KoalaBearExt6.ONE);
    }
}
