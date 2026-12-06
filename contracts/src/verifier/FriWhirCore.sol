// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";
import { KoalaBearExt4 } from "./KoalaBearExt4.sol";
import { KeccakTranscript } from "./KeccakTranscript.sol";
import { KeccakMerkleVerifier } from "./KeccakMerkleVerifier.sol";

/// @title FriWhirCore
/// @notice Core hash-based FRI and WHIR polynomial commitment verification primitives
///         over KoalaBear and its quartic extension KoalaBearExt4.
/// @dev Zero elliptic curves, zero pairings; pure Keccak-256 + KoalaBearExt4 arithmetic.
library FriWhirCore {
    using KeccakTranscript for KeccakTranscript.State;

    error InvalidSumcheckLength(uint256 expected, uint256 actual);
    error InvalidPowWitness();
    error InvalidFriRoundCount(uint256 expected, uint256 actual);
    error InvalidQueryCount(uint256 expected, uint256 actual);
    error MerkleVerificationFailed(uint256 round, bytes32 expected, bytes32 actual);
    error FriFoldMismatch(uint256 round, uint256 queryIdx, uint256 expected, uint256 actual);
    error FinalPolyMismatch(uint256 queryIdx, uint256 expected, uint256 actual);
    error FinalPolyDegreeTooHigh(uint256 maxLen, uint256 actualLen);
    error InvalidDomainLogSize(uint256 logSize);
    error InvalidMerklePathLength(uint256 expected, uint256 actual);

    /// @notice Parameters for a standalone radix-2 FRI low-degree test.
    struct FriConfig {
        uint256 logDomainSize; // log2(|D_0|)
        uint256 logBlowup; // log2(rate^{-1})
        uint256 numRounds; // number of folding rounds (each halves domain size)
        uint256 numQueries; // number of query openings
        uint256 powBits; // optional PoW grinding bits before sampling queries
        uint256 effectiveDigestBytes; // 20 or 32
        uint256 domainShift; // coset shift g_shift in KoalaBear (e.g., 3)
    }

    /// @notice A single query opening across all FRI folding rounds.
    struct FriQueryProof {
        // Pair of sibling evaluations (f_r(x), f_r(-x)) at each round r in [0..numRounds-1]
        uint256[] evalsLo;
        uint256[] evalsHi;
        // Authentication paths for each round r in [0..numRounds-1] (index = idx % (D_r / 2))
        bytes32[][] merklePaths;
    }

    /// @notice Complete standalone FRI proof for an oracle committed at `initialRoot`.
    struct FriProof {
        bytes32[] layerRoots; // length == numRounds - 1 (layers 1..numRounds-1; layer 0 is initialRoot)
        uint256[] finalPolyCoeffs; // coefficients in Ext4 of the final low-degree polynomial
        uint256 powWitness;
        FriQueryProof[] queries;
    }

    /// @notice Radix-2 FRI fold of a coset pair (f(x), f(-x)) at domain point `x` with challenge `beta`.
    /// @dev Computes:
    ///      f_even(x^2) = (y0 + y1) / 2
    ///      f_odd(x^2)  = (y0 - y1) / (2 * x)
    ///      f_next(x^2) = f_even(x^2) + beta * f_odd(x^2)
    function friFoldPair(uint256 y0, uint256 y1, uint256 x, uint256 beta)
        internal
        pure
        returns (uint256)
    {
        uint256 sum = KoalaBearExt4.add(y0, y1);
        uint256 diff = KoalaBearExt4.sub(y0, y1);
        uint256 invX = KoalaBear.inv(x);
        uint256 evenTerm = KoalaBearExt4.mulBase(sum, KoalaBear.INV_TWO);
        uint256 oddScaled = KoalaBearExt4.mulBase(diff, KoalaBear.mul(KoalaBear.INV_TWO, invX));
        return KoalaBearExt4.add(evenTerm, KoalaBearExt4.mul(beta, oddScaled));
    }

    /// @notice Evaluate a univariate Ext4 polynomial in monomial basis at a base-field point `x` using Horner's method.
    function evalPolyAtBase(uint256[] memory coeffs, uint256 x)
        internal
        pure
        returns (uint256 acc)
    {
        uint256 len = coeffs.length;
        if (len == 0) {
            return 0;
        }
        acc = coeffs[len - 1];
        unchecked {
            for (uint256 i = len - 1; i > 0; --i) {
                acc = KoalaBearExt4.add(KoalaBearExt4.mulBase(acc, x), coeffs[i - 1]);
            }
        }
    }

    /// @notice Evaluate a univariate Ext4 polynomial in monomial basis at an Ext4 point `z` using Horner's method.
    function evalPolyAtExt4(uint256[] memory coeffs, uint256 z)
        internal
        pure
        returns (uint256 acc)
    {
        uint256 len = coeffs.length;
        if (len == 0) {
            return 0;
        }
        acc = coeffs[len - 1];
        unchecked {
            for (uint256 i = len - 1; i > 0; --i) {
                acc = KoalaBearExt4.add(KoalaBearExt4.mul(acc, z), coeffs[i - 1]);
            }
        }
    }

    /// @notice Expand a univariate Ext4 point `z` into a multilinear point `[z^(2^(n-1)), ..., z^2, z]`
    ///         (WHIR OOD expansion convention).
    function expandUnivariateExt4(uint256 z, uint256 numVariables)
        internal
        pure
        returns (uint256[] memory point)
    {
        point = new uint256[](numVariables);
        uint256 current = z;
        for (uint256 i = numVariables; i > 0; --i) {
            point[i - 1] = current;
            if (i > 1) {
                current = KoalaBearExt4.square(current);
            }
        }
    }

    /// @notice Verify `numRounds` degree-2 sumcheck rounds (WHIR / Spartan-WHIR convention).
    /// @dev Each round supplies `(c0, c2)` where `c1 = claimedEval - c0`, absorbs both into
    ///      `transcript`, checks optional PoW witness, samples challenge `r`, and updates
    ///      `claimedEval = extrapolate012(c0, c1, c2, r)`.
    function verifySumcheckRounds(
        KeccakTranscript.State memory transcript,
        uint256 claimedEval,
        uint256[] memory polyEvals,
        uint256[] memory powWitnesses,
        uint256 numRounds,
        uint256 powBits
    ) internal pure returns (uint256 updatedEval, uint256[] memory challenges) {
        if (polyEvals.length != numRounds * 2) {
            revert InvalidSumcheckLength(numRounds * 2, polyEvals.length);
        }
        uint256 expectedPow = powBits > 0 ? numRounds : 0;
        if (powWitnesses.length != expectedPow) {
            revert InvalidSumcheckLength(expectedPow, powWitnesses.length);
        }

        KoalaBearExt4.validate(claimedEval);
        updatedEval = claimedEval;
        challenges = new uint256[](numRounds);

        unchecked {
            for (uint256 i = 0; i < numRounds; ++i) {
                uint256 c0 = polyEvals[2 * i];
                uint256 c2 = polyEvals[2 * i + 1];

                transcript.observeExt4(c0);
                transcript.observeExt4(c2);

                if (powBits > 0 && !transcript.checkWitness(powBits, powWitnesses[i])) {
                    revert InvalidPowWitness();
                }

                uint256 r = transcript.sampleExt4();
                challenges[i] = r;
                uint256 c1 = KoalaBearExt4.sub(updatedEval, c0);
                updatedEval = KoalaBearExt4.extrapolate012(c0, c1, c2, r);
            }
        }
    }

    /// @notice Verify a complete standalone radix-2 FRI proof committed at `initialRoot`.
    /// @dev Layer `r` commits to pairs `(f_r(x_j), f_r(-x_j))` at leaf index `j` where
    ///      `x_j = shift_r * omega_r^j`, `shift_r = domainShift^(2^r)`, `omega_r = twoAdicGenerator(logDomainSize - r)`.
    ///      Because `(-x_j) = x_{j + half}`, pairing `(j, j + half)` into one Merkle leaf ensures
    ///      every query opens both siblings with a single Merkle path!
    function verifyFri(
        KeccakTranscript.State memory transcript,
        FriConfig memory cfg,
        bytes32 initialRoot,
        FriProof memory proof
    ) internal pure {
        if (cfg.numRounds == 0 || cfg.logDomainSize < cfg.numRounds + cfg.logBlowup) {
            revert InvalidDomainLogSize(cfg.logDomainSize);
        }
        if (proof.layerRoots.length != cfg.numRounds - 1) {
            revert InvalidFriRoundCount(cfg.numRounds - 1, proof.layerRoots.length);
        }
        uint256 maxFinalPolyLen = uint256(1) << (cfg.logDomainSize - cfg.numRounds - cfg.logBlowup);
        // Audit S-08: require exact canonical finalPolyCoeffs length to prevent trailing-zero transcript grinding
        if (proof.finalPolyCoeffs.length != maxFinalPolyLen) {
            revert FinalPolyDegreeTooHigh(maxFinalPolyLen, proof.finalPolyCoeffs.length);
        }
        if (proof.queries.length != cfg.numQueries) {
            revert InvalidQueryCount(cfg.numQueries, proof.queries.length);
        }

        // Commit phase: absorb layer roots and sample folding challenges beta_r
        bytes32[] memory roots = new bytes32[](cfg.numRounds);
        roots[0] = initialRoot;
        transcript.observeBytes32(initialRoot);

        uint256[] memory betas = new uint256[](cfg.numRounds);
        betas[0] = transcript.sampleExt4();

        unchecked {
            for (uint256 r = 1; r < cfg.numRounds; ++r) {
                bytes32 layerRoot = proof.layerRoots[r - 1];
                roots[r] = layerRoot;
                transcript.observeBytes32(layerRoot);
                betas[r] = transcript.sampleExt4();
            }

            // Absorb final polynomial coefficients
            for (uint256 i = 0; i < proof.finalPolyCoeffs.length; ++i) {
                transcript.observeExt4(proof.finalPolyCoeffs[i]);
            }
        }

        // Optional PoW grinding before query sampling
        if (cfg.powBits > 0 && !transcript.checkWitness(cfg.powBits, proof.powWitness)) {
            revert InvalidPowWitness();
        }

        // Query phase
        uint256 initialHalfLog = cfg.logDomainSize - 1;
        uint256[] memory leafPair = new uint256[](2);

        unchecked {
            for (uint256 q = 0; q < cfg.numQueries; ++q) {
                FriQueryProof memory qp = proof.queries[q];
                if (
                    qp.evalsLo.length != cfg.numRounds || qp.evalsHi.length != cfg.numRounds
                        || qp.merklePaths.length != cfg.numRounds
                ) {
                    revert InvalidFriRoundCount(cfg.numRounds, qp.evalsLo.length);
                }

                // Sample initial coset index in [0, 2^(logDomainSize - 1))
                uint256 idx = transcript.sampleBits(initialHalfLog);
                uint256 curShift = cfg.domainShift;
                uint256 expectedFold = 0;

                for (uint256 r = 0; r < cfg.numRounds; ++r) {
                    uint256 curLogSize = cfg.logDomainSize - r;
                    uint256 halfSize = uint256(1) << (curLogSize - 1);
                    uint256 cosetIdx = idx % halfSize;

                    uint256 y0 = KoalaBearExt4.validate(qp.evalsLo[r]);
                    uint256 y1 = KoalaBearExt4.validate(qp.evalsHi[r]);

                    // Audit S-02 / C-07: enforce exact Merkle authentication path depth to prevent commitment equivocation
                    uint256 expectedDepth = curLogSize - 1;
                    if (qp.merklePaths[r].length != expectedDepth) {
                        revert InvalidMerklePathLength(expectedDepth, qp.merklePaths[r].length);
                    }

                    // Verify Merkle inclusion of leaf pair (y0, y1) at `cosetIdx`
                    leafPair[0] = y0;
                    leafPair[1] = y1;
                    bytes32 leafHash =
                        KeccakMerkleVerifier.hashLeafExt4(leafPair, cfg.effectiveDigestBytes);
                    if (
                        !KeccakMerkleVerifier.verifySinglePath(
                            leafHash, cosetIdx, qp.merklePaths[r], roots[r], cfg.effectiveDigestBytes
                        )
                    ) {
                        revert MerkleVerificationFailed(r, roots[r], leafHash);
                    }

                    // For rounds r > 0, check folding consistency against previous round
                    if (r > 0) {
                        uint256 openedVal = (idx < halfSize) ? y0 : y1;
                        if (openedVal != expectedFold) {
                            revert FriFoldMismatch(r, q, expectedFold, openedVal);
                        }
                    }

                    // Compute x = curShift * omega_r^cosetIdx and fold (y0, y1)
                    uint256 omega = KoalaBear.twoAdicGenerator(curLogSize);
                    uint256 x = KoalaBear.mul(curShift, KoalaBear.pow(omega, cosetIdx));
                    expectedFold = friFoldPair(y0, y1, x, betas[r]);

                    // Advance to next layer domain: x -> x^2
                    idx = cosetIdx;
                    curShift = KoalaBear.square(curShift);
                }

                // Final layer consistency check: expectedFold == P_final(x_final)
                uint256 finalLogSize = cfg.logDomainSize - cfg.numRounds;
                uint256 finalOmega = KoalaBear.twoAdicGenerator(finalLogSize);
                uint256 xFinal = KoalaBear.mul(curShift, KoalaBear.pow(finalOmega, idx));
                uint256 expectedFinal = evalPolyAtBase(proof.finalPolyCoeffs, xFinal);
                if (expectedFold != expectedFinal) {
                    revert FinalPolyMismatch(q, expectedFinal, expectedFold);
                }
            }
        }
    }
}
