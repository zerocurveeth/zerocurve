// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";
import { KoalaBearExt4 } from "./KoalaBearExt4.sol";
import { KeccakTranscript } from "./KeccakTranscript.sol";
import { KeccakMerkleVerifier } from "./KeccakMerkleVerifier.sol";
import { FriWhirCore } from "./FriWhirCore.sol";

/// @title WhirVerifier
/// @notice Pure hash-based (Keccak-256) WHIR multilinear polynomial commitment verifier
///         over KoalaBear and its quartic extension KoalaBearExt4.
/// @dev Zero elliptic curves, zero external dependencies, modular and EIP-170 compliant.
library WhirVerifier {
    using KeccakTranscript for KeccakTranscript.State;

    error CommitmentMismatch(bytes32 expected, bytes32 actual);
    error RoundCountMismatch(uint256 expected, uint256 actual);
    error StatementMismatch();
    error OodAnswerCountMismatch(uint256 expected, uint256 actual);
    error QueryLengthMismatch(uint256 expected, uint256 actual);
    error MerkleRootMismatch(bytes32 expected, bytes32 actual);
    error InvalidPowWitness();
    error FinalPolyLengthMismatch(uint256 expected, uint256 actual);
    error FinalStirMismatch(uint256 index, uint256 expected, uint256 actual);
    error FinalConstraintMismatch(uint256 expected, uint256 actual);
    error RandomnessCountMismatch(uint256 expected, uint256 actual);

    struct RoundConfig {
        uint256 powBits;
        uint256 foldingPowBits;
        uint256 numQueries;
        uint256 oodSamples;
        uint256 numVariables;
        uint256 foldingFactor;
        uint256 domainSize;
        uint256 foldedDomainGen;
    }

    struct Config {
        uint256 numVariables;
        uint256 commitmentOodSamples;
        uint256 initialFoldingFactor;
        uint256 initialFoldingPowBits;
        uint256 finalSumcheckRounds;
        uint256 effectiveDigestBytes;
        uint256[] fsPattern;
        RoundConfig[] rounds;
        RoundConfig finalRound;
    }

    struct Statement {
        uint256[][] points;
        uint256[] evaluations;
    }

    struct RoundProof {
        bytes32 commitment;
        uint256[] oodAnswers;
        uint256 powWitness;
        uint256[] queryValues; // flattened: numUniqueQueries * (1 << prevFoldingFactor)
        bytes32[] queryDecommitments;
        uint256[] sumcheckPolyEvals;
        uint256[] sumcheckPowWitnesses;
    }

    struct Proof {
        bytes32 initialCommitment;
        uint256[] initialOodAnswers;
        uint256[] initialSumcheckPolyEvals;
        uint256[] initialSumcheckPowWitnesses;
        RoundProof[] rounds;
        uint256[] finalPoly;
        uint256 finalPowWitness;
        uint256[] finalQueryValues;
        bytes32[] finalQueryDecommitments;
        uint256[] finalSumcheckPolyEvals;
        uint256[] finalSumcheckPowWitnesses;
    }

    struct _ConstraintRecord {
        uint256 challenge;
        uint256 numVariables;
        uint256[][] eqPoints;
        uint256[] selVars;
    }

    struct _VerifyState {
        bytes32 prevRoot;
        uint256 claimedEval;
        uint256[] allRandomness;
        uint256 randCursor;
        uint256 prevFoldingFactor;
        uint256 prevRandStart;
        uint256 prevDomainSize;
        uint256 prevFoldedDomainGen;
        bool prevIsBase;
    }

    /// @notice Verify a WHIR opening proof against `expectedCommitment` and `statement`,
    ///         continuing from an existing Fiat-Shamir `transcript` (which may already have
    ///         absorbed application public inputs).
    function verify(
        KeccakTranscript.State memory transcript,
        Config memory cfg,
        bytes32 expectedCommitment,
        Statement memory statement,
        Proof memory proof
    ) internal pure {
        if (statement.points.length != statement.evaluations.length) {
            revert StatementMismatch();
        }
        if (proof.rounds.length != cfg.rounds.length) {
            revert RoundCountMismatch(cfg.rounds.length, proof.rounds.length);
        }
        if (proof.initialCommitment != expectedCommitment) {
            revert CommitmentMismatch(expectedCommitment, proof.initialCommitment);
        }

        // Observe WHIR config domain separation pattern
        unchecked {
            for (uint256 i = 0; i < cfg.fsPattern.length; ++i) {
                transcript.observeBase(cfg.fsPattern[i]);
            }
        }

        // Validate statement points & evaluations
        for (uint256 i = 0; i < statement.points.length; ++i) {
            if (statement.points[i].length != cfg.numVariables) {
                revert StatementMismatch();
            }
            KoalaBearExt4.validate(statement.evaluations[i]);
            for (uint256 j = 0; j < cfg.numVariables; ++j) {
                KoalaBearExt4.validate(statement.points[i][j]);
            }
        }

        _ConstraintRecord[] memory constraints = new _ConstraintRecord[](cfg.rounds.length + 1);
        _VerifyState memory st;
        st.allRandomness = new uint256[](cfg.numVariables);
        st.prevRoot = proof.initialCommitment;
        st.prevIsBase = true;
        st.prevFoldingFactor = cfg.initialFoldingFactor;

        // Initial commitment + OOD samples
        (uint256[][] memory initOodPts, uint256[] memory initOodEvals) = _parseCommitment(
            transcript,
            proof.initialCommitment,
            proof.initialOodAnswers,
            cfg.numVariables,
            cfg.commitmentOodSamples
        );

        {
            uint256 gamma0 = transcript.sampleExt4();
            uint256 totalEq = statement.points.length + initOodPts.length;
            uint256[][] memory allInitPts = new uint256[][](totalEq);
            uint256[] memory allInitEvals = new uint256[](totalEq);
            unchecked {
                for (uint256 i = 0; i < statement.points.length; ++i) {
                    allInitPts[i] = statement.points[i];
                    allInitEvals[i] = statement.evaluations[i];
                }
                for (uint256 i = 0; i < initOodPts.length; ++i) {
                    allInitPts[statement.points.length + i] = initOodPts[i];
                    allInitEvals[statement.points.length + i] = initOodEvals[i];
                }
            }
            st.claimedEval = _hornerCombine(gamma0, allInitEvals);
            constraints[0] = _ConstraintRecord({
                challenge: gamma0,
                numVariables: cfg.numVariables,
                eqPoints: allInitPts,
                selVars: new uint256[](0)
            });
        }

        // Initial sumcheck
        st.prevRandStart = st.randCursor;
        _runSumcheck(
            transcript,
            st,
            proof.initialSumcheckPolyEvals,
            proof.initialSumcheckPowWitnesses,
            cfg.initialFoldingFactor,
            cfg.initialFoldingPowBits
        );

        // Intermediate WHIR rounds
        for (uint256 r = 0; r < cfg.rounds.length; ++r) {
            if (cfg.rounds[r].numVariables > cfg.numVariables) {
                revert StatementMismatch();
            }
            constraints[r + 1] = _verifyRound(transcript, cfg, st, cfg.rounds[r], proof.rounds[r]);
        }

        // Final polynomial observation
        uint256 expectedFinalLen = uint256(1) << cfg.finalSumcheckRounds;
        if (proof.finalPoly.length != expectedFinalLen) {
            revert FinalPolyLengthMismatch(expectedFinalLen, proof.finalPoly.length);
        }
        unchecked {
            for (uint256 i = 0; i < expectedFinalLen; ++i) {
                transcript.observeExt4(proof.finalPoly[i]);
            }
        }

        // Final STIR queries against finalPoly
        _verifyFinalStir(transcript, cfg, st, proof);

        // Final sumcheck (Audit C-06: honor cfg.finalRound.foldingPowBits instead of hardcoded 0)
        uint256 finalRandStart = st.randCursor;
        _runSumcheck(
            transcript,
            st,
            proof.finalSumcheckPolyEvals,
            proof.finalSumcheckPowWitnesses,
            cfg.finalSumcheckRounds,
            cfg.finalRound.foldingPowBits
        );

        if (st.randCursor != cfg.numVariables) {
            revert RandomnessCountMismatch(cfg.numVariables, st.randCursor);
        }

        // Final weight * finalPoly evaluation check (Audit C-06: consistent monomial/coefficient basis)
        uint256 weightsEval = _evaluateAllConstraints(constraints, st.allRandomness);
        uint256[] memory finalPoint = new uint256[](cfg.finalSumcheckRounds);
        unchecked {
            for (uint256 i = 0; i < cfg.finalSumcheckRounds; ++i) {
                finalPoint[i] = st.allRandomness[finalRandStart + i];
            }
        }
        uint256[] memory finalPolyCopy = new uint256[](expectedFinalLen);
        unchecked {
            for (uint256 i = 0; i < expectedFinalLen; ++i) {
                finalPolyCopy[i] = proof.finalPoly[i];
            }
        }
        uint256 finalVal = KoalaBearExt4.evalMultilinearCoeffs(finalPolyCopy, finalPoint);
        uint256 expectedEval = KoalaBearExt4.mul(weightsEval, finalVal);
        if (st.claimedEval != expectedEval) {
            revert FinalConstraintMismatch(expectedEval, st.claimedEval);
        }
    }

    function _verifyRound(
        KeccakTranscript.State memory transcript,
        Config memory cfg,
        _VerifyState memory st,
        RoundConfig memory rc,
        RoundProof memory rp
    ) private pure returns (_ConstraintRecord memory rec) {
        (uint256[][] memory oodPts, uint256[] memory oodEvals) = _parseCommitment(
            transcript, rp.commitment, rp.oodAnswers, rc.numVariables, rc.oodSamples
        );

        if (rc.powBits > 0 && !transcript.checkWitness(rc.powBits, rp.powWitness)) {
            revert InvalidPowWitness();
        }

        (uint256[] memory selVars, uint256[] memory selEvals) = _verifyStirQueries(
            transcript,
            st,
            rc.domainSize,
            rc.foldedDomainGen,
            rc.numQueries,
            cfg.effectiveDigestBytes,
            rp.queryValues,
            rp.queryDecommitments
        );

        uint256 gamma = transcript.sampleExt4();
        uint256[] memory combinedEvals = new uint256[](oodEvals.length + selEvals.length);
        unchecked {
            for (uint256 i = 0; i < oodEvals.length; ++i) {
                combinedEvals[i] = oodEvals[i];
            }
            for (uint256 i = 0; i < selEvals.length; ++i) {
                combinedEvals[oodEvals.length + i] = selEvals[i];
            }
        }
        st.claimedEval = KoalaBearExt4.add(st.claimedEval, _hornerCombine(gamma, combinedEvals));

        rec = _ConstraintRecord({
            challenge: gamma,
            numVariables: rc.numVariables,
            eqPoints: oodPts,
            selVars: selVars
        });

        st.prevRoot = rp.commitment;
        st.prevIsBase = false;
        st.prevFoldingFactor = rc.foldingFactor;
        st.prevRandStart = st.randCursor;
        st.prevDomainSize = rc.domainSize;
        st.prevFoldedDomainGen = rc.foldedDomainGen;

        _runSumcheck(
            transcript,
            st,
            rp.sumcheckPolyEvals,
            rp.sumcheckPowWitnesses,
            rc.foldingFactor,
            rc.foldingPowBits
        );
    }

    function _verifyFinalStir(
        KeccakTranscript.State memory transcript,
        Config memory cfg,
        _VerifyState memory st,
        Proof memory proof
    ) private pure {
        RoundConfig memory fc = cfg.finalRound;
        if (fc.powBits > 0 && !transcript.checkWitness(fc.powBits, proof.finalPowWitness)) {
            revert InvalidPowWitness();
        }
        if (fc.numQueries == 0) {
            return;
        }

        (uint256[] memory selVars, uint256[] memory selEvals) = _verifyStirQueries(
            transcript,
            st,
            fc.domainSize,
            fc.foldedDomainGen,
            fc.numQueries,
            cfg.effectiveDigestBytes,
            proof.finalQueryValues,
            proof.finalQueryDecommitments
        );

        unchecked {
            for (uint256 i = 0; i < selVars.length; ++i) {
                uint256 polyEval = FriWhirCore.evalPolyAtBase(proof.finalPoly, selVars[i]);
                if (polyEval != selEvals[i]) {
                    revert FinalStirMismatch(i, polyEval, selEvals[i]);
                }
            }
        }
    }

    function _verifyStirQueries(
        KeccakTranscript.State memory transcript,
        _VerifyState memory st,
        uint256 domainSize,
        uint256 foldedDomainGen,
        uint256 numQueries,
        uint256 effectiveDigestBytes,
        uint256[] memory queryValues,
        bytes32[] memory queryDecommitments
    ) private pure returns (uint256[] memory selVars, uint256[] memory selEvals) {
        uint256 foldingFactor = st.prevFoldingFactor;
        uint256 foldedSize = domainSize >> foldingFactor;
        uint256 depth = _log2Strict(foldedSize);

        uint256[] memory rawIndices = new uint256[](numQueries);
        unchecked {
            for (uint256 i = 0; i < numQueries; ++i) {
                rawIndices[i] = transcript.sampleBits(depth);
            }
        }
        uint256[] memory indices = KeccakMerkleVerifier.sortAndUniquify(rawIndices);

        uint256 rowLen = uint256(1) << foldingFactor;
        if (queryValues.length != indices.length * rowLen) {
            revert QueryLengthMismatch(indices.length * rowLen, queryValues.length);
        }

        // Hash each opened row and verify batched Merkle root
        bytes32[] memory leafHashes = new bytes32[](indices.length);
        uint256[] memory rowBuf = new uint256[](rowLen);
        unchecked {
            for (uint256 i = 0; i < indices.length; ++i) {
                uint256 baseOff = i * rowLen;
                for (uint256 j = 0; j < rowLen; ++j) {
                    rowBuf[j] = queryValues[baseOff + j];
                }
                leafHashes[i] = st.prevIsBase
                    ? KeccakMerkleVerifier.hashLeafBase(rowBuf, effectiveDigestBytes)
                    : KeccakMerkleVerifier.hashLeafExt4(rowBuf, effectiveDigestBytes);
            }
        }

        bytes32 computedRoot = KeccakMerkleVerifier.computeRootFromLeafHashes(
            indices, leafHashes, depth, queryDecommitments, effectiveDigestBytes
        );
        bytes32 expectedRoot = effectiveDigestBytes == 32
            ? st.prevRoot
            : bytes32(uint256(st.prevRoot) & (type(uint256).max << ((32 - effectiveDigestBytes) * 8)));
        if (computedRoot != expectedRoot) {
            revert MerkleRootMismatch(expectedRoot, computedRoot);
        }

        // Fold each opened row using the previous round's sumcheck challenges
        uint256[] memory foldPoint = new uint256[](foldingFactor);
        unchecked {
            for (uint256 k = 0; k < foldingFactor; ++k) {
                foldPoint[k] = st.allRandomness[st.prevRandStart + k];
            }
        }

        selVars = new uint256[](indices.length);
        selEvals = new uint256[](indices.length);
        uint256[] memory evalBuf = new uint256[](rowLen);
        unchecked {
            for (uint256 i = 0; i < indices.length; ++i) {
                selVars[i] = KoalaBear.pow(foldedDomainGen, indices[i]);
                uint256 baseOff = i * rowLen;
                for (uint256 j = 0; j < rowLen; ++j) {
                    evalBuf[j] = st.prevIsBase
                        ? KoalaBearExt4.fromBase(queryValues[baseOff + j])
                        : queryValues[baseOff + j];
                }
                selEvals[i] = KoalaBearExt4.evaluateHypercube(evalBuf, foldPoint);
            }
        }
    }

    function _parseCommitment(
        KeccakTranscript.State memory transcript,
        bytes32 root,
        uint256[] memory oodAnswers,
        uint256 numVariables,
        uint256 oodSamples
    ) private pure returns (uint256[][] memory oodPoints, uint256[] memory oodEvals) {
        if (oodAnswers.length != oodSamples) {
            revert OodAnswerCountMismatch(oodSamples, oodAnswers.length);
        }
        transcript.observeBytes32(root);
        oodPoints = new uint256[][](oodSamples);
        oodEvals = new uint256[](oodSamples);
        unchecked {
            for (uint256 i = 0; i < oodSamples; ++i) {
                uint256 z = transcript.sampleExt4();
                oodPoints[i] = FriWhirCore.expandUnivariateExt4(z, numVariables);
                uint256 ans = oodAnswers[i];
                transcript.observeExt4(ans);
                oodEvals[i] = ans;
            }
        }
    }

    function _runSumcheck(
        KeccakTranscript.State memory transcript,
        _VerifyState memory st,
        uint256[] memory polyEvals,
        uint256[] memory powWitnesses,
        uint256 numRounds,
        uint256 powBits
    ) private pure {
        if (numRounds == 0) {
            return;
        }
        (uint256 updated, uint256[] memory ch) = FriWhirCore.verifySumcheckRounds(
            transcript, st.claimedEval, polyEvals, powWitnesses, numRounds, powBits
        );
        st.claimedEval = updated;
        unchecked {
            for (uint256 i = 0; i < numRounds; ++i) {
                st.allRandomness[st.randCursor++] = ch[i];
            }
        }
    }

    function _evaluateAllConstraints(
        _ConstraintRecord[] memory constraints,
        uint256[] memory allRandomness
    ) private pure returns (uint256 total) {
        uint256 totalVars = allRandomness.length;
        unchecked {
            for (uint256 c = 0; c < constraints.length; ++c) {
                _ConstraintRecord memory rec = constraints[c];
                uint256 nVars = rec.numVariables;
                uint256 offset = totalVars - nVars;
                uint256[] memory suffix = new uint256[](nVars);
                for (uint256 k = 0; k < nVars; ++k) {
                    suffix[k] = allRandomness[offset + k];
                }

                uint256 eqLen = rec.eqPoints.length;
                uint256 selLen = rec.selVars.length;
                uint256[] memory weights = new uint256[](eqLen + selLen);
                for (uint256 i = 0; i < eqLen; ++i) {
                    weights[i] = KoalaBearExt4.eqPolyEval(rec.eqPoints[i], suffix);
                }
                for (uint256 i = 0; i < selLen; ++i) {
                    weights[eqLen + i] = _selectPolyEval(rec.selVars[i], suffix);
                }
                total = KoalaBearExt4.add(total, _hornerCombine(rec.challenge, weights));
            }
        }
    }

    /// @notice Evaluate select(v, r) = prod_{i=0}^{k-1} ((1 - r_i) + r_i * v^(2^(k-1-i))).
    function _selectPolyEval(uint256 baseVar, uint256[] memory r)
        internal
        pure
        returns (uint256 acc)
    {
        acc = KoalaBearExt4.ONE;
        uint256 vPow = baseVar;
        for (uint256 i = r.length; i > 0; --i) {
            uint256 ri = r[i - 1];
            uint256 oneMinusR = KoalaBearExt4.sub(KoalaBearExt4.ONE, ri);
            uint256 term = KoalaBearExt4.add(oneMinusR, KoalaBearExt4.mulBase(ri, vPow));
            acc = KoalaBearExt4.mul(acc, term);
            if (i > 1) {
                vPow = KoalaBear.square(vPow);
            }
        }
    }

    function _hornerCombine(uint256 challenge, uint256[] memory values)
        private
        pure
        returns (uint256 acc)
    {
        for (uint256 i = values.length; i > 0; --i) {
            acc = KoalaBearExt4.add(KoalaBearExt4.mul(acc, challenge), values[i - 1]);
        }
    }

    function _log2Strict(uint256 x) private pure returns (uint256 logVal) {
        if (x == 0 || (x & (x - 1)) != 0) {
            revert StatementMismatch();
        }
        unchecked {
            while (x > 1) {
                x >>= 1;
                ++logVal;
            }
        }
    }
}
