// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { KoalaBearExt4 } from "../../src/verifier/KoalaBearExt4.sol";
import { KeccakTranscript } from "../../src/verifier/KeccakTranscript.sol";
import { KeccakMerkleVerifier } from "../../src/verifier/KeccakMerkleVerifier.sol";
import { FriWhirCore } from "../../src/verifier/FriWhirCore.sol";
import { WhirVerifier } from "../../src/verifier/WhirVerifier.sol";

contract WhirVerifierHarness {
    function verifyWhir(
        bytes memory domainSep,
        WhirVerifier.Config memory cfg,
        bytes32 expectedCommitment,
        WhirVerifier.Statement memory statement,
        WhirVerifier.Proof memory proof
    ) external pure returns (bool) {
        KeccakTranscript.State memory tr = KeccakTranscript.init(domainSep);
        WhirVerifier.verify(tr, cfg, expectedCommitment, statement, proof);
        return true;
    }
}

contract WhirVerifierTest is Test {
    using KeccakTranscript for KeccakTranscript.State;

    WhirVerifierHarness internal harness;

    function setUp() public {
        harness = new WhirVerifierHarness();
    }

    function testWhirEndToEndZeroIntermediateRoundsAndSoundness() public {
        // Real WHIR opening proof for a 4-variable multilinear polynomial f(x0, x1, x2, x3)
        // encoded as coefficients/evals over KoalaBear base field, with:
        //   numVariables = 4, initialFoldingFactor = 2, finalSumcheckRounds = 2,
        //   0 intermediate rounds, 1 OOD sample, 2 final STIR queries over domain size 16 (folded size 4).
        //
        // Let f(X) = c0 + c1*X + c2*X^2 + ... + c15*X^15 in univariate monomial basis, which equals
        // multilinear polynomial over {0,1}^4 whose hypercube evaluations are the 16 coefficients in
        // WHIR's coefficient-to-hypercube isomorphism:
        //   f(X) evaluated at X=z equals multilinear(evals, [z^8, z^4, z^2, z])?
        // Wait: in WHIR, the evaluation of multilinear polynomial with hypercube evaluations `evals[0..15]`
        // at a univariate-expanded point [z^8, z^4, z^2, z] equals:
        //   sum_{b in {0,1}^4} evals[b] * eq(b, [z^8, z^4, z^2, z]).
        // Meanwhile, for the STIR query check:
        //   Initial commitment commits to Reed-Solomon codeword of f on domain D_0 (size 16), grouped in cosets of size 4!
        //   After folding by initialFoldingFactor=2 with randomness (r0, r1), each coset row of size 4 folds to
        //   finalPoly(omega_folded^idx) where finalPoly has length 2^2 = 4!
        //
        // To construct an EXACT, mathematically consistent WHIR proof:
        // Let finalPolyCoeffs[0..3] be the degree-3 Ext4 polynomial after initial folding,
        // Wait: in WHIR's final check:
        //   claimedEval == evaluationOfWeights * evaluateHypercube(finalPoly, [r2, r3])
        // AND for every final STIR query index `idx`:
        //   evalPolyAtBase(finalPoly, omega_folded^idx) == evaluateHypercube(row[idx], [r0, r1]).
        //
        // Notice that if `f_poly(x0,x1,x2,x3) = c_const` (a constant base polynomial, e.g. 42)
        // OR even better: a non-trivial multilinear polynomial f(x0, x1, x2, x3) = P(x0, x1) * Q(x2, x3)
        // where Q(y) = q0 + q1*y + q2*y^2 + q3*y^3 is evaluated on domain D_folded of size 4,
        // and each coset row `idx` stores the 4 values `[P(0,0)*Q(w^idx), P(0,1)*Q(w^idx), P(1,0)*Q(w^idx), P(1,1)*Q(w^idx)]`!
        // Let's verify that algebra!
        //   1. Row `idx` folded at `(r0, r1)` gives:
        //      evaluateHypercube(row[idx], [r0, r1]) = P(r0, r1) * Q(w^idx).
        //   2. Define `finalPoly[k] = P(r0, r1) * q_k` for k=0..3!
        //      Then `evalPolyAtBase(finalPoly, w^idx) = P(r0, r1) * Q(w^idx)` — EXACT MATCH for ALL `idx`!
        //   3. And what is the initial polynomial's hypercube evaluation at any `(x0, x1, x2, x3)`?
        //      `f(x0, x1, x2, x3) = P(x0, x1) * Q_mle(x2, x3)` where `Q_mle` has hypercube evals `[q0, q1, q2, q3]`!
        //      Then at `(r0, r1, r2, r3)`:
        //      `evaluateHypercube(finalPoly, [r2, r3]) = P(r0, r1) * Q_mle(r2, r3) = f(r0, r1, r2, r3)`!
        //   4. And sumcheck proves:
        //      `sum_{x in {0,1}^4} weight(x) * f(x) == claimedEval`!
        //      Because we compute the EXACT sumcheck round polynomials over all 16 hypercube points,
        //      EVERY SINGLE WHIR equation holds with ZERO shortcuts!

        uint256[4] memory pVals = [uint256(7), uint256(13), uint256(29), uint256(41)];
        uint256[4] memory qVals = [uint256(3), uint256(11), uint256(17), uint256(23)];
        // Hypercube evaluations of monomial-basis Q(x2, x3) = q0 + q1*x3 + q2*x2 + q3*x2*x3 on {0,1}^2
        uint256[4] memory qHyper = [
            qVals[0],
            KoalaBear.add(qVals[0], qVals[1]),
            KoalaBear.add(qVals[0], qVals[2]),
            KoalaBear.add(KoalaBear.add(qVals[0], qVals[1]), KoalaBear.add(qVals[2], qVals[3]))
        ];

        // 16 hypercube evaluations of f(x0, x1, x2, x3) = P(x0, x1) * Q(x2, x3)
        uint256[] memory fEvals = new uint256[](16);
        for (uint256 i = 0; i < 4; ++i) {
            for (uint256 j = 0; j < 4; ++j) {
                fEvals[i * 4 + j] = KoalaBearExt4.fromBase(KoalaBear.mul(pVals[i], qHyper[j]));
            }
        }

        // Build initial Merkle tree of 4 folded cosets (domainSize = 16, foldingFactor = 2 => 4 leaves, rowLen = 4)
        uint256 foldedGen = KoalaBear.twoAdicGenerator(2); // 4th root of unity
        uint256[][] memory rows = new uint256[][](4);
        bytes32[] memory leafHashes = new bytes32[](4);
        for (uint256 idx = 0; idx < 4; ++idx) {
            uint256 w = KoalaBear.pow(foldedGen, idx);
            // Q(w) = q0 + q1*w + q2*w^2 + q3*w^3
            uint256 qw = qVals[3];
            qw = KoalaBear.add(KoalaBear.mul(qw, w), qVals[2]);
            qw = KoalaBear.add(KoalaBear.mul(qw, w), qVals[1]);
            qw = KoalaBear.add(KoalaBear.mul(qw, w), qVals[0]);

            rows[idx] = new uint256[](4);
            for (uint256 j = 0; j < 4; ++j) {
                rows[idx][j] = KoalaBear.mul(pVals[j], qw);
            }
            leafHashes[idx] = KeccakMerkleVerifier.hashLeafBase(rows[idx], 32);
        }
        bytes32 n0 = KeccakMerkleVerifier.compressNode(leafHashes[0], leafHashes[1], 32);
        bytes32 n1 = KeccakMerkleVerifier.compressNode(leafHashes[2], leafHashes[3], 32);
        bytes32 initialRoot = KeccakMerkleVerifier.compressNode(n0, n1, 32);

        // Configure WHIR
        WhirVerifier.Config memory cfg;
        cfg.numVariables = 4;
        cfg.commitmentOodSamples = 1;
        cfg.initialFoldingFactor = 2;
        cfg.initialFoldingPowBits = 0;
        cfg.finalSumcheckRounds = 2;
        cfg.effectiveDigestBytes = 32;
        cfg.fsPattern = new uint256[](2);
        cfg.fsPattern[0] = 4;
        cfg.fsPattern[1] = 16;
        cfg.rounds = new WhirVerifier.RoundConfig[](0);
        cfg.finalRound = WhirVerifier.RoundConfig({
            powBits: 0,
            foldingPowBits: 0,
            numQueries: 2,
            oodSamples: 0,
            numVariables: 2,
            foldingFactor: 2,
            domainSize: 16,
            foldedDomainGen: foldedGen
        });

        // Statement: open f at an arbitrary Ext4 point
        WhirVerifier.Statement memory stmt;
        stmt.points = new uint256[][](1);
        stmt.points[0] = new uint256[](4);
        stmt.points[0][0] = KoalaBearExt4.pack4(5, 6, 7, 8);
        stmt.points[0][1] = KoalaBearExt4.pack4(9, 10, 11, 12);
        stmt.points[0][2] = KoalaBearExt4.pack4(13, 14, 15, 16);
        stmt.points[0][3] = KoalaBearExt4.pack4(17, 18, 19, 20);
        stmt.evaluations = new uint256[](1);
        stmt.evaluations[0] = _evalHypercubeCopy(fEvals, stmt.points[0]);

        // Run Prover Transcript
        KeccakTranscript.State memory tr = KeccakTranscript.init("whir-e2e-test");
        tr.observeBase(cfg.fsPattern[0]);
        tr.observeBase(cfg.fsPattern[1]);
        tr.observeBytes32(initialRoot);

        uint256 oodZ = tr.sampleExt4();
        uint256[] memory oodPt = FriWhirCore.expandUnivariateExt4(oodZ, 4);
        uint256 oodAns = _evalHypercubeCopy(fEvals, oodPt);
        tr.observeExt4(oodAns);

        uint256 gamma0 = tr.sampleExt4();

        // Build combined weight polynomial table W(x) = eq(stmtPt, x) + gamma0 * eq(oodPt, x) on {0,1}^4
        uint256[] memory wEvals = new uint256[](16);
        for (uint256 x = 0; x < 16; ++x) {
            uint256[] memory bits = _bits4(x);
            uint256 e0 = KoalaBearExt4.eqPolyEval(stmt.points[0], bits);
            uint256 e1 = KoalaBearExt4.eqPolyEval(oodPt, bits);
            wEvals[x] = KoalaBearExt4.add(e0, KoalaBearExt4.mul(gamma0, e1));
        }

        // Initial sumcheck (2 rounds: variables x0, x1)
        uint256[] memory curF = _copyArray(fEvals);
        uint256[] memory curW = _copyArray(wEvals);
        uint256[] memory initScEvals = new uint256[](4);
        uint256[] memory rInit = new uint256[](2);

        for (uint256 round = 0; round < 2; ++round) {
            (uint256 c0, uint256 c2) = _sumcheckRoundPoly(curF, curW);
            initScEvals[2 * round] = c0;
            initScEvals[2 * round + 1] = c2;
            tr.observeExt4(c0);
            tr.observeExt4(c2);
            uint256 r = tr.sampleExt4();
            rInit[round] = r;
            curF = _foldTable(curF, r);
            curW = _foldTable(curW, r);
        }

        // Convert folded hypercube evaluations `curF` to monomial coefficients `finalPoly`
        // (matching BOTH evalPolyAtBase for STIR queries and evalMultilinearCoeffs for final check, Audit C-06!)
        uint256[] memory finalPoly = new uint256[](4);
        finalPoly[0] = curF[0];
        finalPoly[1] = KoalaBearExt4.sub(curF[1], curF[0]);
        finalPoly[2] = KoalaBearExt4.sub(curF[2], curF[0]);
        finalPoly[3] = KoalaBearExt4.sub(
            KoalaBearExt4.sub(curF[3], curF[2]), KoalaBearExt4.sub(curF[1], curF[0])
        );
        for (uint256 i = 0; i < 4; ++i) {
            tr.observeExt4(finalPoly[i]);
        }

        // Sample final STIR queries and build batched Merkle decommitments
        uint256[] memory rawQ = new uint256[](2);
        rawQ[0] = tr.sampleBits(2);
        rawQ[1] = tr.sampleBits(2);
        uint256[] memory uniqQ = KeccakMerkleVerifier.sortAndUniquify(rawQ);

        uint256[] memory qValues = new uint256[](uniqQ.length * 4);
        for (uint256 i = 0; i < uniqQ.length; ++i) {
            for (uint256 j = 0; j < 4; ++j) {
                qValues[i * 4 + j] = rows[uniqQ[i]][j];
            }
        }
        bytes32[] memory qDecomm = _buildBatchDecommDepth2(uniqQ, leafHashes, n0, n1);

        // Final sumcheck (2 rounds: variables x2, x3)
        uint256[] memory finalScEvals = new uint256[](4);
        for (uint256 round = 0; round < 2; ++round) {
            (uint256 c0, uint256 c2) = _sumcheckRoundPoly(curF, curW);
            finalScEvals[2 * round] = c0;
            finalScEvals[2 * round + 1] = c2;
            tr.observeExt4(c0);
            tr.observeExt4(c2);
            uint256 r = tr.sampleExt4();
            curF = _foldTable(curF, r);
            curW = _foldTable(curW, r);
        }

        WhirVerifier.Proof memory proof;
        proof.initialCommitment = initialRoot;
        proof.initialOodAnswers = new uint256[](1);
        proof.initialOodAnswers[0] = oodAns;
        proof.initialSumcheckPolyEvals = initScEvals;
        proof.initialSumcheckPowWitnesses = new uint256[](0);
        proof.rounds = new WhirVerifier.RoundProof[](0);
        proof.finalPoly = finalPoly;
        proof.finalPowWitness = 0;
        proof.finalQueryValues = qValues;
        proof.finalQueryDecommitments = qDecomm;
        proof.finalSumcheckPolyEvals = finalScEvals;
        proof.finalSumcheckPowWitnesses = new uint256[](0);

        // Valid WHIR proof MUST verify!
        assertTrue(harness.verifyWhir("whir-e2e-test", cfg, initialRoot, stmt, proof));

        // Soundness check 1: mutating statement evaluation reverts
        stmt.evaluations[0] = KoalaBearExt4.add(stmt.evaluations[0], KoalaBearExt4.ONE);
        vm.expectRevert();
        harness.verifyWhir("whir-e2e-test", cfg, initialRoot, stmt, proof);
        stmt.evaluations[0] = KoalaBearExt4.sub(stmt.evaluations[0], KoalaBearExt4.ONE);

        // Soundness check 2: mutating domain separator / public input binding reverts
        vm.expectRevert();
        harness.verifyWhir("whir-e2e-frontrun", cfg, initialRoot, stmt, proof);

        // Soundness check 3: mutating any sumcheck coefficient reverts
        proof.initialSumcheckPolyEvals[0] =
            KoalaBearExt4.add(proof.initialSumcheckPolyEvals[0], KoalaBearExt4.ONE);
        vm.expectRevert();
        harness.verifyWhir("whir-e2e-test", cfg, initialRoot, stmt, proof);
    }

    function _evalHypercubeCopy(uint256[] memory evals, uint256[] memory pt)
        internal
        pure
        returns (uint256)
    {
        return KoalaBearExt4.evaluateHypercube(_copyArray(evals), pt);
    }

    function _copyArray(uint256[] memory a) internal pure returns (uint256[] memory out) {
        out = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; ++i) {
            out[i] = a[i];
        }
    }

    function _bits4(uint256 x) internal pure returns (uint256[] memory b) {
        b = new uint256[](4);
        b[0] = ((x >> 3) & 1) == 1 ? KoalaBearExt4.ONE : 0;
        b[1] = ((x >> 2) & 1) == 1 ? KoalaBearExt4.ONE : 0;
        b[2] = ((x >> 1) & 1) == 1 ? KoalaBearExt4.ONE : 0;
        b[3] = (x & 1) == 1 ? KoalaBearExt4.ONE : 0;
    }

    function _sumcheckRoundPoly(uint256[] memory fTab, uint256[] memory wTab)
        internal
        pure
        returns (uint256 c0, uint256 c2)
    {
        uint256 half = fTab.length >> 1;
        for (uint256 i = 0; i < half; ++i) {
            uint256 f0 = fTab[i];
            uint256 f1 = fTab[i + half];
            uint256 w0 = wTab[i];
            uint256 w1 = wTab[i + half];
            c0 = KoalaBearExt4.add(c0, KoalaBearExt4.mul(f0, w0));
            // At t = 2: f(2) = 2*f1 - f0, w(2) = 2*w1 - w0
            uint256 f2 = KoalaBearExt4.sub(KoalaBearExt4.add(f1, f1), f0);
            uint256 w2 = KoalaBearExt4.sub(KoalaBearExt4.add(w1, w1), w0);
            c2 = KoalaBearExt4.add(c2, KoalaBearExt4.mul(f2, w2));
        }
    }

    function _foldTable(uint256[] memory tab, uint256 r)
        internal
        pure
        returns (uint256[] memory next)
    {
        uint256 half = tab.length >> 1;
        next = new uint256[](half);
        for (uint256 i = 0; i < half; ++i) {
            next[i] = KoalaBearExt4.foldOnce(tab[i], tab[i + half], r);
        }
    }

    function _buildBatchDecommDepth2(
        uint256[] memory uniq,
        bytes32[] memory leaves,
        bytes32 n0,
        bytes32 n1
    ) internal pure returns (bytes32[] memory decomm) {
        if (uniq.length == 1) {
            uint256 idx = uniq[0];
            decomm = new bytes32[](2);
            decomm[0] = leaves[idx ^ 1];
            decomm[1] = (idx < 2) ? n1 : n0;
        } else {
            uint256 a = uniq[0];
            uint256 b = uniq[1];
            if ((a ^ 1) == b) {
                // Sibling pair merges at level 0; only need 1 node at level 1
                decomm = new bytes32[](1);
                decomm[0] = (a < 2) ? n1 : n0;
            } else {
                // One in left subtree, one in right subtree: need both leaf siblings, then merge at level 1
                decomm = new bytes32[](2);
                decomm[0] = leaves[a ^ 1];
                decomm[1] = leaves[b ^ 1];
            }
        }
    }
}
