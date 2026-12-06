// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { KoalaBearExt4 } from "../../src/verifier/KoalaBearExt4.sol";
import { KeccakTranscript } from "../../src/verifier/KeccakTranscript.sol";
import { KeccakMerkleVerifier } from "../../src/verifier/KeccakMerkleVerifier.sol";
import { FriWhirCore } from "../../src/verifier/FriWhirCore.sol";

contract FriVerifierHarness {
    function verifyFri(
        bytes memory domainSep,
        FriWhirCore.FriConfig memory cfg,
        bytes32 initialRoot,
        FriWhirCore.FriProof memory proof
    ) external pure returns (bool) {
        KeccakTranscript.State memory tr = KeccakTranscript.init(domainSep);
        FriWhirCore.verifyFri(tr, cfg, initialRoot, proof);
        return true;
    }
}

contract FriWhirCoreTest is Test {
    using KeccakTranscript for KeccakTranscript.State;

    FriVerifierHarness internal harness;

    function setUp() public {
        harness = new FriVerifierHarness();
    }

    function testFriFoldPairExactForDegree3Polynomial() public pure {
        // P(X) = c0 + c1*X + c2*X^2 + c3*X^3
        uint256[] memory coeffs = new uint256[](4);
        coeffs[0] = KoalaBearExt4.pack4(11, 22, 33, 44);
        coeffs[1] = KoalaBearExt4.pack4(55, 66, 77, 88);
        coeffs[2] = KoalaBearExt4.pack4(99, 111, 222, 333);
        coeffs[3] = KoalaBearExt4.pack4(444, 555, 666, 777);

        uint256 x = 1234567;
        uint256 negX = KoalaBear.neg(x);
        uint256 y0 = FriWhirCore.evalPolyAtBase(coeffs, x);
        uint256 y1 = FriWhirCore.evalPolyAtBase(coeffs, negX);

        uint256 beta = KoalaBearExt4.pack4(7, 13, 19, 23);
        uint256 folded = FriWhirCore.friFoldPair(y0, y1, x, beta);

        // Expected folded poly: P_next(Y) = (c0 + beta*c1) + (c2 + beta*c3)*Y evaluated at x^2
        uint256[] memory nextCoeffs = new uint256[](2);
        nextCoeffs[0] = KoalaBearExt4.add(coeffs[0], KoalaBearExt4.mul(beta, coeffs[1]));
        nextCoeffs[1] = KoalaBearExt4.add(coeffs[2], KoalaBearExt4.mul(beta, coeffs[3]));
        uint256 expected = FriWhirCore.evalPolyAtBase(nextCoeffs, KoalaBear.square(x));

        assertEq(folded, expected);
    }

    function testEndToEndSyntheticFriProofAndSoundness() public {
        // Construct a real degree-3 Ext4 polynomial evaluated on coset of size 16 (logDomainSize = 4, logBlowup = 2, numRounds = 2)
        // After 2 rounds, domain size = 4, final poly has degree 0 (length 1).
        uint256[] memory poly0 = new uint256[](4);
        poly0[0] = KoalaBearExt4.pack4(101, 202, 303, 404);
        poly0[1] = KoalaBearExt4.pack4(505, 606, 707, 808);
        poly0[2] = KoalaBearExt4.pack4(909, 1001, 1102, 1203);
        poly0[3] = KoalaBearExt4.pack4(1304, 1405, 1506, 1607);

        FriWhirCore.FriConfig memory cfg = FriWhirCore.FriConfig({
            logDomainSize: 4,
            logBlowup: 2,
            numRounds: 2,
            numQueries: 4,
            powBits: 0,
            effectiveDigestBytes: 32,
            domainShift: 3
        });

        // Build Layer 0 evaluations on coset shift=3, omega_4, size=16 (8 sibling pairs)
        (bytes32[][] memory tree0, uint256[] memory lo0, uint256[] memory hi0) =
            _commitLayer(poly0, 4, 3);

        KeccakTranscript.State memory tr = KeccakTranscript.init("fri-e2e-test");
        tr.observeBytes32(tree0[3][0]);
        uint256 beta0 = tr.sampleExt4();

        // Fold poly0 -> poly1 (degree 1)
        uint256[] memory poly1 = new uint256[](2);
        poly1[0] = KoalaBearExt4.add(poly0[0], KoalaBearExt4.mul(beta0, poly0[1]));
        poly1[1] = KoalaBearExt4.add(poly0[2], KoalaBearExt4.mul(beta0, poly0[3]));

        (bytes32[][] memory tree1, uint256[] memory lo1, uint256[] memory hi1) =
            _commitLayer(poly1, 3, KoalaBear.square(3));
        tr.observeBytes32(tree1[2][0]);
        uint256 beta1 = tr.sampleExt4();

        // Fold poly1 -> poly2 (constant)
        uint256[] memory finalPoly = new uint256[](1);
        finalPoly[0] = KoalaBearExt4.add(poly1[0], KoalaBearExt4.mul(beta1, poly1[1]));
        tr.observeExt4(finalPoly[0]);

        FriWhirCore.FriProof memory proof;
        proof.layerRoots = new bytes32[](1);
        proof.layerRoots[0] = tree1[2][0];
        proof.finalPolyCoeffs = finalPoly;
        proof.queries = new FriWhirCore.FriQueryProof[](cfg.numQueries);

        for (uint256 q = 0; q < cfg.numQueries; ++q) {
            uint256 idx0 = tr.sampleBits(3); // [0..7]
            uint256 idx1 = idx0 % 4; // [0..3]

            FriWhirCore.FriQueryProof memory qp;
            qp.evalsLo = new uint256[](2);
            qp.evalsHi = new uint256[](2);
            qp.merklePaths = new bytes32[][](2);

            qp.evalsLo[0] = lo0[idx0];
            qp.evalsHi[0] = hi0[idx0];
            qp.merklePaths[0] = _extractPath(tree0, idx0);

            qp.evalsLo[1] = lo1[idx1];
            qp.evalsHi[1] = hi1[idx1];
            qp.merklePaths[1] = _extractPath(tree1, idx1);

            proof.queries[q] = qp;
        }

        // Valid proof MUST pass
        assertTrue(harness.verifyFri("fri-e2e-test", cfg, tree0[3][0], proof));

        // Soundness check 1: mutating domain separator reverts
        vm.expectRevert();
        harness.verifyFri("fri-e2e-tampered", cfg, tree0[3][0], proof);

        // Soundness check 2: mutating finalPolyCoeff reverts
        proof.finalPolyCoeffs[0] = KoalaBearExt4.add(proof.finalPolyCoeffs[0], KoalaBearExt4.ONE);
        vm.expectRevert();
        harness.verifyFri("fri-e2e-test", cfg, tree0[3][0], proof);
        proof.finalPolyCoeffs[0] = KoalaBearExt4.sub(proof.finalPolyCoeffs[0], KoalaBearExt4.ONE);

        // Soundness check 3: mutating one query evaluation reverts
        proof.queries[0].evalsLo[0] =
            KoalaBearExt4.add(proof.queries[0].evalsLo[0], KoalaBearExt4.ONE);
        vm.expectRevert();
        harness.verifyFri("fri-e2e-test", cfg, tree0[3][0], proof);
    }

    function _commitLayer(uint256[] memory poly, uint256 logSize, uint256 shift)
        internal
        pure
        returns (bytes32[][] memory levels, uint256[] memory lo, uint256[] memory hi)
    {
        uint256 half = uint256(1) << (logSize - 1);
        uint256 omega = KoalaBear.twoAdicGenerator(logSize);
        lo = new uint256[](half);
        hi = new uint256[](half);

        uint256 depth = logSize - 1;
        levels = new bytes32[][](depth + 1);
        levels[0] = new bytes32[](half);

        uint256[] memory pair = new uint256[](2);
        for (uint256 j = 0; j < half; ++j) {
            uint256 x = KoalaBear.mul(shift, KoalaBear.pow(omega, j));
            lo[j] = FriWhirCore.evalPolyAtBase(poly, x);
            hi[j] = FriWhirCore.evalPolyAtBase(poly, KoalaBear.neg(x));
            pair[0] = lo[j];
            pair[1] = hi[j];
            levels[0][j] = KeccakMerkleVerifier.hashLeafExt4(pair, 32);
        }

        uint256 curLen = half;
        for (uint256 d = 0; d < depth; ++d) {
            curLen >>= 1;
            levels[d + 1] = new bytes32[](curLen);
            for (uint256 i = 0; i < curLen; ++i) {
                levels[d + 1][i] =
                    KeccakMerkleVerifier.compressNode(levels[d][2 * i], levels[d][2 * i + 1], 32);
            }
        }
    }

    function _extractPath(bytes32[][] memory levels, uint256 index)
        internal
        pure
        returns (bytes32[] memory path)
    {
        uint256 depth = levels.length - 1;
        path = new bytes32[](depth);
        uint256 idx = index;
        for (uint256 d = 0; d < depth; ++d) {
            path[d] = levels[d][idx ^ 1];
            idx >>= 1;
        }
    }
}
