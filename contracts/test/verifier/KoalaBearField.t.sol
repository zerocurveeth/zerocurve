// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { KoalaBearExt4 } from "../../src/verifier/KoalaBearExt4.sol";

contract KoalaBearFieldHarness {
    function baseValidate(uint256 a) external pure returns (uint256) {
        return KoalaBear.validate(a);
    }

    function baseInv(uint256 a) external pure returns (uint256) {
        return KoalaBear.inv(a);
    }

    function ext4Validate(uint256 packed) external pure returns (uint256) {
        return KoalaBearExt4.validate(packed);
    }

    function ext4Inv(uint256 a) external pure returns (uint256) {
        return KoalaBearExt4.inv(a);
    }
}

contract KoalaBearFieldTest is Test {
    KoalaBearFieldHarness internal harness;

    function setUp() public {
        harness = new KoalaBearFieldHarness();
    }

    function testBaseFieldReferenceVectors() public pure {
        // Plonky3 / sol-whir-p3 reference vectors
        assertEq(KoalaBear.add(985_089_162, 788_670_529), 1_773_759_691);
        assertEq(KoalaBear.sub(985_089_162, 788_670_529), 196_418_633);
        assertEq(KoalaBear.mul(985_089_162, 788_670_529), 1_385_576_204);
        assertEq(KoalaBear.inv(985_089_162), 66_804_944);

        assertEq(KoalaBear.add(167_656_465, 1_395_836_009), 1_563_492_474);
        assertEq(KoalaBear.sub(167_656_465, 1_395_836_009), 902_526_889);
        assertEq(KoalaBear.mul(167_656_465, 1_395_836_009), 1_628_028_303);
        assertEq(KoalaBear.inv(167_656_465), 820_758_192);

        assertEq(KoalaBear.add(543_734_753, 1_079_284_376), 1_623_019_129);
        assertEq(KoalaBear.sub(543_734_753, 1_079_284_376), 1_595_156_810);
        assertEq(KoalaBear.mul(543_734_753, 1_079_284_376), 1_371_488_917);
        assertEq(KoalaBear.inv(543_734_753), 407_343_906);

        // Plonky3 koala_bear.rs test vector
        assertEq(KoalaBear.mul(0x34167c58, 0x61f3207b), 0x54b46b81);
    }

    function testTwoAdicGeneratorsMatchPlonky3() public pure {
        uint256 g24 = KoalaBear.twoAdicGenerator(24);
        assertEq(g24, 0x6ac49f88);
        assertEq(KoalaBear.pow(g24, 1 << 24), 1);
        assertEq(KoalaBear.pow(g24, 1 << 23), KoalaBear.NEG_ONE);

        for (uint256 k = 0; k <= 24; ++k) {
            uint256 gk = KoalaBear.twoAdicGenerator(k);
            uint256 expected = KoalaBear.pow(g24, uint256(1) << (24 - k));
            assertEq(gk, expected);
            assertEq(KoalaBear.pow(gk, uint256(1) << k), 1);
            if (k > 0) {
                assertEq(KoalaBear.pow(gk, uint256(1) << (k - 1)), KoalaBear.NEG_ONE);
            }
        }
    }

    function testBaseZeroInverseReverts() public {
        vm.expectRevert(KoalaBear.ZeroInverse.selector);
        harness.baseInv(0);

        vm.expectRevert(KoalaBear.ZeroInverse.selector);
        harness.baseInv(KoalaBear.MODULUS);
    }

    function testBaseOutOfRangeReverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBear.FieldElementOutOfRange.selector, KoalaBear.MODULUS)
        );
        harness.baseValidate(KoalaBear.MODULUS);
    }

    function testExt4ReferenceVectors() public pure {
        uint256 a = KoalaBearExt4.pack4(605_061_430, 867_831_285, 498_902_190, 1_861_564_007);
        uint256 b = KoalaBearExt4.pack4(4_171_209, 1_075_038_272, 650_772_432, 828_348_463);

        assertEq(a, 0x2410813633ba0df51dbca4ae6ef5366700000000000000000000000000000000);
        assertEq(b, 0x003fa5c94013c84026c9ffd0315f982f00000000000000000000000000000000);

        assertEq(
            KoalaBearExt4.add(a, b),
            0x245026ff73cdd6354486a47e2154ce9500000000000000000000000000000000
        );
        assertEq(
            KoalaBearExt4.sub(a, b),
            0x23d0db6d72a645b675f2a4df3d959e3800000000000000000000000000000000
        );
        assertEq(
            KoalaBearExt4.mul(a, b),
            0x16262c6308a393f9263d8d066adb163b00000000000000000000000000000000
        );
        assertEq(
            KoalaBearExt4.inv(a),
            0x4ef54394576fd92e592c73d2268369a400000000000000000000000000000000
        );
        assertEq(KoalaBearExt4.mul(a, KoalaBearExt4.inv(a)), KoalaBearExt4.ONE);
        assertEq(KoalaBearExt4.square(a), KoalaBearExt4.mul(a, a));

        // Second vector
        uint256 a2 = KoalaBearExt4.pack4(408_997_087, 469_031_557, 213_996_211, 1_752_571_093);
        uint256 b2 = KoalaBearExt4.pack4(997_918_062, 1_110_001_829, 2_114_163_571, 148_359_506);
        assertEq(
            KoalaBearExt4.mul(a2, b2),
            0x58b1d88523977fb045869f46545ad60d00000000000000000000000000000000
        );
        assertEq(
            KoalaBearExt4.inv(a2),
            0x212138dc319bba971a6db4664968abe900000000000000000000000000000000
        );
    }

    function testExt4ExtrapolateEqPolyAndHypercubeVectors() public pure {
        // extrapolate_012 vector
        uint256 e0 = 0x260ad6eb5faaf84031439df17c6c468900000000000000000000000000000000;
        uint256 e1 = 0x20547c8717e715be069074152c78f1bc00000000000000000000000000000000;
        uint256 e2 = 0x0219cf1e3e8dfaff030420f65e7ad53700000000000000000000000000000000;
        uint256 r = 0x246f8d5d6161a5061172c78c3d96614200000000000000000000000000000000;
        assertEq(
            KoalaBearExt4.extrapolate012(e0, e1, e2, r),
            0x4a64279931d162c10a6528112afcb87200000000000000000000000000000000
        );
        assertEq(KoalaBearExt4.extrapolate012(e0, e1, e2, KoalaBearExt4.ZERO), e0);
        assertEq(KoalaBearExt4.extrapolate012(e0, e1, e2, KoalaBearExt4.ONE), e1);
        assertEq(KoalaBearExt4.extrapolate012(e0, e1, e2, KoalaBearExt4.TWO), e2);

        // eq_poly_eval vector
        uint256[] memory p = new uint256[](2);
        p[0] = 0x2a01af94695ac9ca0e316e972729aa4500000000000000000000000000000000;
        p[1] = 0x31e7c850667c338120800ba629d5223100000000000000000000000000000000;
        uint256[] memory q = new uint256[](2);
        q[0] = 0x13e224342fb24d3d7d17c6e75394b0aa00000000000000000000000000000000;
        q[1] = 0x589cf34b66a2786c264087dd23f2519200000000000000000000000000000000;
        assertEq(
            KoalaBearExt4.eqPolyEval(p, q),
            0x4716ddf303b13a3b639d53466670007300000000000000000000000000000000
        );

        // evaluate_hypercube vector
        uint256[] memory evals = new uint256[](4);
        evals[0] = 0x5be670ed4d48274b5434e40128bfcd4900000000000000000000000000000000;
        evals[1] = 0x700aa0505368a10f05623452681ba4ba00000000000000000000000000000000;
        evals[2] = 0x5653fd736b3c664936b0acc454d05cdc00000000000000000000000000000000;
        evals[3] = 0x1d3f4b652edd4cb37291bae94b7f631f00000000000000000000000000000000;
        uint256[] memory pt = new uint256[](2);
        pt[0] = 0x0060ba1718abdd2d566661d70ac038d400000000000000000000000000000000;
        pt[1] = 0x248b0da53e49d2fe46a83eda4c3bb86500000000000000000000000000000000;
        assertEq(
            KoalaBearExt4.evaluateHypercube(evals, pt),
            0x621f3a3a0acc34e21ed241141e2dce9b00000000000000000000000000000000
        );
    }

    function testExt4ValidationRevertsOnNonCanonical() public {
        uint256 badLowBits = KoalaBearExt4.ONE | 1;
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBearExt4.PackedExt4OutOfRange.selector, badLowBits)
        );
        harness.ext4Validate(badLowBits);

        uint256 badLane = uint256(KoalaBear.MODULUS) << 192;
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBearExt4.PackedExt4OutOfRange.selector, badLane)
        );
        harness.ext4Validate(badLane);

        vm.expectRevert(KoalaBearExt4.ZeroExt4Inverse.selector);
        harness.ext4Inv(0);
    }

    function testFuzzExt4FieldAxioms(
        uint32 a0,
        uint32 a1,
        uint32 a2,
        uint32 a3,
        uint32 b0,
        uint32 b1,
        uint32 b2,
        uint32 b3
    ) public pure {
        uint256 m = KoalaBear.MODULUS;
        uint256 a = KoalaBearExt4.pack4(a0 % m, a1 % m, a2 % m, a3 % m);
        uint256 b = KoalaBearExt4.pack4(b0 % m, b1 % m, b2 % m, b3 % m);

        assertEq(KoalaBearExt4.add(a, b), KoalaBearExt4.add(b, a));
        assertEq(KoalaBearExt4.sub(KoalaBearExt4.add(a, b), b), a);
        assertEq(KoalaBearExt4.mul(a, b), KoalaBearExt4.mul(b, a));
        assertEq(KoalaBearExt4.square(a), KoalaBearExt4.mul(a, a));

        if (a != 0) {
            uint256 invA = KoalaBearExt4.inv(a);
            assertEq(KoalaBearExt4.mul(a, invA), KoalaBearExt4.ONE);
        }
    }
}
