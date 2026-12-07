// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "../../src/verifier/KoalaBearExt6.sol";

contract KoalaBearFieldHarness {
    function baseValidate(uint256 a) external pure returns (uint256) {
        return KoalaBear.validate(a);
    }

    function baseInv(uint256 a) external pure returns (uint256) {
        return KoalaBear.inv(a);
    }

    function ext6Validate(Ext6 packed) external pure returns (Ext6) {
        return KoalaBearExt6.validate(packed);
    }

    function ext6Inv(Ext6 a) external pure returns (Ext6) {
        return KoalaBearExt6.inv(a);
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

    function testExt6GeneratorModulusAndFrobeniusIdentities() public pure {
        // X = (0, 1, 0, 0, 0, 0) satisfies X^6 - X^3 + 1 == 0 and X^9 == -1, X^18 == 1
        Ext6 x = KoalaBearExt6.pack6(0, 1, 0, 0, 0, 0);
        Ext6 x3 = KoalaBearExt6.cube(x);
        Ext6 x6 = KoalaBearExt6.square(x3);
        Ext6 x9 = KoalaBearExt6.mul(x6, x3);

        assertEq(Ext6.unwrap(x3), uint256(1) << 96);
        assertEq(
            Ext6.unwrap(KoalaBearExt6.add(KoalaBearExt6.sub(x6, x3), KoalaBearExt6.ONE)),
            0,
            "X^6 - X^3 + 1 must be 0"
        );
        assertEq(
            Ext6.unwrap(KoalaBearExt6.add(x9, KoalaBearExt6.ONE)),
            0,
            "X^9 must be -1"
        );
        assertEq(Ext6.unwrap(KoalaBearExt6.square(x9)), Ext6.unwrap(KoalaBearExt6.ONE));

        // Arbitrary Ext6 element: Fermat a^p == frob(a), frob^3 == frob3, frob3^2 == id, a * inv(a) == 1
        Ext6 a = KoalaBearExt6.pack6(
            605_061_430, 867_831_285, 498_902_190, 1_861_564_007, 4_171_209, 1_075_038_272
        );
        Ext6 frobA = KoalaBearExt6.frob(a);
        assertEq(Ext6.unwrap(KoalaBearExt6.pow(a, KoalaBear.MODULUS)), Ext6.unwrap(frobA));
        Ext6 frob3A = KoalaBearExt6.frob3(a);
        assertEq(
            Ext6.unwrap(KoalaBearExt6.frob(KoalaBearExt6.frob(frobA))),
            Ext6.unwrap(frob3A)
        );
        assertEq(Ext6.unwrap(KoalaBearExt6.frob3(frob3A)), Ext6.unwrap(a));
        assertEq(
            Ext6.unwrap(KoalaBearExt6.mul(a, KoalaBearExt6.inv(a))),
            Ext6.unwrap(KoalaBearExt6.ONE)
        );
        assertEq(Ext6.unwrap(KoalaBearExt6.square(a)), Ext6.unwrap(KoalaBearExt6.mul(a, a)));
    }

    function testExt6ValidationRevertsOnNonCanonical() public {
        uint256 badHighBits = Ext6.unwrap(KoalaBearExt6.ONE) | (uint256(1) << 192);
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBearExt6.PackedExt6OutOfRange.selector, badHighBits)
        );
        harness.ext6Validate(Ext6.wrap(badHighBits));

        uint256 badLane = uint256(KoalaBear.MODULUS) << 160;
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBearExt6.PackedExt6OutOfRange.selector, badLane)
        );
        harness.ext6Validate(Ext6.wrap(badLane));

        vm.expectRevert(KoalaBearExt6.ZeroExt6Inverse.selector);
        harness.ext6Inv(KoalaBearExt6.ZERO);
    }

    function testFuzzExt6FieldAxioms(
        uint256 rA,
        uint256 rB
    ) public pure {
        uint256 m = KoalaBear.MODULUS;
        Ext6 a = KoalaBearExt6.pack6(
            (rA & 0xffffffff) % m,
            ((rA >> 32) & 0xffffffff) % m,
            ((rA >> 64) & 0xffffffff) % m,
            ((rA >> 96) & 0xffffffff) % m,
            ((rA >> 128) & 0xffffffff) % m,
            ((rA >> 160) & 0xffffffff) % m
        );
        Ext6 b = KoalaBearExt6.pack6(
            (rB & 0xffffffff) % m,
            ((rB >> 32) & 0xffffffff) % m,
            ((rB >> 64) & 0xffffffff) % m,
            ((rB >> 96) & 0xffffffff) % m,
            ((rB >> 128) & 0xffffffff) % m,
            ((rB >> 160) & 0xffffffff) % m
        );

        assertEq(Ext6.unwrap(KoalaBearExt6.add(a, b)), Ext6.unwrap(KoalaBearExt6.add(b, a)));
        assertEq(
            Ext6.unwrap(KoalaBearExt6.sub(KoalaBearExt6.add(a, b), b)),
            Ext6.unwrap(a)
        );
        assertEq(Ext6.unwrap(KoalaBearExt6.mul(a, b)), Ext6.unwrap(KoalaBearExt6.mul(b, a)));
        assertEq(Ext6.unwrap(KoalaBearExt6.square(a)), Ext6.unwrap(KoalaBearExt6.mul(a, a)));

        if (Ext6.unwrap(a) != 0) {
            Ext6 invA = KoalaBearExt6.inv(a);
            assertEq(Ext6.unwrap(KoalaBearExt6.mul(a, invA)), Ext6.unwrap(KoalaBearExt6.ONE));
        }
    }
}
