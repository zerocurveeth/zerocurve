// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "../../src/verifier/KoalaBearExt6.sol";
import { FriWhirCore } from "../../src/verifier/FriWhirCore.sol";

contract FriWhirCoreTest is Test {
    function testFriFoldPairExactForDegree3Polynomial() public pure {
        // P(X) = c0 + c1*X + c2*X^2 + c3*X^3 over F_{p^6}
        Ext6[] memory coeffs = new Ext6[](4);
        coeffs[0] = KoalaBearExt6.pack6(11, 22, 33, 44, 55, 66);
        coeffs[1] = KoalaBearExt6.pack6(77, 88, 99, 111, 222, 333);
        coeffs[2] = KoalaBearExt6.pack6(444, 555, 666, 777, 888, 999);
        coeffs[3] = KoalaBearExt6.pack6(1001, 2002, 3003, 4004, 5005, 6006);

        uint256 x = 1234567;
        uint256 negX = KoalaBear.neg(x);
        Ext6 y0 = FriWhirCore.evalPolyAtBase(coeffs, x);
        Ext6 y1 = FriWhirCore.evalPolyAtBase(coeffs, negX);

        Ext6 beta = KoalaBearExt6.pack6(7, 13, 19, 23, 29, 31);
        Ext6 folded = FriWhirCore.friFoldPair(y0, y1, x, beta);

        // Expected folded poly: P_next(Y) = (c0 + beta*c1) + (c2 + beta*c3)*Y evaluated at x^2
        Ext6[] memory nextCoeffs = new Ext6[](2);
        nextCoeffs[0] = KoalaBearExt6.add(coeffs[0], KoalaBearExt6.mul(beta, coeffs[1]));
        nextCoeffs[1] = KoalaBearExt6.add(coeffs[2], KoalaBearExt6.mul(beta, coeffs[3]));
        Ext6 expected = FriWhirCore.evalPolyAtBase(nextCoeffs, KoalaBear.square(x));

        assertEq(Ext6.unwrap(folded), Ext6.unwrap(expected));
        assertEq(
            Ext6.unwrap(FriWhirCore.evalPolyAtExt6(coeffs, KoalaBearExt6.fromBase(x))),
            Ext6.unwrap(y0)
        );
    }

    function testFuzzFriFoldPairExactDegree3(
        uint256 rawC0,
        uint256 rawC1,
        uint32 rawX,
        uint256 rawBeta
    ) public pure {
        uint256 m = KoalaBear.MODULUS;
        uint256 x = (uint256(rawX) % (m - 1)) + 1;

        Ext6[] memory coeffs = new Ext6[](4);
        for (uint256 i = 0; i < 4; ++i) {
            uint256 c0i = (rawC0 >> (i * 32)) & 0xffffffff;
            uint256 c1i = (rawC1 >> (i * 32)) & 0xffffffff;
            coeffs[i] = KoalaBearExt6.pack6(
                c0i % m, c1i % m, (c0i ^ c1i) % m, i + 1, i + 2, i + 3
            );
        }
        Ext6 beta = KoalaBearExt6.pack6(
            (rawBeta & 0xffffffff) % m,
            ((rawBeta >> 32) & 0xffffffff) % m,
            ((rawBeta >> 64) & 0xffffffff) % m,
            ((rawBeta >> 96) & 0xffffffff) % m,
            ((rawBeta >> 128) & 0xffffffff) % m,
            ((rawBeta >> 160) & 0xffffffff) % m
        );

        Ext6 y0 = FriWhirCore.evalPolyAtBase(coeffs, x);
        Ext6 y1 = FriWhirCore.evalPolyAtBase(coeffs, KoalaBear.neg(x));
        Ext6 folded = FriWhirCore.friFoldPair(y0, y1, x, beta);

        Ext6[] memory nextCoeffs = new Ext6[](2);
        nextCoeffs[0] = KoalaBearExt6.add(coeffs[0], KoalaBearExt6.mul(beta, coeffs[1]));
        nextCoeffs[1] = KoalaBearExt6.add(coeffs[2], KoalaBearExt6.mul(beta, coeffs[3]));
        Ext6 expected = FriWhirCore.evalPolyAtBase(nextCoeffs, KoalaBear.square(x));

        assertEq(Ext6.unwrap(folded), Ext6.unwrap(expected));
    }
}
