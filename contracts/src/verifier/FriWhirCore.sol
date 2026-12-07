// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "./KoalaBearExt6.sol";

/// @title FriWhirCore
/// @notice Core radix-2 FRI folding and monomial polynomial evaluation primitives
///         over KoalaBear and its sextic cyclotomic extension KoalaBearExt6.
/// @dev Zero elliptic curves, zero pairings; pure KoalaBearExt6 arithmetic.
library FriWhirCore {
    /// @notice Radix-2 FRI fold of a coset pair `(f(x), f(-x))` at domain point `x` with challenge `beta`.
    /// @dev Computes:
    ///      f_even(x^2) = (y0 + y1) / 2
    ///      f_odd(x^2)  = (y0 - y1) / (2 * x)
    ///      f_next(x^2) = f_even(x^2) + beta * f_odd(x^2)
    function friFoldPair(Ext6 y0, Ext6 y1, uint256 x, Ext6 beta) internal pure returns (Ext6) {
        Ext6 sum = KoalaBearExt6.add(y0, y1);
        Ext6 diff = KoalaBearExt6.sub(y0, y1);
        uint256 invX = KoalaBear.inv(x);
        Ext6 evenTerm = KoalaBearExt6.mulBase(sum, KoalaBear.INV_TWO);
        Ext6 oddScaled = KoalaBearExt6.mulBase(diff, KoalaBear.mul(KoalaBear.INV_TWO, invX));
        return KoalaBearExt6.add(evenTerm, KoalaBearExt6.mul(beta, oddScaled));
    }

    /// @notice Evaluate a univariate Ext6 polynomial in monomial basis at a base-field point `x` using Horner's method.
    function evalPolyAtBase(Ext6[] memory coeffs, uint256 x) internal pure returns (Ext6 acc) {
        uint256 len = coeffs.length;
        if (len == 0) {
            return KoalaBearExt6.ZERO;
        }
        acc = coeffs[len - 1];
        unchecked {
            for (uint256 i = len - 1; i > 0; --i) {
                acc = KoalaBearExt6.add(KoalaBearExt6.mulBase(acc, x), coeffs[i - 1]);
            }
        }
    }

    /// @notice Evaluate a univariate Ext6 polynomial in monomial basis at an Ext6 point `z` using Horner's method.
    function evalPolyAtExt6(Ext6[] memory coeffs, Ext6 z) internal pure returns (Ext6 acc) {
        uint256 len = coeffs.length;
        if (len == 0) {
            return KoalaBearExt6.ZERO;
        }
        acc = coeffs[len - 1];
        unchecked {
            for (uint256 i = len - 1; i > 0; --i) {
                acc = KoalaBearExt6.add(KoalaBearExt6.mul(acc, z), coeffs[i - 1]);
            }
        }
    }
}
