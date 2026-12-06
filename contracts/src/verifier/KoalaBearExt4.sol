// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";

/// @title KoalaBearExt4
/// @notice Packed degree-4 binomial extension field F_{p^4} = F_p[X] / (X^4 - 3) over KoalaBear.
/// @dev Four canonical 32-bit limbs are packed in big-endian lane order in bits [255..128]:
///      lane 0: bits [255..224], lane 1: [223..192], lane 2: [191..160], lane 3: [159..128],
///      low 128 bits must be zero.
///      Adapted from MIT-licensed ethereum/sol-whir-p3/src/field/KoalaBearExt4.sol.
library KoalaBearExt4 {
    uint256 internal constant DEGREE = 4;
    uint256 internal constant COEFF_MASK = 0xffffffff;
    uint256 internal constant LOW_128_MASK = (uint256(1) << 128) - 1;
    uint256 internal constant PACKED_MODULUS = (uint256(KoalaBear.MODULUS) << 224)
        | (uint256(KoalaBear.MODULUS) << 192) | (uint256(KoalaBear.MODULUS) << 160)
        | (uint256(KoalaBear.MODULUS) << 128);
    uint256 internal constant ZERO = 0;
    uint256 internal constant ONE = uint256(1) << 224;
    uint256 internal constant TWO = uint256(2) << 224;
    uint256 internal constant INV_TWO = 1_065_353_217;
    uint256 internal constant DTH_ROOT = 2_113_994_754; // 0x7e010002

    error BaseScalarOutOfRange(uint256 value);
    error PackedExt4OutOfRange(uint256 packed);
    error ZeroExt4Inverse();
    error InvalidLength();

    function pack(uint256[4] memory coeffs) internal pure returns (uint256 packed) {
        if (
            coeffs[0] >= KoalaBear.MODULUS || coeffs[1] >= KoalaBear.MODULUS
                || coeffs[2] >= KoalaBear.MODULUS || coeffs[3] >= KoalaBear.MODULUS
        ) {
            revert BaseScalarOutOfRange(
                coeffs[0] >= KoalaBear.MODULUS
                    ? coeffs[0]
                    : coeffs[1] >= KoalaBear.MODULUS
                        ? coeffs[1]
                        : coeffs[2] >= KoalaBear.MODULUS ? coeffs[2] : coeffs[3]
            );
        }
        unchecked {
            packed =
                (coeffs[0] << 224) | (coeffs[1] << 192) | (coeffs[2] << 160) | (coeffs[3] << 128);
        }
    }

    function pack4(uint256 c0, uint256 c1, uint256 c2, uint256 c3)
        internal
        pure
        returns (uint256 packed)
    {
        if (
            c0 >= KoalaBear.MODULUS || c1 >= KoalaBear.MODULUS || c2 >= KoalaBear.MODULUS
                || c3 >= KoalaBear.MODULUS
        ) {
            revert BaseScalarOutOfRange(
                c0 >= KoalaBear.MODULUS
                    ? c0
                    : c1 >= KoalaBear.MODULUS ? c1 : c2 >= KoalaBear.MODULUS ? c2 : c3
            );
        }
        unchecked {
            packed = (c0 << 224) | (c1 << 192) | (c2 << 160) | (c3 << 128);
        }
    }

    function unpack(uint256 packed) internal pure returns (uint256[4] memory coeffs) {
        coeffs[0] = packed >> 224;
        coeffs[1] = (packed >> 192) & COEFF_MASK;
        coeffs[2] = (packed >> 160) & COEFF_MASK;
        coeffs[3] = (packed >> 128) & COEFF_MASK;
    }

    function validate(uint256 packed) internal pure returns (uint256) {
        unchecked {
            if (
                (packed & LOW_128_MASK) != 0 || (packed >> 224) >= KoalaBear.MODULUS
                    || ((packed >> 192) & COEFF_MASK) >= KoalaBear.MODULUS
                    || ((packed >> 160) & COEFF_MASK) >= KoalaBear.MODULUS
                    || ((packed >> 128) & COEFF_MASK) >= KoalaBear.MODULUS
            ) {
                revert PackedExt4OutOfRange(packed);
            }
        }
        return packed;
    }

    function fromBase(uint256 value) internal pure returns (uint256) {
        if (value >= KoalaBear.MODULUS) {
            revert BaseScalarOutOfRange(value);
        }
        return value << 224;
    }

    function add(uint256 a, uint256 b) internal pure returns (uint256 out) {
        assembly ("memory-safe") {
            let modulus := 0x7f000001
            let mask := 0xffffffff
            let sum := add(a, b)

            out := or(
                or(
                    shl(224, mod(shr(224, sum), modulus)),
                    shl(192, mod(and(shr(192, sum), mask), modulus))
                ),
                or(
                    shl(160, mod(and(shr(160, sum), mask), modulus)),
                    shl(128, mod(and(shr(128, sum), mask), modulus))
                )
            )
        }
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256 out) {
        assembly ("memory-safe") {
            let modulus := 0x7f000001
            let mask := 0xffffffff
            let tmp :=
                sub(add(a, 0x7f0000017f0000017f0000017f00000100000000000000000000000000000000), b)

            out := or(
                or(
                    shl(224, mod(shr(224, tmp), modulus)),
                    shl(192, mod(and(shr(192, tmp), mask), modulus))
                ),
                or(
                    shl(160, mod(and(shr(160, tmp), mask), modulus)),
                    shl(128, mod(and(shr(128, tmp), mask), modulus))
                )
            )
        }
    }

    function neg(uint256 a) internal pure returns (uint256) {
        return sub(0, a);
    }

    function mul(uint256 a, uint256 b) internal pure returns (uint256 out) {
        uint256 a0 = a >> 224;
        uint256 a1 = (a >> 192) & COEFF_MASK;
        uint256 a2 = (a >> 160) & COEFF_MASK;
        uint256 a3 = (a >> 128) & COEFF_MASK;
        uint256 b0 = b >> 224;
        uint256 b1 = (b >> 192) & COEFF_MASK;
        uint256 b2 = (b >> 160) & COEFF_MASK;
        uint256 b3 = (b >> 128) & COEFF_MASK;

        unchecked {
            // Max intermediate sum < 10 * (2^31)^2 < 2^66, completely overflow-free in uint256.
            uint256 c0 = a0 * b0 + KoalaBear.W * (a1 * b3 + a2 * b2 + a3 * b1);
            uint256 c1 = a0 * b1 + a1 * b0 + KoalaBear.W * (a2 * b3 + a3 * b2);
            uint256 c2 = a0 * b2 + a1 * b1 + a2 * b0 + KoalaBear.W * (a3 * b3);
            uint256 c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;

            c0 %= KoalaBear.MODULUS;
            c1 %= KoalaBear.MODULUS;
            c2 %= KoalaBear.MODULUS;
            c3 %= KoalaBear.MODULUS;

            out = (c0 << 224) | (c1 << 192) | (c2 << 160) | (c3 << 128);
        }
    }

    function square(uint256 a) internal pure returns (uint256 out) {
        uint256 a0 = a >> 224;
        uint256 a1 = (a >> 192) & COEFF_MASK;
        uint256 a2 = (a >> 160) & COEFF_MASK;
        uint256 a3 = (a >> 128) & COEFF_MASK;

        unchecked {
            uint256 a0a0 = a0 * a0;
            uint256 a0a1 = a0 * a1;
            uint256 a0a2 = a0 * a2;
            uint256 a0a3 = a0 * a3;
            uint256 a1a1 = a1 * a1;
            uint256 a1a2 = a1 * a2;
            uint256 a1a3 = a1 * a3;
            uint256 a2a2 = a2 * a2;
            uint256 a2a3 = a2 * a3;
            uint256 a3a3 = a3 * a3;

            uint256 c0 = a0a0 + KoalaBear.W * (a2a2 + (2 * a1a3));
            uint256 c1 = (2 * a0a1) + KoalaBear.W * (2 * a2a3);
            uint256 c2 = (2 * a0a2) + a1a1 + KoalaBear.W * a3a3;
            uint256 c3 = (2 * a0a3) + (2 * a1a2);

            c0 %= KoalaBear.MODULUS;
            c1 %= KoalaBear.MODULUS;
            c2 %= KoalaBear.MODULUS;
            c3 %= KoalaBear.MODULUS;

            out = (c0 << 224) | (c1 << 192) | (c2 << 160) | (c3 << 128);
        }
    }

    function mulBase(uint256 a, uint256 scalar) internal pure returns (uint256 out) {
        if (scalar >= KoalaBear.MODULUS) {
            revert BaseScalarOutOfRange(scalar);
        }
        assembly ("memory-safe") {
            let modulus := 0x7f000001
            let mask := 0xffffffff
            out := or(
                or(
                    shl(224, mulmod(shr(224, a), scalar, modulus)),
                    shl(192, mulmod(and(shr(192, a), mask), scalar, modulus))
                ),
                or(
                    shl(160, mulmod(and(shr(160, a), mask), scalar, modulus)),
                    shl(128, mulmod(and(shr(128, a), mask), scalar, modulus))
                )
            )
        }
    }

    function mulByW(uint256 a) internal pure returns (uint256) {
        return mulBase(a, KoalaBear.W);
    }

    /// @notice Multiplicative inverse in F_{p^4} using Frobenius norm.
    function inv(uint256 a) internal pure returns (uint256) {
        if ((a >> 128) == 0) {
            revert ZeroExt4Inverse();
        }

        uint256 prodConj = _frobenius(a);
        prodConj = _frobenius(mul(prodConj, a));
        prodConj = _frobenius(mul(prodConj, a));

        uint256[4] memory lhs = unpack(a);
        uint256[4] memory rhs = unpack(prodConj);
        uint256 norm = _norm(lhs, rhs);
        if (norm % KoalaBear.MODULUS == 0) {
            revert ZeroExt4Inverse();
        }

        return mulBase(prodConj, KoalaBear.inv(norm));
    }

    function div(uint256 a, uint256 b) internal pure returns (uint256) {
        return mul(a, inv(b));
    }

    function pow(uint256 a, uint256 exponent) internal pure returns (uint256 result) {
        result = ONE;
        uint256 base = a;
        while (exponent > 0) {
            if ((exponent & 1) != 0) {
                result = mul(result, base);
            }
            exponent >>= 1;
            if (exponent > 0) {
                base = square(base);
            }
        }
    }

    /// @notice Evaluate the unique degree-2 polynomial passing through (0, e0), (1, e1), (2, e2) at `r`.
    function extrapolate012(uint256 e0, uint256 e1, uint256 e2, uint256 r)
        internal
        pure
        returns (uint256)
    {
        uint256 q1Packed;
        uint256 q2Packed;

        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff
            let invTwo := 1065353217
            let twoM := 0xfe000002
            let fourM := 0x1fc000004

            let c0 := shr(224, e0)
            let c1 := shr(224, e1)
            let c2 := shr(224, e2)
            q2Packed := shl(224, mulmod(sub(add(add(c0, c2), twoM), add(c1, c1)), invTwo, M))
            q1Packed :=
                shl(224, mulmod(sub(add(shl(2, c1), fourM), add(c2, mul(c0, 3))), invTwo, M))

            c0 := and(shr(192, e0), mask)
            c1 := and(shr(192, e1), mask)
            c2 := and(shr(192, e2), mask)
            q2Packed := or(
                q2Packed,
                shl(192, mulmod(sub(add(add(c0, c2), twoM), add(c1, c1)), invTwo, M))
            )
            q1Packed := or(
                q1Packed,
                shl(192, mulmod(sub(add(shl(2, c1), fourM), add(c2, mul(c0, 3))), invTwo, M))
            )

            c0 := and(shr(160, e0), mask)
            c1 := and(shr(160, e1), mask)
            c2 := and(shr(160, e2), mask)
            q2Packed := or(
                q2Packed,
                shl(160, mulmod(sub(add(add(c0, c2), twoM), add(c1, c1)), invTwo, M))
            )
            q1Packed := or(
                q1Packed,
                shl(160, mulmod(sub(add(shl(2, c1), fourM), add(c2, mul(c0, 3))), invTwo, M))
            )

            c0 := and(shr(128, e0), mask)
            c1 := and(shr(128, e1), mask)
            c2 := and(shr(128, e2), mask)
            q2Packed := or(
                q2Packed,
                shl(128, mulmod(sub(add(add(c0, c2), twoM), add(c1, c1)), invTwo, M))
            )
            q1Packed := or(
                q1Packed,
                shl(128, mulmod(sub(add(shl(2, c1), fourM), add(c2, mul(c0, 3))), invTwo, M))
            )
        }

        return add(e0, mul(r, add(q1Packed, mul(r, q2Packed))));
    }

    /// @notice Multilinear equality polynomial eq(p, q) = prod_i (p_i*q_i + (1-p_i)*(1-q_i)).
    function eqPolyEval(uint256[] memory p, uint256[] memory q)
        internal
        pure
        returns (uint256 acc)
    {
        if (p.length != q.length) {
            revert InvalidLength();
        }
        acc = ONE;
        unchecked {
            for (uint256 i = 0; i < p.length; ++i) {
                uint256 term = add(ONE, sub(sub(mulBase(mul(p[i], q[i]), 2), p[i]), q[i]));
                acc = mul(acc, term);
            }
        }
    }

    /// @notice Linear fold a0 + r * (a1 - a0).
    function foldOnce(uint256 a0, uint256 a1, uint256 r) internal pure returns (uint256) {
        return add(a0, mul(r, sub(a1, a0)));
    }

    /// @notice Evaluate multilinear extension given evaluations on {0,1}^n at `point`.
    function evaluateHypercube(uint256[] memory evals, uint256[] memory point)
        internal
        pure
        returns (uint256)
    {
        uint256 size = evals.length;
        if (size == 0 || (size & (size - 1)) != 0 || size != (uint256(1) << point.length)) {
            revert InvalidLength();
        }

        if (point.length == 0) {
            return evals[0];
        }
        unchecked {
            for (uint256 i = 0; i < point.length; ++i) {
                size >>= 1;
                uint256 r = point[i];
                for (uint256 j = 0; j < size; ++j) {
                    evals[j] = foldOnce(evals[j], evals[j + size], r);
                }
            }
        }
        return evals[0];
    }

    /// @notice Evaluate a multilinear polynomial given in monomial/coefficient basis `coeffs[0..2^n-1]`
    ///         at `point = [r_0, ..., r_{n-1}]`: sum_{b in {0,1}^n} coeffs[b] * prod_i (b_i ? r_i : 1).
    /// @dev Matches univariate monomial evaluation `evalPolyAtBase(coeffs, x)` at `point = [x^(2^(n-1)), ..., x^2, x]` (Audit C-06).
    function evalMultilinearCoeffs(uint256[] memory coeffs, uint256[] memory point)
        internal
        pure
        returns (uint256)
    {
        uint256 size = coeffs.length;
        if (size == 0 || (size & (size - 1)) != 0 || size != (uint256(1) << point.length)) {
            revert InvalidLength();
        }
        if (point.length == 0) {
            return coeffs[0];
        }
        unchecked {
            for (uint256 i = 0; i < point.length; ++i) {
                size >>= 1;
                uint256 r = point[i];
                for (uint256 j = 0; j < size; ++j) {
                    coeffs[j] = add(coeffs[j], mul(r, coeffs[j + size]));
                }
            }
        }
        return coeffs[0];
    }

    function _frobenius(uint256 a) private pure returns (uint256) {
        uint256[4] memory coeffs = unpack(a);
        uint256 running = 1;
        unchecked {
            for (uint256 i = 0; i < DEGREE; ++i) {
                coeffs[i] = KoalaBear.mul(coeffs[i], running);
                running = KoalaBear.mul(running, DTH_ROOT);
            }
        }
        return pack(coeffs);
    }

    function _norm(uint256[4] memory a, uint256[4] memory b) private pure returns (uint256) {
        uint256 wCoeff;
        unchecked {
            for (uint256 i = 1; i < DEGREE; ++i) {
                wCoeff = KoalaBear.add(wCoeff, KoalaBear.mul(a[i], b[DEGREE - i]));
            }
        }
        return KoalaBear.add(KoalaBear.mul(a[0], b[0]), KoalaBear.mul(KoalaBear.W, wCoeff));
    }
}
