// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";

/// @notice Packed degree-6 extension field element in F_{p^6} = F_p[X] / (X^6 - X^3 + 1) over KoalaBear.
/// @dev Six canonical 32-bit limbs (< p = 0x7f000001) packed into the low 192 bits of a single uint256:
///      c0 | (c1 << 32) | (c2 << 64) | (c3 << 96) | (c4 << 128) | (c5 << 160).
///      Top 64 bits [255..192] MUST be zero. Enables carry-free SIMD add/sub and zero heap allocation.
type Ext6 is uint256;

/// @title KoalaBearExt6
/// @notice Sextic cyclotomic extension field F_{p^6} = F_p[X] / (X^6 - X^3 + 1) over KoalaBear
///         (p = 2^31 - 2^24 + 1 = 0x7f000001, p == 11 mod 18 => Phi_18(X) is irreducible).
library KoalaBearExt6 {
    uint256 internal constant DEGREE = 6;
    uint256 internal constant EXT_BYTES = 24;
    uint256 internal constant COEFF_MASK = 0xffffffff;
    uint256 internal constant HIGH_64_MASK = uint256(type(uint64).max) << 192;
    uint256 internal constant PACKED_MODULUS = uint256(KoalaBear.MODULUS)
        | (uint256(KoalaBear.MODULUS) << 32) | (uint256(KoalaBear.MODULUS) << 64)
        | (uint256(KoalaBear.MODULUS) << 96) | (uint256(KoalaBear.MODULUS) << 128)
        | (uint256(KoalaBear.MODULUS) << 160);
    uint256 internal constant M2 = KoalaBear.MODULUS * KoalaBear.MODULUS;
    uint256 internal constant M2_3 = 3 * M2;
    uint256 internal constant M2_5 = 5 * M2;
    uint256 internal constant M2_7 = 7 * M2;

    Ext6 internal constant ZERO = Ext6.wrap(0);
    Ext6 internal constant ONE = Ext6.wrap(1);

    error BaseScalarOutOfRange(uint256 value);
    error PackedExt6OutOfRange(uint256 packed);
    error ZeroExt6Inverse();

    function pack(uint256[6] memory coeffs) internal pure returns (Ext6) {
        return pack6(coeffs[0], coeffs[1], coeffs[2], coeffs[3], coeffs[4], coeffs[5]);
    }

    function pack6(
        uint256 c0,
        uint256 c1,
        uint256 c2,
        uint256 c3,
        uint256 c4,
        uint256 c5
    ) internal pure returns (Ext6) {
        if (
            c0 >= KoalaBear.MODULUS || c1 >= KoalaBear.MODULUS || c2 >= KoalaBear.MODULUS
                || c3 >= KoalaBear.MODULUS || c4 >= KoalaBear.MODULUS || c5 >= KoalaBear.MODULUS
        ) {
            uint256 bad = c0 >= KoalaBear.MODULUS
                ? c0
                : c1 >= KoalaBear.MODULUS
                    ? c1
                    : c2 >= KoalaBear.MODULUS
                        ? c2
                        : c3 >= KoalaBear.MODULUS ? c3 : c4 >= KoalaBear.MODULUS ? c4 : c5;
            revert BaseScalarOutOfRange(bad);
        }
        unchecked {
            return Ext6.wrap(
                c0 | (c1 << 32) | (c2 << 64) | (c3 << 96) | (c4 << 128) | (c5 << 160)
            );
        }
    }

    function unpack(Ext6 a) internal pure returns (uint256[6] memory coeffs) {
        uint256 v = Ext6.unwrap(a);
        unchecked {
            coeffs[0] = v & COEFF_MASK;
            coeffs[1] = (v >> 32) & COEFF_MASK;
            coeffs[2] = (v >> 64) & COEFF_MASK;
            coeffs[3] = (v >> 96) & COEFF_MASK;
            coeffs[4] = (v >> 128) & COEFF_MASK;
            coeffs[5] = (v >> 160) & COEFF_MASK;
        }
    }

    function validate(Ext6 a) internal pure returns (Ext6) {
        uint256 v = Ext6.unwrap(a);
        unchecked {
            if (
                (v & HIGH_64_MASK) != 0 || (v & COEFF_MASK) >= KoalaBear.MODULUS
                    || ((v >> 32) & COEFF_MASK) >= KoalaBear.MODULUS
                    || ((v >> 64) & COEFF_MASK) >= KoalaBear.MODULUS
                    || ((v >> 96) & COEFF_MASK) >= KoalaBear.MODULUS
                    || ((v >> 128) & COEFF_MASK) >= KoalaBear.MODULUS
                    || ((v >> 160) & COEFF_MASK) >= KoalaBear.MODULUS
            ) {
                revert PackedExt6OutOfRange(v);
            }
        }
        return a;
    }

    function fromBase(uint256 value) internal pure returns (Ext6) {
        if (value >= KoalaBear.MODULUS) {
            revert BaseScalarOutOfRange(value);
        }
        return Ext6.wrap(value);
    }

    function add(Ext6 a, Ext6 b) internal pure returns (Ext6 out) {
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff
            let s := add(a, b)
            out := or(
                or(
                    or(mod(and(s, mask), M), shl(32, mod(and(shr(32, s), mask), M))),
                    or(
                        shl(64, mod(and(shr(64, s), mask), M)),
                        shl(96, mod(and(shr(96, s), mask), M))
                    )
                ),
                or(
                    shl(128, mod(and(shr(128, s), mask), M)),
                    shl(160, mod(and(shr(160, s), mask), M))
                )
            )
        }
    }

    function sub(Ext6 a, Ext6 b) internal pure returns (Ext6 out) {
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff
            let tmp :=
                sub(add(a, 0x00000000000000007f0000017f0000017f0000017f0000017f0000017f000001), b)
            out := or(
                or(
                    or(mod(and(tmp, mask), M), shl(32, mod(and(shr(32, tmp), mask), M))),
                    or(
                        shl(64, mod(and(shr(64, tmp), mask), M)),
                        shl(96, mod(and(shr(96, tmp), mask), M))
                    )
                ),
                or(
                    shl(128, mod(and(shr(128, tmp), mask), M)),
                    shl(160, mod(and(shr(160, tmp), mask), M))
                )
            )
        }
    }

    function neg(Ext6 a) internal pure returns (Ext6) {
        return sub(ZERO, a);
    }

    function mulBase(Ext6 a, uint256 scalar) internal pure returns (Ext6 out) {
        if (scalar >= KoalaBear.MODULUS) {
            revert BaseScalarOutOfRange(scalar);
        }
        assembly ("memory-safe") {
            let M := 0x7f000001
            let mask := 0xffffffff
            out := or(
                or(
                    or(mulmod(and(a, mask), scalar, M), shl(32, mulmod(and(shr(32, a), mask), scalar, M))),
                    or(
                        shl(64, mulmod(and(shr(64, a), mask), scalar, M)),
                        shl(96, mulmod(and(shr(96, a), mask), scalar, M))
                    )
                ),
                or(
                    shl(128, mulmod(and(shr(128, a), mask), scalar, M)),
                    shl(160, mulmod(and(shr(160, a), mask), scalar, M))
                )
            )
        }
    }

    /// @notice Exact multiplication in F_p[X]/(X^6 - X^3 + 1): X^6 = X^3 - 1, X^9 = -1.
    function mul(Ext6 a, Ext6 b) internal pure returns (Ext6) {
        uint256 av = Ext6.unwrap(a);
        uint256 bv = Ext6.unwrap(b);
        unchecked {
            uint256 a0 = av & COEFF_MASK;
            uint256 a1 = (av >> 32) & COEFF_MASK;
            uint256 a2 = (av >> 64) & COEFF_MASK;
            uint256 a3 = (av >> 96) & COEFF_MASK;
            uint256 a4 = (av >> 128) & COEFF_MASK;
            uint256 a5 = (av >> 160) & COEFF_MASK;

            uint256 c6 = a1 * ((bv >> 160) & COEFF_MASK) + a2 * ((bv >> 128) & COEFF_MASK)
                + a3 * ((bv >> 96) & COEFF_MASK) + a4 * ((bv >> 64) & COEFF_MASK)
                + a5 * ((bv >> 32) & COEFF_MASK);
            uint256 c7 = a2 * ((bv >> 160) & COEFF_MASK) + a3 * ((bv >> 128) & COEFF_MASK)
                + a4 * ((bv >> 96) & COEFF_MASK) + a5 * ((bv >> 64) & COEFF_MASK);
            uint256 c8 = a3 * ((bv >> 160) & COEFF_MASK) + a4 * ((bv >> 128) & COEFF_MASK)
                + a5 * ((bv >> 96) & COEFF_MASK);

            uint256 out = (
                a0 * (bv & COEFF_MASK) + M2_7 - c6
                    - (a4 * ((bv >> 160) & COEFF_MASK) + a5 * ((bv >> 128) & COEFF_MASK))
            ) % KoalaBear.MODULUS;

            out |= (
                (
                    a0 * ((bv >> 32) & COEFF_MASK) + a1 * (bv & COEFF_MASK) + M2_5 - c7
                        - (a5 * ((bv >> 160) & COEFF_MASK))
                ) % KoalaBear.MODULUS
            ) << 32;

            out |= (
                (
                    a0 * ((bv >> 64) & COEFF_MASK) + a1 * ((bv >> 32) & COEFF_MASK)
                        + a2 * (bv & COEFF_MASK) + M2_3 - c8
                ) % KoalaBear.MODULUS
            ) << 64;

            out |= (
                (
                    a0 * ((bv >> 96) & COEFF_MASK) + a1 * ((bv >> 64) & COEFF_MASK)
                        + a2 * ((bv >> 32) & COEFF_MASK) + a3 * (bv & COEFF_MASK) + c6
                ) % KoalaBear.MODULUS
            ) << 96;

            out |= (
                (
                    a0 * ((bv >> 128) & COEFF_MASK) + a1 * ((bv >> 96) & COEFF_MASK)
                        + a2 * ((bv >> 64) & COEFF_MASK) + a3 * ((bv >> 32) & COEFF_MASK)
                        + a4 * (bv & COEFF_MASK) + c7
                ) % KoalaBear.MODULUS
            ) << 128;

            out |= (
                (
                    a0 * ((bv >> 160) & COEFF_MASK) + a1 * ((bv >> 128) & COEFF_MASK)
                        + a2 * ((bv >> 96) & COEFF_MASK) + a3 * ((bv >> 64) & COEFF_MASK)
                        + a4 * ((bv >> 32) & COEFF_MASK) + a5 * (bv & COEFF_MASK) + c8
                ) % KoalaBear.MODULUS
            ) << 160;

            return Ext6.wrap(out);
        }
    }

    function square(Ext6 a) internal pure returns (Ext6) {
        return mul(a, a);
    }

    function cube(Ext6 a) internal pure returns (Ext6) {
        return mul(mul(a, a), a);
    }

    /// @notice Frobenius endomorphism phi(a) = a^p (p == 11 mod 18, zero multiplications).
    ///         (a0 + a3, a5, -a1 - a4, -a3, a2, a4) mod p.
    function frob(Ext6 a) internal pure returns (Ext6 out) {
        assembly ("memory-safe") {
            let M := 0x7f000001
            let twoM := 0xfe000002
            let mask := 0xffffffff
            let a0 := and(a, mask)
            let a1 := and(shr(32, a), mask)
            let a2 := and(shr(64, a), mask)
            let a3 := and(shr(96, a), mask)
            let a4 := and(shr(128, a), mask)
            let a5 := and(shr(160, a), mask)

            let r0 := mod(add(a0, a3), M)
            let r2 := mod(sub(twoM, add(a1, a4)), M)
            let r3 := mod(sub(M, a3), M)

            out := or(
                or(or(r0, shl(32, a5)), or(shl(64, r2), shl(96, r3))),
                or(shl(128, a2), shl(160, a4))
            )
        }
    }

    /// @notice Frobenius^3 involution phi^3(a) = a^(p^3) (zero multiplications).
    ///         (a0 + a3, a2, a1, -a3, -a2 - a5, -a1 - a4) mod p.
    function frob3(Ext6 a) internal pure returns (Ext6 out) {
        assembly ("memory-safe") {
            let M := 0x7f000001
            let twoM := 0xfe000002
            let mask := 0xffffffff
            let a0 := and(a, mask)
            let a1 := and(shr(32, a), mask)
            let a2 := and(shr(64, a), mask)
            let a3 := and(shr(96, a), mask)
            let a4 := and(shr(128, a), mask)
            let a5 := and(shr(160, a), mask)

            let r0 := mod(add(a0, a3), M)
            let r3 := mod(sub(M, a3), M)
            let r4 := mod(sub(twoM, add(a2, a5)), M)
            let r5 := mod(sub(twoM, add(a1, a4)), M)

            out := or(
                or(or(r0, shl(32, a2)), or(shl(64, a1), shl(96, r3))),
                or(shl(128, r4), shl(160, r5))
            )
        }
    }

    /// @notice Exact multiplicative inverse in F_{p^6} using 3 Ext6 muls + 1 norm dot product + 1 KoalaBear.inv + 1 mulBase.
    function inv(Ext6 a) internal pure returns (Ext6) {
        if (Ext6.unwrap(a) == 0) {
            revert ZeroExt6Inverse();
        }
        Ext6 f3a = frob3(a);
        Ext6 b = mul(a, f3a);
        Ext6 fb = frob(b);
        Ext6 t = mul(fb, frob(fb));
        uint256 norm = _normDot(b, t);
        if (norm == 0) {
            revert ZeroExt6Inverse();
        }
        return mulBase(mul(f3a, t), KoalaBear.inv(norm));
    }

    function div(Ext6 a, Ext6 b) internal pure returns (Ext6) {
        return mul(a, inv(b));
    }

    function pow(Ext6 a, uint256 exponent) internal pure returns (Ext6 result) {
        result = ONE;
        Ext6 base = a;
        while (exponent > 0) {
            if ((exponent & 1) != 0) {
                result = mul(result, base);
            }
            exponent >>= 1;
            if (exponent > 0) {
                base = mul(base, base);
            }
        }
    }

    /// @dev Constant-term projection `(b * t)[0] = (c0 - c6 - c9) mod p` for Frobenius norm.
    function _normDot(Ext6 b, Ext6 t) private pure returns (uint256) {
        uint256 bv = Ext6.unwrap(b);
        uint256 tv = Ext6.unwrap(t);
        unchecked {
            uint256 c6 = ((bv >> 32) & COEFF_MASK) * ((tv >> 160) & COEFF_MASK)
                + ((bv >> 64) & COEFF_MASK) * ((tv >> 128) & COEFF_MASK)
                + ((bv >> 96) & COEFF_MASK) * ((tv >> 96) & COEFF_MASK)
                + ((bv >> 128) & COEFF_MASK) * ((tv >> 64) & COEFF_MASK)
                + ((bv >> 160) & COEFF_MASK) * ((tv >> 32) & COEFF_MASK);
            uint256 c9 = ((bv >> 128) & COEFF_MASK) * ((tv >> 160) & COEFF_MASK)
                + ((bv >> 160) & COEFF_MASK) * ((tv >> 128) & COEFF_MASK);
            return ((bv & COEFF_MASK) * (tv & COEFF_MASK) + M2_7 - c6 - c9) % KoalaBear.MODULUS;
        }
    }
}
