// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title KoalaBear
/// @notice Prime field arithmetic for KoalaBear F_p, p = 2^31 - 2^24 + 1 = 0x7f000001.
/// @dev Adapted from MIT-licensed ethereum/sol-whir-p3 with Plonky3 two-adic generator table.
library KoalaBear {
    uint256 internal constant MODULUS = 0x7f000001; // 2,130,706,433
    uint256 internal constant W = 3; // Quartic non-residue (X^4 - 3) and multiplicative generator
    uint256 internal constant TWO_ADICITY = 24;
    uint256 internal constant INV_TWO = 1_065_353_217; // (MODULUS + 1) / 2
    uint256 internal constant NEG_ONE = 0x7f000000; // MODULUS - 1

    error FieldElementOutOfRange(uint256 value);
    error ZeroInverse();
    error TwoAdicityOutOfRange(uint256 logSize);

    /// @notice Validate that `a` is a canonical element in [0, MODULUS).
    function validate(uint256 a) internal pure returns (uint256) {
        if (a >= MODULUS) {
            revert FieldElementOutOfRange(a);
        }
        return a;
    }

    /// @notice Canonical addition for inputs in [0, MODULUS).
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        unchecked {
            uint256 c = a + b;
            return c >= MODULUS ? c - MODULUS : c;
        }
    }

    /// @notice Canonical subtraction for inputs in [0, MODULUS).
    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        unchecked {
            return a >= b ? a - b : a + MODULUS - b;
        }
    }

    /// @notice Canonical negation for input in [0, MODULUS).
    function neg(uint256 a) internal pure returns (uint256) {
        unchecked {
            return a == 0 ? 0 : MODULUS - a;
        }
    }

    /// @notice Field multiplication mod MODULUS.
    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return mulmod(a, b, MODULUS);
    }

    /// @notice Field squaring mod MODULUS.
    function square(uint256 a) internal pure returns (uint256) {
        return mulmod(a, a, MODULUS);
    }

    /// @notice Field exponentiation a^exponent mod MODULUS.
    function pow(uint256 a, uint256 exponent) internal pure returns (uint256 result) {
        assembly ("memory-safe") {
            result := 1
            let m := 0x7f000001
            a := mod(a, m)
            for { } gt(exponent, 0) {
                exponent := shr(1, exponent)
            } {
                if and(exponent, 1) {
                    result := mulmod(result, a, m)
                }
                a := mulmod(a, a, m)
            }
        }
    }

    /// @notice Field multiplicative inverse via Fermat's Little Theorem: a^(p-2) mod p.
    function inv(uint256 a) internal pure returns (uint256) {
        if (a % MODULUS == 0) {
            revert ZeroInverse();
        }
        return pow(a, MODULUS - 2);
    }

    /// @notice Field division a / b mod MODULUS.
    function div(uint256 a, uint256 b) internal pure returns (uint256) {
        return mulmod(a, inv(b), MODULUS);
    }

    /// @notice Returns the canonical primitive 2^logSize-th root of unity matching Plonky3.
    function twoAdicGenerator(uint256 logSize) internal pure returns (uint256) {
        if (logSize > TWO_ADICITY) {
            revert TwoAdicityOutOfRange(logSize);
        }
        // Plonky3 KoalaBearParameters::TWO_ADIC_GENERATORS[24] = 0x6ac49f88
        // g_k = g_24^(2^(24 - k))
        if (logSize == 0) return 0x1;
        if (logSize == 1) return 0x7f000000;
        if (logSize == 2) return 0x7e010002;
        if (logSize == 3) return 0x6832fe4a;
        if (logSize == 4) return 0x08dbd69c;
        if (logSize == 5) return 0x0a28f031;
        if (logSize == 6) return 0x5c4a5b99;
        if (logSize == 7) return 0x29b75a80;
        if (logSize == 8) return 0x17668b8a;
        if (logSize == 9) return 0x27ad539b;
        if (logSize == 10) return 0x334d48c7;
        if (logSize == 11) return 0x7744959c;
        if (logSize == 12) return 0x768fc6fa;
        if (logSize == 13) return 0x303964b2;
        if (logSize == 14) return 0x3e687d4d;
        if (logSize == 15) return 0x45a60e61;
        if (logSize == 16) return 0x6e2f4d7a;
        if (logSize == 17) return 0x163bd499;
        if (logSize == 18) return 0x6c4a8a45;
        if (logSize == 19) return 0x143ef899;
        if (logSize == 20) return 0x514ddcad;
        if (logSize == 21) return 0x484ef19b;
        if (logSize == 22) return 0x205d63c3;
        if (logSize == 23) return 0x68e7dd49;
        return 0x6ac49f88;
    }
}
