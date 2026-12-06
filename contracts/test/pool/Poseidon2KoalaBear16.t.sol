// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Poseidon2KoalaBear16} from "../../src/pool/Poseidon2KoalaBear16.sol";

contract Poseidon2KoalaBear16Harness {
    function permute(uint32[16] memory input) external pure returns (uint32[16] memory) {
        return Poseidon2KoalaBear16.permute(input);
    }

    function compress(uint32[8] memory left, uint32[8] memory right) external pure returns (uint32[8] memory) {
        return Poseidon2KoalaBear16.compress(left, right);
    }

    function compressBytes32(bytes32 left, bytes32 right) external pure returns (bytes32) {
        return Poseidon2KoalaBear16.compressBytes32(left, right);
    }

    function packDigest(uint32[8] memory digest) external pure returns (bytes32) {
        return Poseidon2KoalaBear16.packDigest(digest);
    }

    function unpackDigest(bytes32 word) external pure returns (uint32[8] memory) {
        return Poseidon2KoalaBear16.unpackDigest(word);
    }
}

contract Poseidon2KoalaBear16Test is Test {
    Poseidon2KoalaBear16Harness internal harness;

    function setUp() public {
        harness = new Poseidon2KoalaBear16Harness();
    }

    /// @notice Official Plonky3 KAT from `koala-bear/src/poseidon2.rs::test_default_koalabear_poseidon2_width_16`.
    function test_Plonky3OfficialKatWidth16() public view {
        uint32[16] memory input = [
            uint32(894848333),
            1437655012,
            1200606629,
            1690012884,
            71131202,
            1749206695,
            1717947831,
            120589055,
            19776022,
            42382981,
            1831865506,
            724844064,
            171220207,
            1299207443,
            227047920,
            1783754913
        ];

        uint32[16] memory expected = [
            uint32(1934285469),
            604889435,
            133449501,
            1026180808,
            1830659359,
            176667110,
            1391183747,
            351743874,
            1238264085,
            1292768839,
            2023573270,
            1201586780,
            1360691759,
            1230682461,
            748270449,
            651545025
        ];

        uint32[16] memory actual = harness.permute(input);
        for (uint256 i = 0; i < 16; ++i) {
            assertEq(actual[i], expected[i], "Plonky3 KAT mismatch");
        }
    }

    /// @notice All-zero input permutation & 2-to-1 compression KAT verified against Plonky3 reference.
    function test_AllZeroPermutationAndCompression() public view {
        uint32[16] memory zeros;
        uint32[16] memory expected = [
            uint32(1467453764),
            68262570,
            2085334433,
            1711169726,
            869537427,
            698494029,
            1998923102,
            727938840,
            1236421175,
            857433239,
            1995651691,
            1526804549,
            968729910,
            15322618,
            1511105384,
            1900792116
        ];

        uint32[16] memory permOut = harness.permute(zeros);
        for (uint256 i = 0; i < 16; ++i) {
            assertEq(permOut[i], expected[i], "All-zero perm mismatch");
        }

        uint32[8] memory zeroDigest;
        uint32[8] memory compOut = harness.compress(zeroDigest, zeroDigest);
        for (uint256 i = 0; i < 8; ++i) {
            assertEq(compOut[i], expected[i], "All-zero compress mismatch");
        }

        bytes32 packedComp = harness.compressBytes32(bytes32(0), bytes32(0));
        assertEq(packedComp, harness.packDigest(compOut), "Packed compress mismatch");
    }

    /// @notice Compression of two non-zero digests matches Plonky3 KAT first 8 elements.
    function test_CompressMatchesPlonky3Kat() public view {
        uint32[8] memory left = [
            uint32(894848333),
            1437655012,
            1200606629,
            1690012884,
            71131202,
            1749206695,
            1717947831,
            120589055
        ];
        uint32[8] memory right = [
            uint32(19776022),
            42382981,
            1831865506,
            724844064,
            171220207,
            1299207443,
            227047920,
            1783754913
        ];
        uint32[8] memory expectedPerm = [
            uint32(1934285469),
            604889435,
            133449501,
            1026180808,
            1830659359,
            176667110,
            1391183747,
            351743874
        ];

        bytes32 leftPacked = harness.packDigest(left);
        bytes32 rightPacked = harness.packDigest(right);
        bytes32 outPacked = harness.compressBytes32(leftPacked, rightPacked);
        uint32[8] memory unpacked = harness.unpackDigest(outPacked);

        uint256 p = Poseidon2KoalaBear16.MODULUS;
        for (uint256 i = 0; i < 8; ++i) {
            uint32 expectedFf = uint32((uint256(expectedPerm[i]) + uint256(left[i]) + uint256(right[i])) % p);
            assertEq(unpacked[i], expectedFf, "Davies-Meyer compress bytes32 mismatch");
        }
    }

    function test_PackUnpackRoundTrip() public view {
        uint32[8] memory digest = [uint32(0), 1, 2, 42, 0x7f000000, 123456789, 987654321, 0x7effffff];
        bytes32 packed = harness.packDigest(digest);
        uint32[8] memory unpacked = harness.unpackDigest(packed);
        for (uint256 i = 0; i < 8; ++i) {
            assertEq(unpacked[i], digest[i]);
        }
    }

    function test_RevertNonCanonicalFieldElement() public {
        bytes32 nonCanonical = bytes32(uint256(0x7f000001) << 224);
        vm.expectRevert(abi.encodeWithSelector(Poseidon2KoalaBear16.NonCanonicalFieldElement.selector, 0x7f000001));
        harness.compressBytes32(nonCanonical, bytes32(0));

        bytes32 nonCanonicalLow = bytes32(uint256(0xffffffff));
        vm.expectRevert(abi.encodeWithSelector(Poseidon2KoalaBear16.NonCanonicalFieldElement.selector, 0xffffffff));
        harness.compressBytes32(bytes32(0), nonCanonicalLow);

        uint32[8] memory badDigest;
        badDigest[7] = uint32(Poseidon2KoalaBear16.MODULUS);
        vm.expectRevert(
            abi.encodeWithSelector(Poseidon2KoalaBear16.NonCanonicalFieldElement.selector, Poseidon2KoalaBear16.MODULUS)
        );
        harness.packDigest(badDigest);
    }

    function test_GasCompressBytes32() public view {
        uint256 gasBefore = gasleft();
        bytes32 out = harness.compressBytes32(bytes32(0), bytes32(0));
        uint256 gasUsed = gasBefore - gasleft();
        assertTrue(out != bytes32(0));
        assertLt(gasUsed, 120_000, "compressBytes32 gas unexpectedly high");
    }
}
