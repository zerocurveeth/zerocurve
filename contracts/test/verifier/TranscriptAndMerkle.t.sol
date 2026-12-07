// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "../../src/verifier/KoalaBearExt6.sol";
import { KeccakTranscript } from "../../src/verifier/KeccakTranscript.sol";
import { KeccakMerkleVerifier } from "../../src/verifier/KeccakMerkleVerifier.sol";

contract TranscriptAndMerkleTest is Test {
    using KeccakTranscript for KeccakTranscript.State;

    function testTranscriptMatchesPlonky3SerializingChallengerSemantics() public pure {
        // Verify exact byte layout: observeBase(0x01020304) appends LE bytes [04, 03, 02, 01]
        KeccakTranscript.State memory st = KeccakTranscript.init("");
        st.observeBase(0x01020304);
        assertEq(st.debugInputHash(), keccak256(hex"04030201"));

        // First flush produces digest = keccak256(hex"04030201").
        // Plonky3 HashChallenger pops from the end of the 32-byte digest and parses u32::from_le_bytes,
        // which equals the lowest 32 bits of the big-endian digest masked by 0x7fffffff (if < MODULUS).
        bytes32 d = keccak256(hex"04030201");
        uint256 firstWord = uint32(uint256(d)) & 0x7fffffff;
        if (firstWord < KoalaBear.MODULUS) {
            assertEq(st.sampleBase(), firstWord);
        } else {
            uint256 secondWord = uint32(uint256(d >> 32)) & 0x7fffffff;
            assertEq(st.sampleBase(), secondWord);
        }
    }

    function testTranscriptAvalancheOnPublicInputs() public pure {
        KeccakTranscript.State memory s1 = KeccakTranscript.init("stark-eth-pool-v1");
        s1.observeBytes32(bytes32(uint256(0x1111)));
        s1.observeAddress(address(0xdead));
        s1.observeUint256(1 ether);
        Ext6 c1 = s1.sampleExt6();

        // Flip 1 bit in fee
        KeccakTranscript.State memory s2 = KeccakTranscript.init("stark-eth-pool-v1");
        s2.observeBytes32(bytes32(uint256(0x1111)));
        s2.observeAddress(address(0xdead));
        s2.observeUint256(1 ether + 1);
        Ext6 c2 = s2.sampleExt6();

        assertTrue(Ext6.unwrap(c1) != Ext6.unwrap(c2));
    }

    function testTranscriptPowGrinding() public pure {
        KeccakTranscript.State memory base = KeccakTranscript.init("pow-test");
        base.observeBase(42);
        bytes32 digestBefore = base.debugInputHash();

        uint256 bits = 6;
        uint256 foundWitness = type(uint256).max;
        for (uint256 w = 0; w < 2048; ++w) {
            KeccakTranscript.State memory probe = KeccakTranscript.init("pow-test");
            probe.observeBase(42);
            if (probe.checkWitness(bits, w)) {
                foundWitness = w;
                break;
            }
        }
        assertTrue(foundWitness != type(uint256).max, "should find 6-bit PoW witness");
        assertEq(base.debugInputHash(), digestBefore);

        KeccakTranscript.State memory verifier = KeccakTranscript.init("pow-test");
        verifier.observeBase(42);
        assertTrue(verifier.checkWitness(bits, foundWitness));
    }

    function testMerkleSingleAndBatchedFrontierMatch() public pure {
        // Build a depth-3 tree (8 leaves), 32-byte digests
        bytes32[] memory leaves = new bytes32[](8);
        for (uint256 i = 0; i < 8; ++i) {
            uint256[] memory row = new uint256[](2);
            row[0] = i * 10 + 1;
            row[1] = i * 10 + 2;
            leaves[i] = KeccakMerkleVerifier.hashLeafBase(row, 32);
        }

        bytes32[4] memory l1;
        for (uint256 i = 0; i < 4; ++i) {
            l1[i] = KeccakMerkleVerifier.compressNode(leaves[2 * i], leaves[2 * i + 1], 32);
        }
        bytes32[2] memory l2;
        l2[0] = KeccakMerkleVerifier.compressNode(l1[0], l1[1], 32);
        l2[1] = KeccakMerkleVerifier.compressNode(l1[2], l1[3], 32);
        bytes32 root = KeccakMerkleVerifier.compressNode(l2[0], l2[1], 32);

        // Single-path verification for leaf 5 (bits: 1, 0, 1)
        bytes32[] memory path5 = new bytes32[](3);
        path5[0] = leaves[4];
        path5[1] = l1[3];
        path5[2] = l2[0];
        assertTrue(KeccakMerkleVerifier.verifySinglePath(leaves[5], 5, path5, root, 32));

        // Corrupting 1 bit of path fails
        path5[1] = bytes32(uint256(path5[1]) ^ 1);
        assertFalse(KeccakMerkleVerifier.verifySinglePath(leaves[5], 5, path5, root, 32));

        // Batched frontier opening for indices [0, 1, 5]:
        // Level 0: (0,1) merge in-frontier -> parent 0 (l1[0]); leaf 5 needs sibling leaves[4] -> parent 2 (l1[2])
        // Level 1: node 0 needs sibling l1[1] -> parent 0 (l2[0]); node 2 needs sibling l1[3] -> parent 1 (l2[1])
        // Level 2: (0,1) merge in-frontier -> root!
        uint256[] memory indices = new uint256[](3);
        indices[0] = 0;
        indices[1] = 1;
        indices[2] = 5;
        bytes32[] memory opened = new bytes32[](3);
        opened[0] = leaves[0];
        opened[1] = leaves[1];
        opened[2] = leaves[5];
        bytes32[] memory decomm = new bytes32[](3);
        decomm[0] = leaves[4];
        decomm[1] = l1[1];
        decomm[2] = l1[3];

        bytes32 computed =
            KeccakMerkleVerifier.computeRootFromLeafHashes(indices, opened, 3, decomm, 32);
        assertEq(computed, root);
    }

    function testSortAndUniquify() public pure {
        uint256[] memory arr = new uint256[](6);
        arr[0] = 9;
        arr[1] = 2;
        arr[2] = 7;
        arr[3] = 2;
        arr[4] = 9;
        arr[5] = 1;
        uint256[] memory out = KeccakMerkleVerifier.sortAndUniquify(arr);
        assertEq(out.length, 4);
        assertEq(out[0], 1);
        assertEq(out[1], 2);
        assertEq(out[2], 7);
        assertEq(out[3], 9);
    }
}
