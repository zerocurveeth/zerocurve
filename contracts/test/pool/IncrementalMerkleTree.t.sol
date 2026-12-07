// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {IncrementalMerkleTree} from "../../src/pool/IncrementalMerkleTree.sol";
import {Poseidon2KoalaBear16} from "../../src/pool/Poseidon2KoalaBear16.sol";

/// @dev Test-only concrete wrapper exposing `_insert` for IncrementalMerkleTree unit tests.
contract IncrementalMerkleTreeHarness is IncrementalMerkleTree {
    constructor(uint32 _levels) IncrementalMerkleTree(_levels) {}

    function insert(bytes32 leaf) external returns (uint32) {
        return _insert(leaf);
    }
}

contract IncrementalMerkleTreeTest is Test {
    function _makeLeaf(uint32 seed) internal pure returns (bytes32) {
        uint32[8] memory d = [
            seed,
            seed + 1,
            seed + 2,
            seed + 3,
            seed + 4,
            seed + 5,
            seed + 6,
            seed + 7
        ];
        return Poseidon2KoalaBear16.packDigest(d);
    }

    /// @notice Verify every precomputed `zeros(0..31)` matches iterative Poseidon2KoalaBear16 compression.
    function test_PrecomputedZerosMatchPoseidon2() public {
        IncrementalMerkleTreeHarness tree = new IncrementalMerkleTreeHarness(20);
        bytes32 expected = tree.ZERO_VALUE();
        assertEq(tree.zeros(0), expected, "zeros(0) mismatch");

        for (uint256 level = 1; level < 32; ++level) {
            expected = Poseidon2KoalaBear16.compressBytes32(expected, expected);
            assertEq(tree.zeros(level), expected, "zeros(level) mismatch");
        }

        vm.expectRevert(abi.encodeWithSelector(IncrementalMerkleTree.LevelOutOfRange.selector, 32));
        tree.zeros(32);
    }

    function test_InvalidTreeLevelsReverts() public {
        vm.expectRevert(abi.encodeWithSelector(IncrementalMerkleTree.InvalidTreeLevels.selector, 0));
        new IncrementalMerkleTreeHarness(0);

        vm.expectRevert(abi.encodeWithSelector(IncrementalMerkleTree.InvalidTreeLevels.selector, 32));
        new IncrementalMerkleTreeHarness(32);
    }

    function test_InitialStateAndZeroRootRejected() public {
        IncrementalMerkleTreeHarness tree = new IncrementalMerkleTreeHarness(20);
        bytes32 initRoot = tree.getLastRoot();
        assertEq(initRoot, tree.zeros(20));
        assertTrue(tree.isKnownRoot(initRoot));
        assertFalse(tree.isKnownRoot(bytes32(0)));
        assertEq(tree.nextIndex(), 0);
        assertEq(tree.currentRootIndex(), 0);
    }

    /// @notice Verify depth-2 incremental insertions against an explicit full 4-leaf Merkle tree.
    function test_InsertMatchesReferenceFullTreeDepth2() public {
        IncrementalMerkleTreeHarness tree = new IncrementalMerkleTreeHarness(2);
        bytes32 z0 = tree.zeros(0);
        bytes32 z1 = tree.zeros(1);

        bytes32 l0 = _makeLeaf(100);
        bytes32 l1 = _makeLeaf(200);
        bytes32 l2 = _makeLeaf(300);
        bytes32 l3 = _makeLeaf(400);

        // Insert leaf 0: root = H(H(l0, z0), z1)
        assertEq(tree.insert(l0), 0);
        bytes32 h01_a = Poseidon2KoalaBear16.compressBytes32(l0, z0);
        bytes32 expectedRoot0 = Poseidon2KoalaBear16.compressBytes32(h01_a, z1);
        assertEq(tree.getLastRoot(), expectedRoot0, "root after leaf 0 mismatch");

        // Insert leaf 1: root = H(H(l0, l1), z1)
        assertEq(tree.insert(l1), 1);
        bytes32 h01 = Poseidon2KoalaBear16.compressBytes32(l0, l1);
        bytes32 expectedRoot1 = Poseidon2KoalaBear16.compressBytes32(h01, z1);
        assertEq(tree.getLastRoot(), expectedRoot1, "root after leaf 1 mismatch");

        // Insert leaf 2: root = H(H(l0, l1), H(l2, z0))
        assertEq(tree.insert(l2), 2);
        bytes32 h23_a = Poseidon2KoalaBear16.compressBytes32(l2, z0);
        bytes32 expectedRoot2 = Poseidon2KoalaBear16.compressBytes32(h01, h23_a);
        assertEq(tree.getLastRoot(), expectedRoot2, "root after leaf 2 mismatch");

        // Insert leaf 3: root = H(H(l0, l1), H(l2, l3))
        assertEq(tree.insert(l3), 3);
        bytes32 h23 = Poseidon2KoalaBear16.compressBytes32(l2, l3);
        bytes32 expectedRoot3 = Poseidon2KoalaBear16.compressBytes32(h01, h23);
        assertEq(tree.getLastRoot(), expectedRoot3, "root after leaf 3 mismatch");

        // Tree is now full (2^2 = 4 leaves); 5th insert must revert.
        vm.expectRevert(IncrementalMerkleTree.MerkleTreeFull.selector);
        tree.insert(_makeLeaf(500));
    }

    /// @notice Verify 100-root ring buffer retains exactly the 100 most recent roots across rollover (105+ deposits).
    function test_RingBufferHistoryRollover() public {
        IncrementalMerkleTreeHarness tree = new IncrementalMerkleTreeHarness(8);
        assertEq(tree.ROOT_HISTORY_SIZE(), 100);
        uint256 totalInserts = 115;
        bytes32[] memory history = new bytes32[](totalInserts + 1);
        history[0] = tree.getLastRoot();

        // Fill up to 99 inserts (100 roots total including initial root): all 100 must remain known.
        for (uint32 i = 0; i < 99; ++i) {
            tree.insert(_makeLeaf(i + 1));
            history[i + 1] = tree.getLastRoot();
        }
        assertEq(tree.currentRootIndex(), 99);
        for (uint256 k = 0; k <= 99; ++k) {
            assertTrue(tree.isKnownRoot(history[k]), "root should still be in buffer before rollover");
        }

        // 100th insert wraps currentRootIndex back to 0 and evicts history[0].
        tree.insert(_makeLeaf(100));
        history[100] = tree.getLastRoot();
        assertEq(tree.currentRootIndex(), 0);
        assertFalse(tree.isKnownRoot(history[0]), "initial root should be evicted on 100th insert");
        for (uint256 k = 1; k <= 100; ++k) {
            assertTrue(tree.isKnownRoot(history[k]), "recent 100 roots should be known");
        }

        // Push to 104 inserts (105 roots total: 0..4 evicted, 5..104 retained)
        for (uint32 i = 100; i < 104; ++i) {
            tree.insert(_makeLeaf(i + 1));
            history[i + 1] = tree.getLastRoot();
        }
        for (uint256 k = 0; k <= 4; ++k) {
            assertFalse(tree.isKnownRoot(history[k]), "roots 0..4 must be evicted after 104 inserts");
        }
        for (uint256 k = 5; k <= 104; ++k) {
            assertTrue(tree.isKnownRoot(history[k]), "roots 5..104 must be retained after 104 inserts");
        }

        // Continue past 105 deposits to 115 deposits
        for (uint32 i = 104; i < totalInserts; ++i) {
            tree.insert(_makeLeaf(i + 1));
            history[i + 1] = tree.getLastRoot();
        }

        uint256 firstKnown = totalInserts + 1 - tree.ROOT_HISTORY_SIZE();
        for (uint256 k = 0; k < firstKnown; ++k) {
            assertFalse(tree.isKnownRoot(history[k]), "evicted root should be unknown");
        }
        for (uint256 k = firstKnown; k <= totalInserts; ++k) {
            assertTrue(tree.isKnownRoot(history[k]), "active root should be known");
        }
    }

    /// @notice Measure Merkle insert gas on a default depth-20 Poseidon2KoalaBear16 tree.
    function test_GasMerkleInsertDepth20() public {
        IncrementalMerkleTreeHarness tree = new IncrementalMerkleTreeHarness(20);

        uint256 g0 = gasleft();
        tree.insert(_makeLeaf(1));
        uint256 firstInsertGas = g0 - gasleft();

        uint256 g1 = gasleft();
        tree.insert(_makeLeaf(2));
        uint256 secondInsertGas = g1 - gasleft();

        console2.log("Depth-20 Merkle insert gas (1st leaf):", firstInsertGas);
        console2.log("Depth-20 Merkle insert gas (2nd leaf):", secondInsertGas);

        assertEq(tree.nextIndex(), 2);
        assertTrue(tree.isKnownRoot(tree.getLastRoot()));
    }
}
