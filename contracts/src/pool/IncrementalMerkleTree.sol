// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Poseidon2KoalaBear16} from "./Poseidon2KoalaBear16.sol";

/// @title IncrementalMerkleTree
/// @notice Tornado-style append-only binary Merkle tree with a 100-root ring buffer history
///         and precomputed zero-subtree hashes using Plonky3's Poseidon2KoalaBear16 compression.
/// @dev Zero elliptic curves. Leaves and internal nodes are 8-element KoalaBear digests packed
///      big-endian into `bytes32` (each 32-bit lane strictly less than `0x7f000001`).
abstract contract IncrementalMerkleTree {
    /// @notice Default Merkle tree depth (2^20 = 1,048,576 leaves).
    uint32 public constant DEFAULT_LEVELS = 20;

    /// @notice Maximum supported Merkle tree depth (prevents 32-bit index overflow).
    uint32 public constant MAX_LEVELS = 31;

    /// @notice Number of recent Merkle roots retained in the ring buffer (ZeroCurve v0.2: 100 roots).
    uint32 public constant ROOT_HISTORY_SIZE = 100;

    /// @notice Nothing-up-my-sleeve canonical empty-leaf digest derived from
    ///         `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` with 30-bit masked big-endian limbs (Audit C-01).
    bytes32 public constant ZERO_VALUE = bytes32(0x3169f040372541523d06101e1fb511d22a8be64209d0ece11a36b5712c816858);

    /// @notice Configured depth of this Merkle tree.
    uint32 public immutable LEVELS;

    /// @notice Ring buffer of the most recent `ROOT_HISTORY_SIZE` Merkle roots.
    bytes32[100] public roots;

    /// @notice Cached leftmost filled subtree hash at each level `0 .. LEVELS - 1`.
    bytes32[31] public filledSubtrees;

    /// @notice Index of the latest root inside `roots` (`0 .. ROOT_HISTORY_SIZE - 1`).
    uint32 public currentRootIndex;

    /// @notice Next leaf index to be inserted (`0 .. 2^LEVELS`).
    uint32 public nextIndex;

    error InvalidTreeLevels(uint32 levels);
    error MerkleTreeFull();
    error LevelOutOfRange(uint256 level);

    /// @param _levels Depth of the Merkle tree (`1 <= _levels <= MAX_LEVELS`).
    constructor(uint32 _levels) {
        if (_levels == 0 || _levels > MAX_LEVELS) {
            revert InvalidTreeLevels(_levels);
        }
        LEVELS = _levels;

        for (uint32 i = 0; i < _levels;) {
            filledSubtrees[i] = zeros(i);
            unchecked {
                ++i;
            }
        }
        roots[0] = zeros(_levels);
    }

    /// @notice Return the latest Merkle root.
    function getLastRoot() public view returns (bytes32) {
        return roots[currentRootIndex];
    }

    /// @notice Check whether `_root` exists in the 100-root ring buffer history.
    /// @dev Explicitly rejects `bytes32(0)` so uninitialized ring-buffer slots never match.
    function isKnownRoot(bytes32 _root) public view returns (bool) {
        if (_root == bytes32(0)) {
            return false;
        }
        uint32 _currentRootIndex = currentRootIndex;
        uint32 i = _currentRootIndex;
        do {
            if (_root == roots[i]) {
                return true;
            }
            if (i == 0) {
                i = ROOT_HISTORY_SIZE;
            }
            unchecked {
                --i;
            }
        } while (i != _currentRootIndex);
        return false;
    }

    /// @notice Precomputed empty-subtree root at height `i` under Davies-Meyer Poseidon2KoalaBear16 compression.
    /// @dev `zeros(0) = ZERO_VALUE`, `zeros(i + 1) = compress(zeros(i), zeros(i))`.
    function zeros(uint256 i) public pure virtual returns (bytes32) {
        if (i == 0) return bytes32(0x3169f040372541523d06101e1fb511d22a8be64209d0ece11a36b5712c816858);
        if (i == 1) return bytes32(0x46c112403b983fdd7e171f2b7806296a21866f717ee339f867f8728f3f95593f);
        if (i == 2) return bytes32(0x4eb9beb75a27c1f84639f5b86839fced2dec5cce534caa6a4751a9e76aec67e9);
        if (i == 3) return bytes32(0x3cb00fd060c939c26958527d627dfef70794b3e731e470f87a82669d6d5a867b);
        if (i == 4) return bytes32(0x340a814828f774d04f44d9c6504a501801713dcb0b392fb42a55321d7e39330a);
        if (i == 5) return bytes32(0x0558307367551a5d66c49b692971fb1b2435af0f76e6ac1731097d9154c461f8);
        if (i == 6) return bytes32(0x7052a30e53c01a8772b9c409249c86c76f863f8e61b117d5135714e1225a7655);
        if (i == 7) return bytes32(0x7c117c1c442f9e045091d5bd750c9296572097d419020241524baf054441cdce);
        if (i == 8) return bytes32(0x53fc359336dd805810343ee32ee7b02d0e1d8c790586276c4128384b09291f43);
        if (i == 9) return bytes32(0x093eabea7c6f8fcf14d34dc119bcc3490004cc295080d1444ae769cc60caa6a5);
        if (i == 10) return bytes32(0x16a0bcd7254f41606a5c7fe8757eefec60645d5d10501af36f5813471f8df84d);
        if (i == 11) return bytes32(0x66d68e596d955b2a4ea65e0777e396a1281402831057e4b43dc244cd5b5668f9);
        if (i == 12) return bytes32(0x5e77ac9c6775daa94c72c2455c0977fe5cd87a6106bebfa5647a47ed24fc7309);
        if (i == 13) return bytes32(0x194a673a06569f5f526b6e231d159152373bdb2c47d5fb1f1353efc731ca424c);
        if (i == 14) return bytes32(0x020de59376453eee0dde563841ca624f66fc4dfc755d8c2f721555fb3402a9f9);
        if (i == 15) return bytes32(0x0c46ea8402258a62605e75547cd519f108af6a5431d97e4370d9288a64b0a345);
        if (i == 16) return bytes32(0x7920a3372dad12ea12af16d16dd8c18d62a04d62799d7393791d8ccb76e31397);
        if (i == 17) return bytes32(0x0d9684731c790e501ae220c70014174b75ca8c3e743fa423738c899f2610e93e);
        if (i == 18) return bytes32(0x6e65a4b37e361259680c8682331bffb265b7679a78e6a4fc0b4ffcdf5748dea1);
        if (i == 19) return bytes32(0x4a525ac178a9023315c7325c58d2215277de4e172a496c901f195bce4afc8b27);
        if (i == 20) return bytes32(0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0);
        if (i == 21) return bytes32(0x71f8cfa4665a6f874a0053a971e871955b9263ef45239ad04dc625134a5c3802);
        if (i == 22) return bytes32(0x29c10867421ee5c03ec66ad44d1a8af774db81fa5d4595991aed27c66ec50326);
        if (i == 23) return bytes32(0x116d4c7e596013403c98a63b31be3f0f300aa5531339527937d1218d64089382);
        if (i == 24) return bytes32(0x0860857608efe58134d3db2e3de70f8236c525d506886c730a0ead9b37469828);
        if (i == 25) return bytes32(0x6da5066a04fd70245c86b0ab1c69634c0d3a6c5f72589e657207fc9f0e63756f);
        if (i == 26) return bytes32(0x3fbbf69961a6f540083ba653538300fc603792dd1d24478e732fb03f44e2e108);
        if (i == 27) return bytes32(0x39ded5ea55709d537a596ce7685e314f564b4df31fdda5212c9175174d4786b1);
        if (i == 28) return bytes32(0x64f2f39d198a2cbd2222a9fc7a5dcd93571a4e1439b745a15bdc2f0331b4a881);
        if (i == 29) return bytes32(0x58319e595b6642a769e023600217393c65e4f2eb1f0b7c85403ada4f2f390621);
        if (i == 30) return bytes32(0x0fafb69909f30fa202f3d43401a674a67dbe9b6c0c141eb96d23d76c0bc01d98);
        if (i == 31) return bytes32(0x35064b79452668eb25f3d1894e9486b63e3fb0c80596f26e113fd0bc69a26686);
        revert LevelOutOfRange(i);
    }

    /// @notice Hash two sibling Merkle tree nodes into their parent node.
    /// @dev Defaults to Plonky3 Poseidon2KoalaBear16 2-to-1 compression.
    function _hashLeftRight(bytes32 left, bytes32 right) internal pure virtual returns (bytes32) {
        return Poseidon2KoalaBear16.compressBytes32(left, right);
    }

    /// @notice Insert a new leaf into the incremental Merkle tree and record the updated root.
    /// @param _leaf Canonical 32-byte commitment digest.
    /// @return index Zero-based leaf index assigned to `_leaf`.
    function _insert(bytes32 _leaf) internal returns (uint32 index) {
        uint32 _nextIndex = nextIndex;
        uint32 _levels = LEVELS;
        if (uint256(_nextIndex) >= (uint256(1) << _levels)) {
            revert MerkleTreeFull();
        }

        uint32 currentIndex = _nextIndex;
        bytes32 currentLevelHash = _leaf;
        bytes32 left;
        bytes32 right;

        for (uint32 i = 0; i < _levels;) {
            if ((currentIndex & 1) == 0) {
                left = currentLevelHash;
                right = zeros(i);
                filledSubtrees[i] = currentLevelHash;
            } else {
                left = filledSubtrees[i];
                right = currentLevelHash;
            }
            currentLevelHash = _hashLeftRight(left, right);
            currentIndex >>= 1;
            unchecked {
                ++i;
            }
        }

        uint32 newRootIndex;
        unchecked {
            newRootIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
            nextIndex = _nextIndex + 1;
        }
        currentRootIndex = newRootIndex;
        roots[newRootIndex] = currentLevelHash;
        return _nextIndex;
    }
}
