// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "./KoalaBearExt6.sol";

/// @title KeccakMerkleVerifier
/// @notice Pure Keccak-256 Merkle tree verifier (single-path and batched frontier openings)
///         for FRI commitments over KoalaBear and KoalaBearExt6.
/// @dev Zero external library dependencies. Adapted from MIT-licensed ethereum/sol-whir-p3.
library KeccakMerkleVerifier {
    uint256 internal constant KOALABEAR_MODULUS = 0x7f000001;
    uint256 internal constant COEFF_MASK = 0xffffffff;

    error EmptyIndices();
    error LengthMismatch(uint256 expected, uint256 actual);
    error IndicesNotStrictlyIncreasing(uint256 prev, uint256 next);
    error InsufficientDecommitments(uint256 required, uint256 provided);
    error TrailingDecommitments(uint256 consumed, uint256 total);
    error InvalidFinalLayer(uint256 layerSize, uint256 index);
    error FieldElementOutOfRange(uint256 value);
    error InvalidEffectiveDigestBytes(uint256 value);
    error IndexOutOfRange(uint256 index, uint256 depth);
    error UnmaskedSiblingDigest(bytes32 sibling);

    /// @notice Hash a base-field leaf row with 0x00 domain separator and 4-byte big-endian limbs.
    function hashLeafBase(uint256[] memory values, uint256 effectiveDigestBytes)
        internal
        pure
        returns (bytes32 digest)
    {
        uint256 len = values.length;
        assembly ("memory-safe") {
            let size := add(1, shl(2, len))
            let ptr := mload(0x40)
            mstore8(ptr, 0x00)

            let modulus := KOALABEAR_MODULUS
            let src := add(values, 0x20)
            let dst := add(ptr, 1)
            let end := add(src, shl(5, len))
            for { } lt(src, end) {
                src := add(src, 0x20)
                dst := add(dst, 4)
            } {
                let v := mload(src)
                if iszero(lt(v, modulus)) {
                    mstore(0x00, 0xaf036cfb00000000000000000000000000000000000000000000000000000000)
                    mstore(0x04, v)
                    revert(0x00, 0x24)
                }
                mstore(dst, shl(224, v))
            }

            digest := keccak256(ptr, size)
        }
        return _maskDigestTail(digest, effectiveDigestBytes);
    }

    /// @notice Hash an Ext6 leaf row with 0x00 domain separator and 24-byte big-endian packed limbs.
    function hashLeafExt6(Ext6[] memory values, uint256 effectiveDigestBytes)
        internal
        pure
        returns (bytes32 digest)
    {
        uint256 len = values.length;
        for (uint256 i = 0; i < len; ++i) {
            KoalaBearExt6.validate(values[i]);
        }
        assembly ("memory-safe") {
            let size := add(1, mul(len, 24))
            let ptr := mload(0x40)
            mstore8(ptr, 0x00)

            let mask := 0xffffffff
            let src := add(values, 0x20)
            let dst := add(ptr, 1)
            let end := add(src, shl(5, len))
            for { } lt(src, end) {
                src := add(src, 0x20)
                dst := add(dst, 24)
            } {
                let v := mload(src)
                let be := or(
                    or(
                        or(shl(224, and(v, mask)), shl(192, and(shr(32, v), mask))),
                        or(shl(160, and(shr(64, v), mask)), shl(128, and(shr(96, v), mask)))
                    ),
                    or(shl(96, and(shr(128, v), mask)), shl(64, and(shr(160, v), mask)))
                )
                mstore(dst, be)
            }

            digest := keccak256(ptr, size)
        }
        return _maskDigestTail(digest, effectiveDigestBytes);
    }

    /// @notice Compress two child digests with 0x01 domain separator.
    function compressNode(bytes32 left, bytes32 right, uint256 effectiveDigestBytes)
        internal
        pure
        returns (bytes32 digest)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x01)
            mstore(add(ptr, 0x01), left)
            mstore(add(ptr, 0x21), right)
            digest := keccak256(ptr, 65)
        }
        return _maskDigestTail(digest, effectiveDigestBytes);
    }

    /// @notice Verify a single Merkle authentication path against `expectedRoot`.
    function verifySinglePath(
        bytes32 leafHash,
        uint256 index,
        bytes32[] memory siblings,
        bytes32 expectedRoot,
        uint256 effectiveDigestBytes
    ) internal pure returns (bool) {
        uint256 depth = siblings.length;
        if (depth < 256 && index >= (uint256(1) << depth)) {
            revert IndexOutOfRange(index, depth);
        }

        bytes32 current = _maskDigestTail(leafHash, effectiveDigestBytes);
        uint256 idx = index;
        unchecked {
            for (uint256 i = 0; i < depth; ++i) {
                bytes32 sibling = siblings[i];
                if (effectiveDigestBytes < 32 && _maskDigestTail(sibling, effectiveDigestBytes) != sibling) {
                    revert UnmaskedSiblingDigest(sibling);
                }
                if ((idx & 1) == 0) {
                    current = compressNode(current, sibling, effectiveDigestBytes);
                } else {
                    current = compressNode(sibling, current, effectiveDigestBytes);
                }
                idx >>= 1;
            }
        }
        return current == _maskDigestTail(expectedRoot, effectiveDigestBytes);
    }

    struct FrontierState {
        uint256[] curIndices;
        bytes32[] curHashes;
        uint256[] nextIndices;
        bytes32[] nextHashes;
        uint256 frontierLen;
        uint256 decommCursor;
    }

    /// @notice Compute the Merkle root for a strictly increasing batch of queried leaf indices
    ///         using frontier-swap reduction with deduplicated sibling decommitments.
    function computeRootFromLeafHashes(
        uint256[] memory indices,
        bytes32[] memory leafHashes,
        uint256 depth,
        bytes32[] memory decommitments,
        uint256 effectiveDigestBytes
    ) internal pure returns (bytes32 root) {
        uint256 n = indices.length;
        if (n == 0) {
            revert EmptyIndices();
        }
        if (n != leafHashes.length) {
            revert LengthMismatch(n, leafHashes.length);
        }
        unchecked {
            for (uint256 i = 1; i < n; ++i) {
                if (indices[i - 1] >= indices[i]) {
                    revert IndicesNotStrictlyIncreasing(indices[i - 1], indices[i]);
                }
            }
        }
        if (depth < 256 && indices[n - 1] >= (uint256(1) << depth)) {
            revert IndexOutOfRange(indices[n - 1], depth);
        }

        uint256 keep = _validateEffectiveDigestBytes(effectiveDigestBytes);
        uint256 digestMask;
        unchecked {
            digestMask = keep == 32 ? type(uint256).max : (type(uint256).max << ((32 - keep) * 8));
        }

        FrontierState memory st = FrontierState({
            curIndices: new uint256[](n),
            curHashes: new bytes32[](n),
            nextIndices: new uint256[](n),
            nextHashes: new bytes32[](n),
            frontierLen: n,
            decommCursor: 0
        });

        unchecked {
            for (uint256 i = 0; i < n; ++i) {
                st.curIndices[i] = indices[i];
                st.curHashes[i] = bytes32(uint256(leafHashes[i]) & digestMask);
            }
            for (uint256 level = 0; level < depth; ++level) {
                _reduceOneLevel(st, decommitments, keep);
            }
        }

        if (st.decommCursor != decommitments.length) {
            revert TrailingDecommitments(st.decommCursor, decommitments.length);
        }
        if (st.frontierLen != 1 || st.curIndices[0] != 0) {
            revert InvalidFinalLayer(
                st.frontierLen, st.frontierLen > 0 ? st.curIndices[0] : type(uint256).max
            );
        }
        return st.curHashes[0];
    }

    function _reduceOneLevel(
        FrontierState memory st,
        bytes32[] memory decommitments,
        uint256 keep
    ) private pure {
        uint256 nextLen = 0;
        uint256 i = 0;
        uint256 fLen = st.frontierLen;
        uint256 decommLen = decommitments.length;

        unchecked {
            while (i < fLen) {
                uint256 node = st.curIndices[i];
                bytes32 hash = st.curHashes[i];
                bytes32 parentHash;

                if ((node & 1) == 0 && i + 1 < fLen && st.curIndices[i + 1] == node + 1) {
                    parentHash = compressNode(hash, st.curHashes[i + 1], keep);
                    i += 2;
                } else {
                    if (st.decommCursor >= decommLen) {
                        revert InsufficientDecommitments(st.decommCursor + 1, decommLen);
                    }
                    bytes32 sibling = decommitments[st.decommCursor++];
                    if (keep < 32 && _maskDigestTail(sibling, keep) != sibling) {
                        revert UnmaskedSiblingDigest(sibling);
                    }
                    if ((node & 1) == 0) {
                        parentHash = compressNode(hash, sibling, keep);
                    } else {
                        parentHash = compressNode(sibling, hash, keep);
                    }
                    i += 1;
                }

                uint256 parentIndex = node >> 1;
                if (nextLen > 0 && st.nextIndices[nextLen - 1] == parentIndex) {
                    st.nextHashes[nextLen - 1] = parentHash;
                } else {
                    st.nextIndices[nextLen] = parentIndex;
                    st.nextHashes[nextLen] = parentHash;
                    nextLen += 1;
                }
            }
        }

        (st.curIndices, st.nextIndices) = (st.nextIndices, st.curIndices);
        (st.curHashes, st.nextHashes) = (st.nextHashes, st.curHashes);
        st.frontierLen = nextLen;
    }

    /// @notice Sort and deduplicate an array of query indices in-place.
    function sortAndUniquify(uint256[] memory arr) internal pure returns (uint256[] memory unique) {
        uint256 len = arr.length;
        if (len <= 1) {
            return arr;
        }
        // Insertion sort is optimal and tiny bytecode for typical STARK/WHIR query counts (<= 64).
        unchecked {
            for (uint256 i = 1; i < len; ++i) {
                uint256 key = arr[i];
                uint256 j = i;
                while (j > 0 && arr[j - 1] > key) {
                    arr[j] = arr[j - 1];
                    --j;
                }
                arr[j] = key;
            }

            uint256 writeIdx = 1;
            for (uint256 i = 1; i < len; ++i) {
                if (arr[i] != arr[writeIdx - 1]) {
                    arr[writeIdx++] = arr[i];
                }
            }

            unique = new uint256[](writeIdx);
            for (uint256 i = 0; i < writeIdx; ++i) {
                unique[i] = arr[i];
            }
        }
    }

    function _validateEffectiveDigestBytes(uint256 effectiveDigestBytes)
        private
        pure
        returns (uint256)
    {
        if (effectiveDigestBytes == 0 || effectiveDigestBytes > 32) {
            revert InvalidEffectiveDigestBytes(effectiveDigestBytes);
        }
        return effectiveDigestBytes;
    }

    function _maskDigestTail(bytes32 digest, uint256 effectiveDigestBytes)
        private
        pure
        returns (bytes32)
    {
        uint256 keep = _validateEffectiveDigestBytes(effectiveDigestBytes);
        if (keep == 32) {
            return digest;
        }
        unchecked {
            uint256 mask = type(uint256).max << ((32 - keep) * 8);
            return bytes32(uint256(digest) & mask);
        }
    }
}
