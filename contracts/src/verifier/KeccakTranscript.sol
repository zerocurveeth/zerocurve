// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { KoalaBear } from "./KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "./KoalaBearExt6.sol";

/// @title KeccakTranscript
/// @notice Pure Keccak-256 Fiat-Shamir challenger over KoalaBear and KoalaBearExt6.
/// @dev Matches Plonky3's `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>`
///      and ethereum/sol-whir-p3's `KeccakChallenger` byte-for-byte.
library KeccakTranscript {
    uint256 internal constant KOALABEAR_MODULUS = KoalaBear.MODULUS;
    uint256 internal constant KOALABEAR_SAMPLE_MASK = 0x7fffffff;
    uint256 internal constant DIGEST_BYTES = 32;
    uint256 internal constant INITIAL_CAPACITY = 128;

    error BaseElementOutOfRange(uint256 value);
    error InvalidBitsWidth(uint256 bits);
    error CalldataOutOfBounds(uint256 offset, uint256 len, uint256 dataLen);

    struct State {
        bytes inputBuffer;
        uint256 inputLen;
        bytes32 outputBlock;
        uint256 outputIndex;
    }

    /// @notice Initialize a challenger state with an optional domain separator.
    function init(bytes memory domainSeparator) internal pure returns (State memory state) {
        state.inputBuffer = new bytes(INITIAL_CAPACITY);
        if (domainSeparator.length > 0) {
            observeBytes(state, domainSeparator);
        }
    }

    /// @notice Observe arbitrary raw bytes (invalidates any buffered output).
    function observeBytes(State memory self, bytes memory data) internal pure {
        if (data.length == 0) {
            return;
        }
        self.outputIndex = 0;
        _appendBytes(self, data);
    }

    /// @notice Observe a slice of calldata bytes directly (with strict bounds checking, Audit S-06).
    function observeBytesCalldata(
        State memory self,
        bytes calldata data,
        uint256 offset,
        uint256 len
    ) internal pure {
        if (offset > data.length || len > data.length - offset) {
            revert CalldataOutOfBounds(offset, len, data.length);
        }
        if (len == 0) {
            return;
        }
        self.outputIndex = 0;
        _appendBytesCalldata(self, data, offset, len);
    }

    /// @notice Observe a raw 32-byte digest or bytes32 public input.
    function observeBytes32(State memory self, bytes32 value) internal pure {
        uint256 oldLen = self.inputLen;
        uint256 newLen = oldLen + 32;
        _ensureCapacity(self, newLen);

        bytes memory buffer = self.inputBuffer;
        assembly ("memory-safe") {
            mstore(add(add(buffer, 0x20), oldLen), value)
        }

        self.inputLen = newLen;
        self.outputIndex = 0;
    }

    /// @notice Observe a 32-byte digest encoded as four little-endian u64 words (matching Plonky3 Hash<F, u64, 4>).
    function observeHashU64Digest(State memory self, bytes32 digest) internal pure {
        uint256 oldLen = self.inputLen;
        uint256 newLen = oldLen + 32;
        _ensureCapacity(self, newLen);

        uint256 value = uint256(digest);
        uint256 reordered = (_bswap64(uint64(value >> 192)) << 192)
            | (_bswap64(uint64(value >> 128)) << 128) | (_bswap64(uint64(value >> 64)) << 64)
            | _bswap64(uint64(value));

        bytes memory buffer = self.inputBuffer;
        assembly ("memory-safe") {
            mstore(add(add(buffer, 0x20), oldLen), reordered)
        }

        self.inputLen = newLen;
        self.outputIndex = 0;
    }

    /// @notice Observe a uint256 as 32 big-endian bytes.
    function observeUint256(State memory self, uint256 value) internal pure {
        observeBytes32(self, bytes32(value));
    }

    /// @notice Observe an Ethereum address as 20 raw bytes.
    function observeAddress(State memory self, address addr) internal pure {
        uint256 oldLen = self.inputLen;
        uint256 newLen = oldLen + 20;
        _ensureCapacity(self, newLen + 12);

        bytes memory buffer = self.inputBuffer;
        assembly ("memory-safe") {
            mstore(add(add(buffer, 0x20), oldLen), shl(96, addr))
        }

        self.inputLen = newLen;
        self.outputIndex = 0;
    }

    /// @notice Observe a canonical KoalaBear base element as 4 little-endian bytes.
    function observeBase(State memory self, uint256 value) internal pure {
        if (value >= KOALABEAR_MODULUS) {
            revert BaseElementOutOfRange(value);
        }
        uint256 oldLen = self.inputLen;
        uint256 newLen = oldLen + 4;
        _ensureCapacity(self, newLen + 28);

        bytes memory buffer = self.inputBuffer;
        uint256 le32 = _bswap32(uint32(value));
        assembly ("memory-safe") {
            mstore(add(add(buffer, 0x20), oldLen), shl(224, le32))
        }

        self.inputLen = newLen;
        self.outputIndex = 0;
    }

    /// @notice Validate and observe a packed KoalaBearExt6 element as 24 little-endian bytes (6 x u32 LE).
    function observeExt6(State memory self, Ext6 value) internal pure {
        KoalaBearExt6.validate(value);

        uint256 oldLen = self.inputLen;
        uint256 newLen = oldLen + 24;
        _ensureCapacity(self, newLen + 8);

        bytes memory buffer = self.inputBuffer;
        uint256 packed = Ext6.unwrap(value);
        assembly ("memory-safe") {
            function bswap32(x) -> y {
                y := or(
                    or(shl(24, and(x, 0xff)), shl(8, and(x, 0xff00))),
                    or(shr(8, and(x, 0xff0000)), shr(24, and(x, 0xff000000)))
                )
            }

            let mask := 0xffffffff
            let x0 := and(packed, mask)
            let x1 := and(shr(32, packed), mask)
            let x2 := and(shr(64, packed), mask)
            let x3 := and(shr(96, packed), mask)
            let x4 := and(shr(128, packed), mask)
            let x5 := and(shr(160, packed), mask)

            let encoded := or(
                or(
                    or(shl(224, bswap32(x0)), shl(192, bswap32(x1))),
                    or(shl(160, bswap32(x2)), shl(128, bswap32(x3)))
                ),
                or(shl(96, bswap32(x4)), shl(64, bswap32(x5)))
            )
            mstore(add(add(buffer, 0x20), oldLen), encoded)
        }

        self.inputLen = newLen;
        self.outputIndex = 0;
    }

    /// @notice Sample a uniform canonical KoalaBear base element using rejection sampling.
    function sampleBase(State memory self) internal pure returns (uint256) {
        while (true) {
            uint256 value = uint256(_sampleUint32(self)) & KOALABEAR_SAMPLE_MASK;
            if (value < KOALABEAR_MODULUS) {
                return value;
            }
        }
        revert("UNREACHABLE");
    }

    /// @notice Sample a uniform packed KoalaBearExt6 element (6 sequential independent base samples).
    function sampleExt6(State memory self) internal pure returns (Ext6) {
        unchecked {
            uint256 c0 = sampleBase(self);
            uint256 c1 = sampleBase(self);
            uint256 c2 = sampleBase(self);
            uint256 c3 = sampleBase(self);
            uint256 c4 = sampleBase(self);
            uint256 c5 = sampleBase(self);
            return Ext6.wrap(
                c0 | (c1 << 32) | (c2 << 64) | (c3 << 96) | (c4 << 128) | (c5 << 160)
            );
        }
    }

    /// @notice Sample `bits` uniform bits from the next 4-byte output word.
    function sampleBits(State memory self, uint256 bits) internal pure returns (uint256) {
        if (bits == 0) {
            return 0;
        }
        if (bits > 30 || (uint256(1) << bits) > KOALABEAR_MODULUS) {
            revert InvalidBitsWidth(bits);
        }
        unchecked {
            return uint256(_sampleUint32(self)) & ((uint256(1) << bits) - 1);
        }
    }

    /// @notice Verify a proof-of-work grinding witness (direct observe + sampleBits == 0).
    function checkWitness(State memory self, uint256 bits, uint256 witness)
        internal
        pure
        returns (bool)
    {
        if (bits == 0) {
            return true;
        }
        observeBase(self, witness);
        return sampleBits(self, bits) == 0;
    }

    /// @notice Verify a PoW witness using latest Plonky3 `SerializingChallenger32::check_witness`
    ///         semantics (squeeze one byte to flush pending input, then observe witness and check bits).
    function checkWitnessSqueezed(State memory self, uint256 bits, uint256 witness)
        internal
        pure
        returns (bool)
    {
        if (bits == 0) {
            return true;
        }
        if (self.outputIndex == 0) {
            _flush(self);
        }
        observeBase(self, witness);
        return sampleBits(self, bits) == 0;
    }

    /// @notice Compute the current keccak256 digest of the pending input buffer (for parity tests).
    function debugInputHash(State memory self) internal pure returns (bytes32 digest) {
        bytes memory buffer = self.inputBuffer;
        uint256 len = self.inputLen;
        assembly ("memory-safe") {
            digest := keccak256(add(buffer, 0x20), len)
        }
    }

    function _flush(State memory self) private pure {
        bytes memory buffer = self.inputBuffer;
        uint256 len = self.inputLen;
        bytes32 digest;
        assembly ("memory-safe") {
            digest := keccak256(add(buffer, 0x20), len)
        }
        if (buffer.length < DIGEST_BYTES) {
            buffer = new bytes(INITIAL_CAPACITY);
            self.inputBuffer = buffer;
        }
        assembly ("memory-safe") {
            mstore(add(buffer, 0x20), digest)
        }
        self.inputLen = DIGEST_BYTES;
        self.outputBlock = digest;
        self.outputIndex = DIGEST_BYTES;
    }

    function _sampleUint32(State memory self) private pure returns (uint32) {
        if (self.outputIndex < 4) {
            _flush(self);
        }
        unchecked {
            uint256 oldIndex = self.outputIndex;
            self.outputIndex = oldIndex - 4;
            return uint32(uint256(self.outputBlock >> (((DIGEST_BYTES - oldIndex) & 0xff) << 3)));
        }
    }

    function _appendBytes(State memory self, bytes memory data) private pure {
        uint256 oldLen = self.inputLen;
        uint256 appendLen = data.length;
        uint256 newLen = oldLen + appendLen;
        _ensureCapacity(self, newLen);

        bytes memory buffer = self.inputBuffer;
        assembly ("memory-safe") {
            mcopy(add(add(buffer, 0x20), oldLen), add(data, 0x20), appendLen)
        }

        self.inputLen = newLen;
    }

    function _appendBytesCalldata(
        State memory self,
        bytes calldata data,
        uint256 offset,
        uint256 appendLen
    ) private pure {
        uint256 oldLen = self.inputLen;
        uint256 newLen = oldLen + appendLen;
        _ensureCapacity(self, newLen);

        bytes memory buffer = self.inputBuffer;
        assembly ("memory-safe") {
            calldatacopy(add(add(buffer, 0x20), oldLen), add(data.offset, offset), appendLen)
        }

        self.inputLen = newLen;
    }

    function _ensureCapacity(State memory self, uint256 minCapacity) private pure {
        uint256 capacity = self.inputBuffer.length;
        if (capacity >= minCapacity) {
            return;
        }

        uint256 newCapacity = capacity == 0 ? INITIAL_CAPACITY : capacity;
        while (newCapacity < minCapacity) {
            newCapacity <<= 1;
        }

        bytes memory newBuffer;
        bytes memory oldBuffer = self.inputBuffer;
        uint256 usedLen = self.inputLen;

        assembly ("memory-safe") {
            newBuffer := mload(0x40)
            mstore(newBuffer, newCapacity)
            mstore(0x40, add(newBuffer, and(add(add(newCapacity, 0x20), 0x1f), not(0x1f))))
            if usedLen {
                mcopy(add(newBuffer, 0x20), add(oldBuffer, 0x20), usedLen)
            }
        }

        self.inputBuffer = newBuffer;
    }

    function _bswap32(uint32 x) private pure returns (uint256) {
        return ((uint256(x) & 0x000000ff) << 24) | ((uint256(x) & 0x0000ff00) << 8)
            | ((uint256(x) & 0x00ff0000) >> 8) | ((uint256(x) & 0xff000000) >> 24);
    }

    function _bswap64(uint64 x) private pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(shr(8, and(x, 0xFF00FF00FF00FF00)), shl(8, and(x, 0x00FF00FF00FF00FF)))
            r := or(shr(16, and(r, 0xFFFF0000FFFF0000)), shl(16, and(r, 0x0000FFFF0000FFFF)))
            r := or(shr(32, r), shl(32, and(r, 0xFFFFFFFF)))
        }
    }
}
