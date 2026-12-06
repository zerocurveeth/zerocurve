// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IStarkVerifier
/// @notice Curve-free STARK / WHIR withdrawal proof verifier interface for StarkPool v0.1.
/// @dev Zero elliptic curves, zero pairings. Public inputs commit to chain ID and pool address
///      so withdrawal proofs cannot be replayed across chains or across distinct pool deployments.
interface IStarkVerifier {
    /// @notice Structured public inputs for a fixed-denomination StarkPool withdrawal proof.
    /// @param root          Merkle root of the pool commitment tree against which membership is proven.
    /// @param nullifierHash Canonical hash of the spent note's nullifier.
    /// @param recipient     Payable address receiving `DENOMINATION - fee` wei.
    /// @param relayer       Payable address receiving `fee` wei (may be `address(0)` when `fee == 0`).
    /// @param fee           Relayer fee in wei (`0 <= fee <= DENOMINATION`).
    /// @param chainId       EVM chain ID (`block.chainid`) binding the proof to this chain.
    /// @param poolAddress   Pool contract address (`address(this)`) binding the proof to this pool.
    struct PublicInputs {
        bytes32 root;
        bytes32 nullifierHash;
        address recipient;
        address relayer;
        uint256 fee;
        uint256 chainId;
        address poolAddress;
    }

    /// @notice Merkle tree depth enforced by this verifier's AIR circuit (e.g., 20).
    function MERKLE_TREE_LEVELS() external view returns (uint32);

    /// @notice Verify a STARK / WHIR withdrawal proof against structured public inputs.
    /// @param proof        Opaque serialized STARK / WHIR proof bytes.
    /// @param publicInputs Structured public inputs supplied by the calling pool contract.
    /// @return valid       True iff the proof is valid for `publicInputs`.
    function verifyProof(bytes calldata proof, PublicInputs calldata publicInputs) external view returns (bool valid);
}
