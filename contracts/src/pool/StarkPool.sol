// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IStarkVerifier} from "../interfaces/IStarkVerifier.sol";
import {IncrementalMerkleTree} from "./IncrementalMerkleTree.sol";
import {Poseidon2KoalaBear16} from "./Poseidon2KoalaBear16.sol";

/// @title StarkPool
/// @notice Immutable fixed-denomination Ethereum L1 privacy pool verified by a curve-free STARK/WHIR verifier.
/// @dev Strictly v0.1 deposit + withdraw only:
///      - Zero admin, owner, governance, pause, or upgrade keys.
///      - Zero elliptic curves, pairings, or BN254 precompiles anywhere in the pool or verifier interface.
///      - Enforces Checks-Effects-Interactions (CEI) plus an explicit non-reentrancy lock.
///      - Binds `block.chainid` and `address(this)` into verifier public inputs to prevent replay.
contract StarkPool is IncrementalMerkleTree {
    /// @notice Fixed ETH denomination in wei for every deposit and withdrawal in this pool.
    uint256 public immutable DENOMINATION;

    /// @notice Immutable curve-free STARK/WHIR proof verifier contract.
    IStarkVerifier public immutable VERIFIER;

    /// @notice Tracks spent nullifier hashes to prevent double-spends.
    mapping(bytes32 => bool) public nullifierHashes;

    /// @notice Tracks submitted commitments to prevent accidental duplicate deposits locking ETH.
    mapping(bytes32 => bool) public commitments;

    /// @dev Reentrancy lock state: 1 = unlocked, 2 = locked.
    uint256 private _reentrancyLock = 1;

    /// @notice Emitted when a fixed-denomination deposit commitment is inserted into the Merkle tree.
    event Deposit(bytes32 indexed commitment, uint32 leafIndex, uint256 timestamp);

    /// @notice Emitted when a valid STARK/WHIR withdrawal settles to `recipient` (and optional `relayer`).
    event Withdrawal(address to, bytes32 nullifierHash, address indexed relayer, uint256 fee);

    error ZeroVerifierAddress();
    error VerifierHasNoCode();
    error IncompatibleVerifierDepth(uint32 poolLevels, uint32 verifierLevels);
    error ZeroDenomination();
    error InvalidDepositValue(uint256 provided, uint256 expected);
    error NonCanonicalCommitment(bytes32 commitment);
    error InvalidZeroCommitment();
    error CommitmentAlreadySubmitted(bytes32 commitment);
    error ZeroRecipient();
    error FeeExceedsDenomination(uint256 fee, uint256 denomination);
    error ZeroRelayerWithNonZeroFee();
    error NullifierAlreadySpent(bytes32 nullifierHash);
    error UnknownMerkleRoot(bytes32 root);
    error InvalidProof();
    error RecipientTransferFailed();
    error RelayerTransferFailed();
    error ReentrancyDetected();
    error DirectEthNotAccepted();

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyDetected();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    /// @param _verifier         Immutable STARK/WHIR verifier contract implementing `IStarkVerifier`.
    /// @param _denomination     Fixed ETH deposit/withdrawal amount in wei (must be > 0).
    /// @param _merkleTreeLevels Depth of the Poseidon2KoalaBear16 Merkle tree (e.g., 20).
    constructor(IStarkVerifier _verifier, uint256 _denomination, uint32 _merkleTreeLevels)
        IncrementalMerkleTree(_merkleTreeLevels)
    {
        if (address(_verifier) == address(0)) revert ZeroVerifierAddress();
        if (address(_verifier).code.length == 0) revert VerifierHasNoCode();
        if (_denomination == 0) revert ZeroDenomination();
        uint32 verifierLevels = _verifier.MERKLE_TREE_LEVELS();
        if (verifierLevels != _merkleTreeLevels) {
            revert IncompatibleVerifierDepth(_merkleTreeLevels, verifierLevels);
        }
        VERIFIER = _verifier;
        DENOMINATION = _denomination;
    }

    /// @notice Reject accidental plain ETH transfers outside `deposit(bytes32)`.
    receive() external payable {
        revert DirectEthNotAccepted();
    }

    /// @notice Deposit exactly `DENOMINATION` wei and append `commitment` to the Merkle tree.
    /// @param commitment Canonical 8-element KoalaBear Poseidon2 digest packed into `bytes32`.
    function deposit(bytes32 commitment) external payable nonReentrant {
        if (msg.value != DENOMINATION) {
            revert InvalidDepositValue(msg.value, DENOMINATION);
        }
        if (commitment == bytes32(0) || commitment == ZERO_VALUE) {
            revert InvalidZeroCommitment();
        }
        if (!Poseidon2KoalaBear16.isCanonicalDigest(commitment)) {
            revert NonCanonicalCommitment(commitment);
        }
        if (commitments[commitment]) {
            revert CommitmentAlreadySubmitted(commitment);
        }

        commitments[commitment] = true;
        uint32 insertedIndex = _insert(commitment);

        emit Deposit(commitment, insertedIndex, block.timestamp);
    }

    /// @notice Withdraw `DENOMINATION` wei from the pool using a valid STARK/WHIR proof.
    /// @param proof         Serialized STARK/WHIR proof bytes.
    /// @param root          Recent Merkle root present in the 30-root history buffer.
    /// @param nullifierHash Unique nullifier hash preventing double-spending of the note.
    /// @param recipient     Recipient address receiving `DENOMINATION - fee` wei.
    /// @param relayer       Relayer address receiving `fee` wei (may be `address(0)` when `fee == 0`).
    /// @param fee           Fee paid to `relayer` in wei (`0 <= fee <= DENOMINATION`).
    function withdraw(
        bytes calldata proof,
        bytes32 root,
        bytes32 nullifierHash,
        address payable recipient,
        address payable relayer,
        uint256 fee
    ) external nonReentrant {
        if (recipient == address(0)) revert ZeroRecipient();
        if (fee > DENOMINATION) revert FeeExceedsDenomination(fee, DENOMINATION);
        if (fee > 0 && relayer == address(0)) revert ZeroRelayerWithNonZeroFee();
        if (nullifierHashes[nullifierHash]) revert NullifierAlreadySpent(nullifierHash);
        if (!isKnownRoot(root)) revert UnknownMerkleRoot(root);

        IStarkVerifier.PublicInputs memory inputs = IStarkVerifier.PublicInputs({
            root: root,
            nullifierHash: nullifierHash,
            recipient: recipient,
            relayer: relayer,
            fee: fee,
            chainId: block.chainid,
            poolAddress: address(this)
        });

        if (!VERIFIER.verifyProof(proof, inputs)) {
            revert InvalidProof();
        }

        // Effects & event before external interactions (CEI, Audit S-09)
        nullifierHashes[nullifierHash] = true;
        emit Withdrawal(recipient, nullifierHash, relayer, fee);

        uint256 recipientAmount;
        unchecked {
            recipientAmount = DENOMINATION - fee;
        }

        // Returndata-free low-level ETH calls eliminate extract_returndata() memory-bomb griefing (Audit S-04)
        if (recipientAmount > 0) {
            if (!_safeTransferEth(recipient, recipientAmount)) revert RecipientTransferFailed();
        }

        if (fee > 0) {
            if (!_safeTransferEth(relayer, fee)) revert RelayerTransferFailed();
        }
    }

    /// @dev Low-level ETH transfer with zero returndata copy (prevents returndata bombs under --via-ir).
    function _safeTransferEth(address payable to, uint256 amount) private returns (bool ok) {
        assembly ("memory-safe") {
            ok := call(gas(), to, amount, 0, 0, 0, 0)
        }
    }

    /// @notice Returns true if `nullifierHash` has already been spent.
    function isSpent(bytes32 nullifierHash) external view returns (bool) {
        return nullifierHashes[nullifierHash];
    }

    /// @notice Batch-check spent status for an array of nullifier hashes.
    function isSpentArray(bytes32[] calldata _nullifierHashes) external view returns (bool[] memory spent) {
        uint256 len = _nullifierHashes.length;
        spent = new bool[](len);
        for (uint256 i = 0; i < len;) {
            spent[i] = nullifierHashes[_nullifierHashes[i]];
            unchecked {
                ++i;
            }
        }
    }
}
