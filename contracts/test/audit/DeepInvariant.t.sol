// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { stdJson } from "forge-std/StdJson.sol";
import { IStarkVerifier } from "../../src/interfaces/IStarkVerifier.sol";
import { IncrementalMerkleTree } from "../../src/pool/IncrementalMerkleTree.sol";
import { Poseidon2KoalaBear16 } from "../../src/pool/Poseidon2KoalaBear16.sol";
import { StarkPool } from "../../src/pool/StarkPool.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { Ext6, KoalaBearExt6 } from "../../src/verifier/KoalaBearExt6.sol";
import { StarkVerifier } from "../../src/verifier/StarkVerifier.sol";

/// @notice External harness exposing internal library helpers for revert-selector assertions and fuzzing.
contract DeepCryptoHarness {
    function kbValidate(uint256 a) external pure returns (uint256) {
        return KoalaBear.validate(a);
    }

    function kbInv(uint256 a) external pure returns (uint256) {
        return KoalaBear.inv(a);
    }

    function ext6Validate(Ext6 packed) external pure returns (Ext6) {
        return KoalaBearExt6.validate(packed);
    }

    function ext6Inv(Ext6 packed) external pure returns (Ext6) {
        return KoalaBearExt6.inv(packed);
    }

    function p2Permute(uint32[16] memory input) external pure returns (uint32[16] memory) {
        return Poseidon2KoalaBear16.permute(input);
    }

    function p2Compress(uint32[8] memory l, uint32[8] memory r)
        external
        pure
        returns (uint32[8] memory)
    {
        return Poseidon2KoalaBear16.compress(l, r);
    }

    function p2PackDigest(uint32[8] memory d) external pure returns (bytes32) {
        return Poseidon2KoalaBear16.packDigest(d);
    }

    function p2UnpackDigest(bytes32 w) external pure returns (uint32[8] memory) {
        return Poseidon2KoalaBear16.unpackDigest(w);
    }

    function p2CompressBytes32(bytes32 l, bytes32 r) external pure returns (bytes32) {
        return Poseidon2KoalaBear16.compressBytes32(l, r);
    }
}

/// @notice Deterministic verifier binding proof bytes to exact PublicInputs for stateful pool invariant fuzzing.
contract DeepStubVerifier is IStarkVerifier {
    uint32 public constant override MERKLE_TREE_LEVELS = 20;

    function makeProof(PublicInputs memory inputs) external pure returns (bytes memory) {
        return abi.encode(inputs);
    }

    function verifyProof(bytes calldata proof, PublicInputs calldata publicInputs)
        external
        pure
        override
        returns (bool)
    {
        return keccak256(proof) == keccak256(abi.encode(publicInputs));
    }
}

/// @notice Helper contract that force-sends ETH via selfdestruct to bypass StarkPool.receive().
contract DeepEthForceSender {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @notice Stateful invariant handler driving randomized valid & adversarial sequences against real depth-20 StarkPool.
contract DeepPoolHandler is Test {
    uint256 public constant DENOMINATION = 0.1 ether;
    uint32 public constant ROOT_HISTORY = 100;
    uint256 internal constant MODULUS = KoalaBear.MODULUS;

    StarkPool public immutable pool;
    DeepStubVerifier public immutable verifier;

    uint32 public successfulDeposits;
    uint32 public successfulWithdrawals;
    uint256 public forceSentEth;
    uint256 public maxDepositsReached;

    uint256 public rejectedNonCanonicalDeposits;
    uint256 public rejectedWrongValueDeposits;
    uint256 public rejectedExpiredRootWithdrawals;
    uint256 public rejectedDoubleSpendWithdrawals;
    uint256 public rejectedInvalidParamWithdrawals;

    bytes32[] public allRoots;
    bytes32[] public depositedCommitments;
    bytes32[] public spentNullifiers;
    mapping(bytes32 => bool) public usedCommitments;

    uint256 private _seqNonce = 1;

    constructor(StarkPool _pool, DeepStubVerifier _verifier) {
        pool = _pool;
        verifier = _verifier;
        allRoots.push(_pool.getLastRoot());
    }

    function allRootsLength() external view returns (uint256) {
        return allRoots.length;
    }

    function depositedCommitmentsLength() external view returns (uint256) {
        return depositedCommitments.length;
    }

    function spentNullifiersLength() external view returns (uint256) {
        return spentNullifiers.length;
    }

    /// @dev Derive a strictly canonical, unique non-zero, non-ZERO_VALUE 8-limb KoalaBear digest.
    function _nextCanonicalDigest(uint256 seed, uint256 tag) internal returns (bytes32 out) {
        while (true) {
            uint256 h = uint256(keccak256(abi.encodePacked(seed, tag, _seqNonce++)));
            uint256 packed = 0;
            unchecked {
                for (uint256 i = 0; i < 8; ++i) {
                    uint256 lane = ((h >> (224 - (i << 5))) & 0x7fffffff) % MODULUS;
                    packed |= (lane << (224 - (i << 5)));
                }
            }
            out = bytes32(packed);
            if (out != bytes32(0) && out != pool.ZERO_VALUE() && !usedCommitments[out] && !pool.isSpent(out)) {
                return out;
            }
        }
    }

    function _cleanActor(uint256 seed) internal pure returns (address payable) {
        // Guaranteed clean EOA address (never precompile, never zero, never test contract)
        return payable(address(uint160(0x50000) + uint160(seed % 64)));
    }

    /// @notice Action 1: Valid canonical deposit.
    function depositValid(uint256 seed) public {
        bytes32 commitment = _nextCanonicalDigest(seed, 1);
        address depositor = _cleanActor(seed);
        vm.deal(depositor, DENOMINATION);

        vm.prank(depositor);
        pool.deposit{ value: DENOMINATION }(commitment);

        successfulDeposits += 1;
        if (successfulDeposits > maxDepositsReached) {
            maxDepositsReached = successfulDeposits;
        }
        usedCommitments[commitment] = true;
        depositedCommitments.push(commitment);
        allRoots.push(pool.getLastRoot());
    }

    /// @notice Action 2: Batch valid canonical deposits (1..10) to rapidly roll over the 30-root ring buffer (>30, >60, >100).
    function depositBatchValid(uint256 seed, uint8 rawCount) public {
        uint256 count = bound(uint256(rawCount), 1, 10);
        for (uint256 i = 0; i < count; ++i) {
            depositValid(uint256(keccak256(abi.encodePacked(seed, i))));
        }
    }

    /// @notice Action 3: Non-canonical / zero / ZERO_VALUE / duplicate commitment deposit attempts MUST revert & leave state untouched.
    function depositNonCanonical(uint256 seed, uint8 badLane, uint32 badVal, uint8 mode) public {
        uint32 prevNext = pool.nextIndex();
        bytes32 prevRoot = pool.getLastRoot();
        uint32 prevRootIdx = pool.currentRootIndex();
        uint256 prevBal = address(pool).balance;

        address depositor = _cleanActor(seed);
        vm.deal(depositor, DENOMINATION);

        uint8 m = mode % 4;
        bytes32 badCommitment;
        bytes4 expectedSel;

        if (m == 0) {
            bytes32 base = _nextCanonicalDigest(seed, 2);
            uint256 lane = uint256(badLane % 8);
            uint256 shift = 224 - (lane << 5);
            uint256 nonCanon = bound(uint256(badVal), MODULUS, type(uint32).max);
            uint256 masked = uint256(base) & ~(uint256(0xffffffff) << shift);
            badCommitment = bytes32(masked | (nonCanon << shift));
            expectedSel = StarkPool.NonCanonicalCommitment.selector;
        } else if (m == 1) {
            badCommitment = bytes32(0);
            expectedSel = StarkPool.InvalidZeroCommitment.selector;
        } else if (m == 2) {
            badCommitment = pool.ZERO_VALUE();
            expectedSel = StarkPool.InvalidZeroCommitment.selector;
        } else if (depositedCommitments.length > 0) {
            badCommitment = depositedCommitments[seed % depositedCommitments.length];
            expectedSel = StarkPool.CommitmentAlreadySubmitted.selector;
        } else {
            badCommitment = bytes32(uint256(MODULUS) << 224);
            expectedSel = StarkPool.NonCanonicalCommitment.selector;
        }

        vm.prank(depositor);
        try pool.deposit{ value: DENOMINATION }(badCommitment) {
            revert("Non-canonical or invalid commitment deposit unexpectedly succeeded");
        } catch (bytes memory err) {
            assertEq(bytes4(err), expectedSel, "Unexpected revert selector on bad commitment");
        }

        assertEq(pool.nextIndex(), prevNext, "nextIndex mutated on failed deposit");
        assertEq(pool.getLastRoot(), prevRoot, "root mutated on failed deposit");
        assertEq(pool.currentRootIndex(), prevRootIdx, "rootIdx mutated on failed deposit");
        assertEq(address(pool).balance, prevBal, "balance mutated on failed deposit");
        rejectedNonCanonicalDeposits += 1;
    }

    /// @notice Action 4: Wrong ETH value deposit attempts MUST revert & leave state untouched.
    function depositWrongValue(uint256 seed, uint96 rawVal, uint8 mode) public {
        uint256 wrongVal;
        uint8 m = mode % 4;
        if (m == 0) {
            wrongVal = 0;
        } else if (m == 1) {
            wrongVal = DENOMINATION - 1;
        } else if (m == 2) {
            wrongVal = DENOMINATION + 1;
        } else {
            wrongVal = uint256(rawVal) % 5 ether;
            if (wrongVal == DENOMINATION) wrongVal += 1;
        }

        bytes32 commitment = _nextCanonicalDigest(seed, 3);
        address depositor = _cleanActor(seed);
        vm.deal(depositor, wrongVal);

        uint32 prevNext = pool.nextIndex();
        bytes32 prevRoot = pool.getLastRoot();
        uint256 prevBal = address(pool).balance;

        vm.prank(depositor);
        try pool.deposit{ value: wrongVal }(commitment) {
            revert("Wrong-value deposit unexpectedly succeeded");
        } catch (bytes memory err) {
            assertEq(bytes4(err), StarkPool.InvalidDepositValue.selector, "Unexpected selector on wrong value");
        }

        assertEq(pool.nextIndex(), prevNext, "nextIndex mutated on wrong value");
        assertEq(pool.getLastRoot(), prevRoot, "root mutated on wrong value");
        assertEq(address(pool).balance, prevBal, "balance mutated on wrong value");
        assertFalse(pool.commitments(commitment), "commitment marked on wrong value");
        rejectedWrongValueDeposits += 1;
    }

    /// @notice Action 5: Valid withdrawal (zero & non-zero fee, self & relayed, newest & historical-but-valid roots).
    function withdrawValid(uint256 seed, uint256 rootChoice, uint256 feeSeed, uint8 mode) public {
        if (successfulDeposits <= successfulWithdrawals) {
            return;
        }

        uint256 totalRoots = allRoots.length;
        uint256 window = totalRoots < ROOT_HISTORY ? totalRoots : ROOT_HISTORY;
        uint256 oldestValidIdx = totalRoots - window;
        // 50% newest root, 50% historical-but-valid root within ring buffer
        uint256 chosenIdx = (rootChoice & 1) == 0
            ? (totalRoots - 1)
            : oldestValidIdx + ((rootChoice >> 1) % window);
        bytes32 root = allRoots[chosenIdx];

        address payable recipient = _cleanActor(seed);
        address payable relayer;
        uint256 fee;
        uint8 m = mode % 4;
        if (m == 0) {
            fee = 0;
            relayer = payable(address(0));
        } else if (m == 1) {
            fee = 0;
            relayer = _cleanActor((seed % 64) + 7);
        } else if (m == 2) {
            fee = bound(feeSeed, 1, DENOMINATION);
            relayer = _cleanActor((seed % 64) + 13);
        } else {
            // Self-relayed withdrawal (relayer == recipient)
            fee = bound(feeSeed, 1, DENOMINATION);
            relayer = recipient;
        }

        bytes32 nf = _nextCanonicalDigest(seed, 4);
        IStarkVerifier.PublicInputs memory inputs = IStarkVerifier.PublicInputs({
            root: root,
            nullifierHash: nf,
            recipient: recipient,
            relayer: relayer,
            fee: fee,
            chainId: block.chainid,
            poolAddress: address(pool)
        });
        bytes memory proof = verifier.makeProof(inputs);

        uint256 recBalBefore = recipient.balance;
        uint256 relBalBefore = relayer.balance;
        uint256 poolBalBefore = address(pool).balance;

        pool.withdraw(proof, root, nf, recipient, relayer, fee);

        successfulWithdrawals += 1;
        spentNullifiers.push(nf);

        assertTrue(pool.isSpent(nf), "Nullifier not marked spent");
        assertEq(address(pool).balance, poolBalBefore - DENOMINATION, "Pool ETH delta mismatch");
        if (relayer == recipient) {
            assertEq(recipient.balance, recBalBefore + DENOMINATION, "Self-relayed ETH delta mismatch");
        } else {
            assertEq(recipient.balance, recBalBefore + (DENOMINATION - fee), "Recipient ETH delta mismatch");
            if (fee > 0) {
                assertEq(relayer.balance, relBalBefore + fee, "Relayer fee ETH delta mismatch");
            }
        }
    }

    /// @notice Action 6: Expired-root withdrawal attempt (>30 deposits old) MUST revert.
    function withdrawExpiredRoot(uint256 seed, uint256 expiredChoice) public {
        if (allRoots.length <= ROOT_HISTORY) {
            return;
        }
        uint256 expiredCount = allRoots.length - ROOT_HISTORY;
        bytes32 expiredRoot = allRoots[expiredChoice % expiredCount];
        assertFalse(pool.isKnownRoot(expiredRoot), "Expired root must not be known");

        address payable recipient = _cleanActor(seed);
        bytes32 nf = _nextCanonicalDigest(seed, 5);
        IStarkVerifier.PublicInputs memory inputs = IStarkVerifier.PublicInputs({
            root: expiredRoot,
            nullifierHash: nf,
            recipient: recipient,
            relayer: address(0),
            fee: 0,
            chainId: block.chainid,
            poolAddress: address(pool)
        });
        bytes memory proof = verifier.makeProof(inputs);

        uint256 poolBalBefore = address(pool).balance;
        try pool.withdraw(proof, expiredRoot, nf, recipient, payable(address(0)), 0) {
            revert("Expired-root withdrawal unexpectedly succeeded");
        } catch (bytes memory err) {
            assertEq(bytes4(err), StarkPool.UnknownMerkleRoot.selector, "Unexpected selector on expired root");
        }

        assertFalse(pool.isSpent(nf), "Nullifier spent on expired root revert");
        assertEq(address(pool).balance, poolBalBefore, "Balance changed on expired root revert");
        rejectedExpiredRootWithdrawals += 1;
    }

    /// @notice Action 7: Double-spend withdrawal attempt MUST revert.
    function withdrawDoubleSpend(uint256 seed, uint256 spentChoice) public {
        if (spentNullifiers.length == 0) {
            return;
        }
        bytes32 spentNf = spentNullifiers[spentChoice % spentNullifiers.length];
        bytes32 latestRoot = pool.getLastRoot();
        address payable recipient = _cleanActor(seed);
        IStarkVerifier.PublicInputs memory inputs = IStarkVerifier.PublicInputs({
            root: latestRoot,
            nullifierHash: spentNf,
            recipient: recipient,
            relayer: address(0),
            fee: 0,
            chainId: block.chainid,
            poolAddress: address(pool)
        });
        bytes memory proof = verifier.makeProof(inputs);

        uint256 poolBalBefore = address(pool).balance;
        try pool.withdraw(proof, latestRoot, spentNf, recipient, payable(address(0)), 0) {
            revert("Double-spend withdrawal unexpectedly succeeded");
        } catch (bytes memory err) {
            assertEq(bytes4(err), StarkPool.NullifierAlreadySpent.selector, "Unexpected selector on double-spend");
        }

        assertEq(address(pool).balance, poolBalBefore, "Balance changed on double-spend revert");
        rejectedDoubleSpendWithdrawals += 1;
    }

    /// @notice Action 8: Force-send ETH via selfdestruct / vm.deal AND confirm plain ETH transfer reverts.
    function forceSendEth(uint96 rawAmt, bool useSelfDestruct) public {
        uint256 amt = bound(uint256(rawAmt), 1, 0.5 ether);

        // Plain ETH transfer via receive() MUST always revert DirectEthNotAccepted
        address sender = _cleanActor(rawAmt);
        vm.deal(sender, amt);
        vm.prank(sender);
        (bool ok, bytes memory err) = address(pool).call{ value: amt }("");
        assertFalse(ok, "Direct ETH transfer must fail");
        assertEq(bytes4(err), StarkPool.DirectEthNotAccepted.selector, "Unexpected receive() error");

        uint256 beforeBal = address(pool).balance;
        if (useSelfDestruct) {
            vm.deal(address(this), address(this).balance + amt);
            new DeepEthForceSender{ value: amt }(payable(address(pool)));
        } else {
            vm.deal(address(pool), beforeBal + amt);
        }
        assertEq(address(pool).balance, beforeBal + amt, "Force-send ETH balance check");
        forceSentEth += amt;
    }

    /// @notice Action 9: Invalid withdrawal parameters (zero recipient, fee > denom, zero relayer with fee > 0, bad proof).
    function withdrawInvalidParams(uint256 seed, uint8 mode) public {
        bytes32 latestRoot = pool.getLastRoot();
        bytes32 nf = _nextCanonicalDigest(seed, 6);
        address payable recipient = _cleanActor(seed);
        uint256 poolBalBefore = address(pool).balance;

        uint8 m = mode % 4;
        if (m == 0) {
            try pool.withdraw("", latestRoot, nf, payable(address(0)), payable(address(0)), 0) {
                revert("Zero recipient unexpectedly succeeded");
            } catch (bytes memory err) {
                assertEq(bytes4(err), StarkPool.ZeroRecipient.selector);
            }
        } else if (m == 1) {
            uint256 badFee = DENOMINATION + 1 + (seed % 1 ether);
            try pool.withdraw("", latestRoot, nf, recipient, _cleanActor((seed % 64) + 1), badFee) {
                revert("Excessive fee unexpectedly succeeded");
            } catch (bytes memory err) {
                assertEq(bytes4(err), StarkPool.FeeExceedsDenomination.selector);
            }
        } else if (m == 2) {
            try pool.withdraw("", latestRoot, nf, recipient, payable(address(0)), 1) {
                revert("Zero relayer with fee unexpectedly succeeded");
            } catch (bytes memory err) {
                assertEq(bytes4(err), StarkPool.ZeroRelayerWithNonZeroFee.selector);
            }
        } else {
            try pool.withdraw(hex"deadbeef", latestRoot, nf, recipient, payable(address(0)), 0) {
                revert("Invalid proof unexpectedly succeeded");
            } catch (bytes memory err) {
                assertEq(bytes4(err), StarkPool.InvalidProof.selector);
            }
        }

        assertFalse(pool.isSpent(nf));
        assertEq(address(pool).balance, poolBalBefore);
        rejectedInvalidParamWithdrawals += 1;
    }
}

/// @title DeepPoolInvariantTest
/// @notice Foundry stateful invariant suite (500+ sequences / 12,500+ calls) against real depth-20 StarkPool.
contract DeepPoolInvariantTest is Test {
    StarkPool public pool;
    DeepStubVerifier public verifier;
    DeepPoolHandler public handler;

    function setUp() public {
        verifier = new DeepStubVerifier();
        pool = new StarkPool(verifier, 0.1 ether, 20);
        handler = new DeepPoolHandler(pool, verifier);
        targetContract(address(handler));
    }

    /// @notice Master stateful invariant asserted after EVERY handler call across 500 sequences x 25 calls = 12,500 calls.
    /// forge-config: default.invariant.runs = 500
    /// forge-config: default.invariant.depth = 25
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_poolSolvencyStateAndRingBuffer() public view {
        uint32 deposits = handler.successfulDeposits();
        uint32 withdrawals = handler.successfulWithdrawals();
        uint256 denom = pool.DENOMINATION();

        // 1. Solvency: pool balance >= (deposits - withdrawals) * DENOMINATION (and exact with force-sent ETH)
        assertGe(deposits, withdrawals, "Withdrawals exceeded deposits");
        uint256 requiredLiability = uint256(deposits - withdrawals) * denom;
        assertGe(address(pool).balance, requiredLiability, "Pool insolvent!");
        assertEq(
            address(pool).balance,
            requiredLiability + handler.forceSentEth(),
            "Pool ETH accounting drifted!"
        );

        // 2. Monotonic leaf index matches successful deposits
        assertEq(pool.nextIndex(), deposits, "nextIndex != successfulDeposits");

        // 3. Zero root is NEVER known
        assertFalse(pool.isKnownRoot(bytes32(0)), "bytes32(0) must never be a known root");

        // 4. Every spent nullifier stays spent forever
        uint256 spentLen = handler.spentNullifiersLength();
        assertEq(spentLen, withdrawals, "Spent nullifier count mismatch");
        for (uint256 i = 0; i < spentLen; ++i) {
            bytes32 nf = handler.spentNullifiers(i);
            assertTrue(pool.nullifierHashes(nf), "Spent nullifier cleared in mapping!");
            assertTrue(pool.isSpent(nf), "Spent nullifier cleared in isSpent()!");
        }

        // 5. Root ring buffer contains the EXACT last min(deposits + 1, 30) roots
        uint256 totalRoots = handler.allRootsLength();
        assertEq(totalRoots, uint256(deposits) + 1, "allRoots length mismatch");

        uint256 historySize = pool.ROOT_HISTORY_SIZE();
        uint256 expectedWindow = totalRoots < historySize ? totalRoots : historySize;
        uint256 oldestValidIdx = totalRoots - expectedWindow;

        assertEq(pool.getLastRoot(), handler.allRoots(totalRoots - 1), "getLastRoot mismatch");
        assertEq(
            uint256(pool.currentRootIndex()),
            (totalRoots - 1) % historySize,
            "currentRootIndex mismatch"
        );

        // All retained roots MUST be known and occupy their exact modulo-30 slot
        for (uint256 k = oldestValidIdx; k < totalRoots; ++k) {
            bytes32 r = handler.allRoots(k);
            assertTrue(pool.isKnownRoot(r), "Retained root missing from isKnownRoot");
            assertEq(pool.roots(k % historySize), r, "Ring buffer slot mismatch");
        }

        // Unfilled slots before first wraparound MUST remain bytes32(0)
        if (totalRoots < historySize) {
            for (uint256 s = totalRoots; s < historySize; ++s) {
                assertEq(pool.roots(s), bytes32(0), "Unfilled ring buffer slot non-zero");
            }
        }

        // Every evicted root (> 30 deposits old) MUST NOT be known
        for (uint256 k = 0; k < oldestValidIdx; ++k) {
            assertFalse(pool.isKnownRoot(handler.allRoots(k)), "Evicted root still known!");
        }

        // 6. All deposited commitments remain marked forever
        uint256 commLen = handler.depositedCommitmentsLength();
        assertEq(commLen, deposits, "Commitment count mismatch");
        for (uint256 i = 0; i < commLen; ++i) {
            assertTrue(pool.commitments(handler.depositedCommitments(i)), "Commitment flag lost!");
        }
    }
}

/// @title DeepStatelessFuzzTest
/// @notice 5,000-run stateless cryptographic fuzzing (KoalaBear, KoalaBearExt4, Poseidon2KoalaBear16,
///         real StarkVerifier wire/public-input fuzzing) + 105-leaf ring-buffer stress test.
contract DeepStatelessFuzzTest is Test {
    using stdJson for string;

    uint256 internal constant MODULUS = KoalaBear.MODULUS;

    // Fixed header prefixes invariant across all profiles (Ext6 = 24 bytes)
    uint256 internal constant OFF_TRACE_ROOT = 0;
    uint256 internal constant OFF_QUOT_ROOT = 32;
    uint256 internal constant OFF_OOD_START = 64;
    uint256 internal constant OFF_FRI_ROOTS = 1504; // 64 + 60 * 24

    // Profile-derived wire offsets computed dynamically in setUp() from e2e_withdraw.json
    uint256 internal expectedProofLen;
    uint256 internal friRootsBytes;
    uint256 internal finalPolyLimbs;
    uint256 internal offFinalPoly;
    uint256 internal offPowWitness;
    uint256 internal offQueries;
    uint256 internal queryStride;
    uint256 internal merklePathBytes;

    DeepCryptoHarness internal harness;
    StarkVerifier internal verifier;
    bytes internal realProof;
    IStarkVerifier.PublicInputs internal realInputs;

    function setUp() public {
        harness = new DeepCryptoHarness();

        string memory raw = vm.readFile("../test-vectors/e2e_withdraw.json");
        uint256 logTraceLen = raw.readUint(".log_trace_len");
        uint256 logBlowup = raw.readUint(".log_blowup");
        uint256 friNumRounds = raw.readUint(".fri_num_rounds");
        uint256 friNumQueries = raw.readUint(".fri_num_queries");
        uint256 friPowBits = raw.readUint(".fri_pow_bits");
        uint256 effectiveDigestBytes = raw.readUint(".effective_digest_bytes");
        uint256 domainShift = raw.readUint(".domain_shift");

        verifier = new StarkVerifier(
            logTraceLen,
            logBlowup,
            friNumRounds,
            friNumQueries,
            friPowBits,
            effectiveDigestBytes,
            domainShift
        );

        expectedProofLen = verifier.EXPECTED_PROOF_LEN();
        friRootsBytes = (friNumRounds - 1) * 32;
        uint256 finalPolyLen = uint256(1) << (logTraceLen - friNumRounds);
        finalPolyLimbs = finalPolyLen * 6;
        offFinalPoly = OFF_FRI_ROOTS + friRootsBytes;
        offPowWitness = offFinalPoly + finalPolyLen * 24;
        offQueries = offPowWitness + 4;
        queryStride = (expectedProofLen - offQueries) / friNumQueries;
        merklePathBytes = (logTraceLen + logBlowup - 1) * 32;

        realProof = raw.readBytes(".proof");
        realInputs = IStarkVerifier.PublicInputs({
            root: raw.readBytes32(".root"),
            nullifierHash: raw.readBytes32(".nullifier_hash"),
            recipient: raw.readAddress(".recipient"),
            relayer: raw.readAddress(".relayer"),
            fee: vm.parseUint(raw.readString(".fee")),
            chainId: raw.readUint(".chain_id"),
            poolAddress: raw.readAddress(".pool_address")
        });

        assertEq(realProof.length, expectedProofLen, "Unexpected e2e proof length");
        assertEq(offQueries + friNumQueries * queryStride, expectedProofLen, "Query stride mismatch");
    }

    function _callVerifyProof(bytes memory proofBytes, IStarkVerifier.PublicInputs memory inputs)
        internal
        view
        returns (bool verified)
    {
        (bool ok, bytes memory ret) = address(verifier).staticcall(
            abi.encodeCall(StarkVerifier.verifyProof, (proofBytes, inputs))
        );
        if (!ok || ret.length != 32) {
            return false;
        }
        return abi.decode(ret, (bool));
    }

    function _writeU32Be(bytes memory buf, uint256 off, uint32 val) internal pure {
        buf[off] = bytes1(uint8(val >> 24));
        buf[off + 1] = bytes1(uint8(val >> 16));
        buf[off + 2] = bytes1(uint8(val >> 8));
        buf[off + 3] = bytes1(uint8(val));
    }

    function _readU32Be(bytes memory buf, uint256 off) internal pure returns (uint32) {
        return (uint32(uint8(buf[off])) << 24) | (uint32(uint8(buf[off + 1])) << 16)
            | (uint32(uint8(buf[off + 2])) << 8) | uint32(uint8(buf[off + 3]));
    }

    /// @notice Baseline check: unmutated real v0.2 5/7/33/20 proof MUST verify cleanly on-chain.
    function test_BaselineRealProofVerifies() public view {
        assertTrue(verifier.verifyProof(realProof, realInputs), "Real e2e proof must verify");
    }

    /// @notice Deterministic deep soak pushing past 100 and 120 leaves (ROOT_HISTORY_SIZE = 100 wraparound)
    ///         interleaved with withdrawals, expired roots, double spends, non-canonical deposits, and force-sent ETH.
    function test_Stateful120LeafRingBufferRolloverAndInvariants() public {
        DeepStubVerifier stub = new DeepStubVerifier();
        StarkPool pool = new StarkPool(stub, 0.1 ether, 20);
        DeepPoolHandler h = new DeepPoolHandler(pool, stub);

        for (uint256 i = 1; i <= 120; ++i) {
            h.depositValid(i * 17 + 3);

            if (i % 7 == 0) {
                h.depositNonCanonical(i, uint8(i % 8), uint32(MODULUS + i), uint8(i % 4));
                h.depositWrongValue(i, uint96(i * 1000), uint8(i % 4));
            }
            if (i % 5 == 0) {
                h.withdrawValid(i * 31, i, i * 1e15, uint8(i % 4));
                h.withdrawDoubleSpend(i, i);
            }
            if (i >= 100) {
                h.withdrawExpiredRoot(i, i - 100);
            }
            if (i == 40 || i == 80 || i == 120) {
                h.forceSendEth(uint96(0.05 ether), i != 80);
            }

            // Assert ALL 5 required invariants after every single leaf!
            uint32 deps = h.successfulDeposits();
            uint32 wds = h.successfulWithdrawals();
            assertEq(pool.nextIndex(), deps);
            assertGe(address(pool).balance, uint256(deps - wds) * 0.1 ether);
            assertEq(address(pool).balance, uint256(deps - wds) * 0.1 ether + h.forceSentEth());
            assertFalse(pool.isKnownRoot(bytes32(0)));

            uint256 totalRoots = h.allRootsLength();
            uint256 win = totalRoots < 100 ? totalRoots : 100;
            uint256 oldest = totalRoots - win;
            // Always verify newest root, oldest retained boundary, and newly evicted boundary on every leaf
            assertTrue(pool.isKnownRoot(h.allRoots(totalRoots - 1)));
            assertEq(pool.roots((totalRoots - 1) % 100), h.allRoots(totalRoots - 1));
            assertTrue(pool.isKnownRoot(h.allRoots(oldest)));
            if (oldest > 0) {
                assertFalse(pool.isKnownRoot(h.allRoots(oldest - 1)));
            }
            // Full O(N^2) exhaustive scan of all roots at key milestones & wraparound boundaries
            if (i <= 5 || i % 20 == 0 || (i >= 99 && i <= 105) || i == 120) {
                for (uint256 k = oldest; k < totalRoots; ++k) {
                    assertTrue(pool.isKnownRoot(h.allRoots(k)));
                    assertEq(pool.roots(k % 100), h.allRoots(k));
                }
                for (uint256 k = 0; k < oldest; ++k) {
                    assertFalse(pool.isKnownRoot(h.allRoots(k)));
                }
            }
        }

        assertEq(h.successfulDeposits(), 120);
        assertGt(h.successfulWithdrawals(), 20);
        assertGt(h.rejectedExpiredRootWithdrawals(), 15);
        assertGt(h.rejectedDoubleSpendWithdrawals(), 20);
    }

    /// @notice Stateless Fuzz 1 (5,000 runs): KoalaBear F_p algebraic identities, Fermat a^p == a, and range rejection.
    function testFuzz_KoalaBear_AlgebraicAndFermat(
        uint32 rawA,
        uint32 rawB,
        uint32 rawC,
        uint32 nonCanonRaw
    ) public {
        uint256 a = uint256(rawA) % MODULUS;
        uint256 b = uint256(rawB) % MODULUS;
        uint256 c = uint256(rawC) % MODULUS;

        // Commutativity, associativity, distributivity, negation, squaring
        assertEq(KoalaBear.add(a, b), KoalaBear.add(b, a));
        assertEq(KoalaBear.add(KoalaBear.add(a, b), c), KoalaBear.add(a, KoalaBear.add(b, c)));
        assertEq(KoalaBear.add(a, KoalaBear.neg(a)), 0);
        assertEq(KoalaBear.sub(KoalaBear.add(a, b), b), a);
        assertEq(KoalaBear.mul(a, b), KoalaBear.mul(b, a));
        assertEq(KoalaBear.mul(KoalaBear.mul(a, b), c), KoalaBear.mul(a, KoalaBear.mul(b, c)));
        assertEq(
            KoalaBear.mul(a, KoalaBear.add(b, c)),
            KoalaBear.add(KoalaBear.mul(a, b), KoalaBear.mul(a, c))
        );
        assertEq(KoalaBear.square(a), KoalaBear.mul(a, a));

        // Fermat's Little Theorem: a^p == a, and a^(p-1) == 1 & a * inv(a) == 1 for a != 0
        assertEq(KoalaBear.pow(a, MODULUS), a);
        if (a != 0) {
            assertEq(KoalaBear.pow(a, MODULUS - 1), 1);
            assertEq(KoalaBear.mul(a, KoalaBear.inv(a)), 1);
            assertEq(KoalaBear.div(KoalaBear.mul(b, a), a), b);
        }

        // Strict non-canonical validation check
        uint256 bad = bound(uint256(nonCanonRaw), MODULUS, type(uint32).max);
        vm.expectRevert(abi.encodeWithSelector(KoalaBear.FieldElementOutOfRange.selector, bad));
        harness.kbValidate(bad);
    }

    function _ext6FromSeed(uint256 seed) internal pure returns (Ext6) {
        return KoalaBearExt6.pack6(
            (seed & 0xffffffff) % MODULUS,
            ((seed >> 32) & 0xffffffff) % MODULUS,
            ((seed >> 64) & 0xffffffff) % MODULUS,
            ((seed >> 96) & 0xffffffff) % MODULUS,
            ((seed >> 128) & 0xffffffff) % MODULUS,
            ((seed >> 160) & 0xffffffff) % MODULUS
        );
    }

    /// @notice Stateless Fuzz 2: KoalaBearExt6 algebraic identities, Frobenius a^p == frob(a), frob^3 == frob3, and range checks.
    function testFuzz_KoalaBearExt6_AlgebraicAndFrobenius(
        uint256 rA,
        uint256 rB,
        uint256 rC,
        uint8 badLane,
        uint32 badVal,
        uint64 dirtyHighBits
    ) public {
        Ext6 a = _ext6FromSeed(rA);
        Ext6 b = _ext6FromSeed(rB);
        Ext6 c = _ext6FromSeed(rC);

        // Commutativity, associativity, distributivity, negation, squaring
        assertEq(Ext6.unwrap(KoalaBearExt6.add(a, b)), Ext6.unwrap(KoalaBearExt6.add(b, a)));
        assertEq(
            Ext6.unwrap(KoalaBearExt6.add(KoalaBearExt6.add(a, b), c)),
            Ext6.unwrap(KoalaBearExt6.add(a, KoalaBearExt6.add(b, c)))
        );
        assertEq(
            Ext6.unwrap(KoalaBearExt6.add(a, KoalaBearExt6.neg(a))),
            Ext6.unwrap(KoalaBearExt6.ZERO)
        );
        assertEq(Ext6.unwrap(KoalaBearExt6.sub(KoalaBearExt6.add(a, b), b)), Ext6.unwrap(a));
        assertEq(Ext6.unwrap(KoalaBearExt6.mul(a, b)), Ext6.unwrap(KoalaBearExt6.mul(b, a)));
        assertEq(
            Ext6.unwrap(KoalaBearExt6.mul(KoalaBearExt6.mul(a, b), c)),
            Ext6.unwrap(KoalaBearExt6.mul(a, KoalaBearExt6.mul(b, c)))
        );
        assertEq(
            Ext6.unwrap(KoalaBearExt6.mul(a, KoalaBearExt6.add(b, c))),
            Ext6.unwrap(KoalaBearExt6.add(KoalaBearExt6.mul(a, b), KoalaBearExt6.mul(a, c)))
        );
        assertEq(Ext6.unwrap(KoalaBearExt6.square(a)), Ext6.unwrap(KoalaBearExt6.mul(a, a)));

        // Multiplicative inverse & division
        if (Ext6.unwrap(a) != 0) {
            assertEq(
                Ext6.unwrap(KoalaBearExt6.mul(a, KoalaBearExt6.inv(a))),
                Ext6.unwrap(KoalaBearExt6.ONE)
            );
            assertEq(
                Ext6.unwrap(KoalaBearExt6.div(KoalaBearExt6.mul(b, a), a)),
                Ext6.unwrap(b)
            );
        }

        // Frobenius endomorphism / Fermat check over F_{p^6}: a^p == frob(a), frob^3 == frob3, frob3^2 == id
        Ext6 frobA = KoalaBearExt6.frob(a);
        assertEq(
            Ext6.unwrap(KoalaBearExt6.pow(a, MODULUS)),
            Ext6.unwrap(frobA),
            "Ext6 Frobenius pow(a, p) mismatch"
        );
        Ext6 frob3A = KoalaBearExt6.frob3(a);
        assertEq(
            Ext6.unwrap(KoalaBearExt6.frob(KoalaBearExt6.frob(frobA))),
            Ext6.unwrap(frob3A),
            "Ext6 frob^3 != frob3"
        );
        assertEq(
            Ext6.unwrap(KoalaBearExt6.frob3(frob3A)),
            Ext6.unwrap(a),
            "Ext6 frob3^2 != identity"
        );

        // Non-canonical lane rejection (>= MODULUS)
        uint256 lane = uint256(badLane % 6);
        uint256 shift = lane << 5;
        uint256 nonCanon = bound(uint256(badVal), MODULUS, type(uint32).max);
        uint256 badPacked = (Ext6.unwrap(a) & ~(uint256(0xffffffff) << shift)) | (nonCanon << shift);
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBearExt6.PackedExt6OutOfRange.selector, badPacked)
        );
        harness.ext6Validate(Ext6.wrap(badPacked));

        // Dirty high-64 bits rejection
        if (dirtyHighBits != 0) {
            uint256 dirtyPacked = Ext6.unwrap(a) | (uint256(dirtyHighBits) << 192);
            vm.expectRevert(
                abi.encodeWithSelector(KoalaBearExt6.PackedExt6OutOfRange.selector, dirtyPacked)
            );
            harness.ext6Validate(Ext6.wrap(dirtyPacked));
        }
    }

    function _canonicalize8(uint256 rawWord) internal pure returns (uint32[8] memory out) {
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                out[i] = uint32(((rawWord >> (224 - (i << 5))) & 0xffffffff) % MODULUS);
            }
        }
    }

    /// @notice Stateless Fuzz 3 (5,000 runs): Poseidon2KoalaBear16 canonical limb checks & Davies-Meyer feed-forward property.
    function testFuzz_Poseidon2KoalaBear16_CanonicalAndDaviesMeyer(
        uint256 rawWordA,
        uint256 rawWordB,
        uint8 badLane,
        uint32 badVal,
        bool corruptRight
    ) public {
        uint32[8] memory a = _canonicalize8(rawWordA);
        uint32[8] memory b = _canonicalize8(rawWordB);

        uint32[8] memory comp = harness.p2Compress(a, b);
        {
            uint32[16] memory fullIn;
            bool anyNonZeroSum = false;
            for (uint256 i = 0; i < 8; ++i) {
                fullIn[i] = a[i];
                fullIn[8 + i] = b[i];
                if ((uint256(a[i]) + uint256(b[i])) % MODULUS != 0) anyNonZeroSum = true;
            }
            uint32[16] memory permOut = harness.p2Permute(fullIn);
            bool differs = false;
            for (uint256 i = 0; i < 8; ++i) {
                assertLt(uint256(comp[i]), MODULUS, "compress output non-canonical");
                uint256 expected = (uint256(permOut[i]) + uint256(a[i]) + uint256(b[i])) % MODULUS;
                assertEq(uint256(comp[i]), expected, "Davies-Meyer feed-forward mismatch");
                if (comp[i] != permOut[i]) differs = true;
            }
            if (anyNonZeroSum) {
                assertTrue(differs, "Davies-Meyer must differ from raw permute when a+b != 0");
            }
        }

        // Also check compress(a, 0) != permute(a || 0)[0..8] whenever a != 0
        if (harness.p2PackDigest(a) != bytes32(0)) {
            uint32[8] memory zeroB;
            uint32[8] memory compZero = harness.p2Compress(a, zeroB);
            uint32[16] memory inZero;
            for (uint256 i = 0; i < 8; ++i) inZero[i] = a[i];
            uint32[16] memory permZero = harness.p2Permute(inZero);
            bool diffZero = false;
            for (uint256 i = 0; i < 8; ++i) {
                if (compZero[i] != permZero[i]) diffZero = true;
            }
            assertTrue(diffZero, "compress(a, 0) must differ from permute(a, 0)[0..8] when a != 0");
        }

        bytes32 pA = harness.p2PackDigest(a);
        bytes32 pB = harness.p2PackDigest(b);
        bytes32 pComp = harness.p2CompressBytes32(pA, pB);
        assertTrue(Poseidon2KoalaBear16.isCanonicalDigest(pComp));
        assertEq(pComp, harness.p2PackDigest(comp));

        uint32[8] memory unpacked = harness.p2UnpackDigest(pComp);
        for (uint256 i = 0; i < 8; ++i) {
            assertEq(unpacked[i], comp[i]);
        }

        // Strict non-canonical limb rejection in isCanonicalDigest, unpackDigest, and compressBytes32
        uint256 shift = 224 - (uint256(badLane % 8) << 5);
        uint256 nonCanon = bound(uint256(badVal), MODULUS, type(uint32).max);
        bytes32 badWord =
            bytes32((uint256(pA) & ~(uint256(0xffffffff) << shift)) | (nonCanon << shift));

        assertFalse(Poseidon2KoalaBear16.isCanonicalDigest(badWord));

        vm.expectRevert(
            abi.encodeWithSelector(Poseidon2KoalaBear16.NonCanonicalFieldElement.selector, nonCanon)
        );
        harness.p2UnpackDigest(badWord);

        vm.expectRevert(
            abi.encodeWithSelector(Poseidon2KoalaBear16.NonCanonicalFieldElement.selector, nonCanon)
        );
        if (corruptRight) {
            harness.p2CompressBytes32(pA, badWord);
        } else {
            harness.p2CompressBytes32(badWord, pB);
        }
    }

    /// @notice Stateless Fuzz 4 (5,000 runs): Arbitrary random bytes (varying lengths + exact proof len) NEVER verify.
    function testFuzz_StarkVerifier_ArbitraryRandomBytesNeverVerify(
        bytes calldata rawProof,
        uint8 mode
    ) public view {
        // 1. Raw arbitrary-length fuzzed bytes
        assertFalse(
            _callVerifyProof(rawProof, realInputs),
            "Arbitrary random proof bytes unexpectedly verified!"
        );

        // 2. Exact expectedProofLen pseudo-random proof (tested on 1/8 of runs for high throughput)
        if ((mode & 7) == 0) {
            bytes memory exactLenRand = new bytes(expectedProofLen);
            bytes32 seed = keccak256(abi.encodePacked(rawProof, mode));
            // Populate header with pseudo-random bytes; body already zero-initialized
            assembly ("memory-safe") {
                let dst := add(exactLenRand, 0x20)
                let h := seed
                for { let off := 0 } lt(off, 1920) { off := add(off, 32) } {
                    mstore(add(dst, off), h)
                    mstore(0x00, h)
                    mstore(0x20, off)
                    h := keccak256(0x00, 0x40)
                }
            }
            assertFalse(
                _callVerifyProof(exactLenRand, realInputs),
                "Exact-length random proof unexpectedly verified!"
            );
        }
    }

    /// @notice Stateless Fuzz 5 (5,000 runs): Mutated slices of the REAL proof across EVERY region NEVER verify.
    function testFuzz_StarkVerifier_RealProofMutationsNeverVerify(
        uint8 regionSel,
        uint256 offsetSeed,
        uint32 valSeed,
        uint8 bitPos
    ) public view {
        uint8 region = regionSel % 9;
        uint8 mask = uint8(1) << (bitPos & 7);
        uint256 proofLen = expectedProofLen;

        if (region == 8) {
            // Truncation OR trailing bytes
            if ((offsetSeed & 1) == 0) {
                uint256 truncLen = offsetSeed % proofLen;
                bytes memory truncated = new bytes(truncLen);
                bytes memory src = realProof;
                assembly ("memory-safe") {
                    if truncLen {
                        mcopy(add(truncated, 0x20), add(src, 0x20), truncLen)
                    }
                }
                assertFalse(_callVerifyProof(truncated, realInputs), "Truncated proof verified!");
            } else {
                uint256 extraLen = 1 + (offsetSeed % 64);
                bytes memory extended = new bytes(proofLen + extraLen);
                bytes memory src = realProof;
                assembly ("memory-safe") {
                    mcopy(add(extended, 0x20), add(src, 0x20), proofLen)
                }
                extended[proofLen] = bytes1(uint8(valSeed));
                assertFalse(_callVerifyProof(extended, realInputs), "Trailing-bytes proof verified!");
            }
            return;
        }

        bytes memory mutated = realProof;

        if (region == 0) {
            // Header Merkle roots: traceRoot (0..32) & quotientRoot (32..64)
            uint256 off = offsetSeed % 64;
            mutated[off] = mutated[off] ^ bytes1(mask);
        } else if (region == 1) {
            // OOD evaluations (64..1504): canonical limb tweak (60 Ext6 = 360 limbs)
            uint256 limbIdx = offsetSeed % 360;
            uint256 off = OFF_OOD_START + limbIdx * 4;
            uint32 orig = _readU32Be(mutated, off);
            uint32 delta = uint32(1 + (uint256(valSeed) % (MODULUS - 1)));
            _writeU32Be(mutated, off, uint32((uint256(orig) + uint256(delta)) % MODULUS));
        } else if (region == 2) {
            // OOD evaluations (64..1504): non-canonical limb >= MODULUS
            uint256 limbIdx = offsetSeed % 360;
            uint256 off = OFF_OOD_START + limbIdx * 4;
            uint32 bad = uint32(bound(uint256(valSeed), MODULUS, type(uint32).max));
            _writeU32Be(mutated, off, bad);
        } else if (region == 3) {
            // FRI layer Merkle roots
            uint256 off = OFF_FRI_ROOTS + (offsetSeed % friRootsBytes);
            mutated[off] = mutated[off] ^ bytes1(mask);
        } else if (region == 4) {
            // Final polynomial coefficients: canonical OR non-canonical >= MODULUS
            uint256 limbIdx = offsetSeed % finalPolyLimbs;
            uint256 off = offFinalPoly + limbIdx * 4;
            if ((bitPos & 1) == 0) {
                uint32 orig = _readU32Be(mutated, off);
                _writeU32Be(mutated, off, uint32((uint256(orig) + 1) % MODULUS));
            } else {
                uint32 bad = uint32(bound(uint256(valSeed), MODULUS, type(uint32).max));
                _writeU32Be(mutated, off, bad);
            }
        } else if (region == 5) {
            // PoW grinding witness: +1, -1, 0, ^1, or non-canonical >= MODULUS
            uint32 orig = _readU32Be(mutated, offPowWitness);
            uint256 sub = offsetSeed % 5;
            uint32 cand;
            if (sub == 0) {
                cand = uint32((uint256(orig) + 1) % MODULUS);
            } else if (sub == 1) {
                cand = uint32((uint256(orig) + MODULUS - 1) % MODULUS);
            } else if (sub == 2) {
                cand = orig == 0 ? 1 : 0;
            } else if (sub == 3) {
                cand = uint32((uint256(orig) ^ 1) % MODULUS);
                if (cand == orig) cand = uint32((uint256(orig) + 2) % MODULUS);
            } else {
                cand = uint32(bound(uint256(valSeed), MODULUS, type(uint32).max));
            }
            _writeU32Be(mutated, offPowWitness, cand);
        } else if (region == 6) {
            // Query openings (queries 0..3): trace/quotient/FRI leaves (canonical + non-canonical) & Merkle paths
            uint256 q = offsetSeed % 4;
            uint256 qBase = offQueries + q * queryStride;
            uint256 sub = (offsetSeed >> 4) % 5;
            if (sub == 0) {
                // Trace row leaf non-canonical limb >= MODULUS
                uint256 col = (offsetSeed >> 8) % 54;
                uint32 bad = uint32(bound(uint256(valSeed), MODULUS, type(uint32).max));
                _writeU32Be(mutated, qBase + col * 4, bad);
            } else if (sub == 1) {
                // Quotient+Mask leaf non-canonical limb >= MODULUS (12 Ext6 = 72 limbs = 288 B)
                uint256 limb = (offsetSeed >> 8) % 72;
                uint32 bad = uint32(bound(uint256(valSeed), MODULUS, type(uint32).max));
                _writeU32Be(mutated, qBase + 216 + merklePathBytes + limb * 4, bad);
            } else if (sub == 2) {
                // FRI round 1 leaf non-canonical limb >= MODULUS (2 Ext6 = 12 limbs = 48 B)
                uint256 limb = (offsetSeed >> 8) % 12;
                uint32 bad = uint32(bound(uint256(valSeed), MODULUS, type(uint32).max));
                _writeU32Be(mutated, qBase + 216 + merklePathBytes + 288 + merklePathBytes + limb * 4, bad);
            } else {
                // Arbitrary bit-flip inside query q (leaves or Merkle paths)
                uint256 off = qBase + ((offsetSeed >> 8) % queryStride);
                mutated[off] = mutated[off] ^ bytes1(mask);
            }
        } else {
            // Region 7: Arbitrary single-bit flip across ENTIRE real proof (all queries & header)
            uint256 off = offsetSeed % proofLen;
            mutated[off] = mutated[off] ^ bytes1(mask);
        }

        assertFalse(
            _callVerifyProof(mutated, realInputs),
            "Mutated real STARK proof unexpectedly verified!"
        );
    }

    /// @notice Stateless Fuzz 6 (5,000 runs): Mutated public inputs (all 7 fields + non-canonical root/nullifier) NEVER verify.
    function testFuzz_StarkVerifier_MutatedPublicInputsNeverVerify(
        uint8 fieldSel,
        uint256 fuzzVal,
        uint8 badLane,
        uint32 nonCanonVal
    ) public view {
        IStarkVerifier.PublicInputs memory badInputs = realInputs;
        uint8 sel = fieldSel % 9;

        if (sel == 0) {
            // Canonical tweak to root
            uint256 lane = uint256(badLane % 8);
            uint256 shift = 224 - (lane << 5);
            uint256 origLane = (uint256(badInputs.root) >> shift) & 0xffffffff;
            uint256 newLane = (origLane + 1 + (fuzzVal % (MODULUS - 1))) % MODULUS;
            badInputs.root = bytes32(
                (uint256(badInputs.root) & ~(uint256(0xffffffff) << shift)) | (newLane << shift)
            );
        } else if (sel == 1) {
            // Non-canonical root limb >= MODULUS
            uint256 lane = uint256(badLane % 8);
            uint256 shift = 224 - (lane << 5);
            uint256 bad = bound(uint256(nonCanonVal), MODULUS, type(uint32).max);
            badInputs.root = bytes32(
                (uint256(badInputs.root) & ~(uint256(0xffffffff) << shift)) | (bad << shift)
            );
        } else if (sel == 2) {
            // Canonical tweak to nullifierHash
            uint256 lane = uint256(badLane % 8);
            uint256 shift = 224 - (lane << 5);
            uint256 origLane = (uint256(badInputs.nullifierHash) >> shift) & 0xffffffff;
            uint256 newLane = (origLane + 1 + (fuzzVal % (MODULUS - 1))) % MODULUS;
            badInputs.nullifierHash = bytes32(
                (uint256(badInputs.nullifierHash) & ~(uint256(0xffffffff) << shift))
                    | (newLane << shift)
            );
        } else if (sel == 3) {
            // Non-canonical nullifierHash limb >= MODULUS
            uint256 lane = uint256(badLane % 8);
            uint256 shift = 224 - (lane << 5);
            uint256 bad = bound(uint256(nonCanonVal), MODULUS, type(uint32).max);
            badInputs.nullifierHash = bytes32(
                (uint256(badInputs.nullifierHash) & ~(uint256(0xffffffff) << shift)) | (bad << shift)
            );
        } else if (sel == 4) {
            // Mutate recipient
            address newRec = address(uint160(fuzzVal));
            if (newRec == badInputs.recipient) newRec = address(uint160(uint160(newRec) ^ 1));
            badInputs.recipient = newRec;
        } else if (sel == 5) {
            // Mutate relayer
            address newRel = address(uint160(fuzzVal));
            if (newRel == badInputs.relayer) newRel = address(uint160(uint160(newRel) ^ 1));
            badInputs.relayer = newRel;
        } else if (sel == 6) {
            // Mutate fee
            uint256 newFee = fuzzVal;
            if (newFee == badInputs.fee) newFee ^= 1;
            badInputs.fee = newFee;
        } else if (sel == 7) {
            // Mutate chainId
            uint256 newCid = fuzzVal;
            if (newCid == badInputs.chainId) newCid ^= 1;
            badInputs.chainId = newCid;
        } else {
            // Mutate poolAddress
            address newPool = address(uint160(fuzzVal));
            if (newPool == badInputs.poolAddress) newPool = address(uint160(uint160(newPool) ^ 1));
            badInputs.poolAddress = newPool;
        }

        assertFalse(
            _callVerifyProof(realProof, badInputs),
            "Mutated public inputs unexpectedly verified!"
        );
    }
}
