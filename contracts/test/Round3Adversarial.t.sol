// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { stdJson } from "forge-std/StdJson.sol";
import { IStarkVerifier } from "../src/interfaces/IStarkVerifier.sol";
import { Poseidon2KoalaBear16 } from "../src/pool/Poseidon2KoalaBear16.sol";
import { StarkPool } from "../src/pool/StarkPool.sol";
import { KoalaBear } from "../src/verifier/KoalaBear.sol";
import { StarkVerifier } from "../src/verifier/StarkVerifier.sol";

/// @notice Minimal deterministic verifier binding proof bytes to exact PublicInputs (for ring-buffer & reentrancy tests).
contract Round3StubVerifier is IStarkVerifier {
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

/// @notice Helper that force-sends ETH into any target address via selfdestruct (bypassing `receive()`).
contract Round3ForceEthSender {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @notice Reverting contract recipient (rejects all incoming ETH initially; can toggle to test OPUS-01 claim).
contract Round3RevertingRecipient {
    bool public acceptEth;

    function setAcceptEth(bool accept) external {
        acceptEth = accept;
    }

    function claim(StarkPool pool) external {
        pool.claimPendingWithdrawal();
    }

    receive() external payable {
        if (!acceptEth) revert("nope");
    }
}

/// @notice Gas-griefing recipient that burns forwarded gas before reverting (can toggle to test OPUS-01 claim).
contract Round3GasGriefingRecipient {
    uint256 public sink;
    bool public grief = true;

    function setGrief(bool mode) external {
        grief = mode;
    }

    function claim(StarkPool pool) external {
        pool.claimPendingWithdrawal();
    }

    receive() external payable {
        if (grief) {
            uint256 acc = 0;
            for (uint256 i = 0; i < 10_000; ++i) {
                acc += uint256(keccak256(abi.encode(i, acc)));
            }
            sink = acc;
            revert("grief");
        }
    }
}

/// @notice Reentrant recipient attempting to re-enter `withdraw` or `deposit` inside `receive()`.
contract Round3ReentrantRecipient {
    StarkPool public pool;
    bool public attackDeposit;
    bool public propagateRevert;
    bool public reentrancyBlocked;
    bytes4 public caughtSelector;

    bytes public reenterProof;
    bytes32 public reenterRoot;
    bytes32 public reenterNullifier;
    bytes32 public reenterCommitment;

    function armWithdrawReentry(
        StarkPool _pool,
        bytes memory _proof,
        bytes32 _root,
        bytes32 _nullifier,
        bool _propagate
    ) external {
        pool = _pool;
        reenterProof = _proof;
        reenterRoot = _root;
        reenterNullifier = _nullifier;
        attackDeposit = false;
        propagateRevert = _propagate;
        reentrancyBlocked = false;
        caughtSelector = bytes4(0);
    }

    function armDepositReentry(StarkPool _pool, bytes32 _commitment, bool _propagate) external {
        pool = _pool;
        reenterCommitment = _commitment;
        attackDeposit = true;
        propagateRevert = _propagate;
        reentrancyBlocked = false;
        caughtSelector = bytes4(0);
    }

    receive() external payable {
        if (attackDeposit) {
            try pool.deposit{ value: pool.DENOMINATION() }(reenterCommitment) {
                revert("deposit reentrancy unexpectedly succeeded");
            } catch (bytes memory err) {
                caughtSelector = bytes4(err);
                reentrancyBlocked = (caughtSelector == StarkPool.ReentrancyDetected.selector);
                if (propagateRevert) {
                    assembly ("memory-safe") {
                        revert(add(err, 0x20), mload(err))
                    }
                }
            }
        } else {
            try pool.withdraw(
                reenterProof,
                reenterRoot,
                reenterNullifier,
                payable(address(this)),
                payable(address(0)),
                0
            ) {
                revert("withdraw reentrancy unexpectedly succeeded");
            } catch (bytes memory err) {
                caughtSelector = bytes4(err);
                reentrancyBlocked = (caughtSelector == StarkPool.ReentrancyDetected.selector);
                if (propagateRevert) {
                    assembly ("memory-safe") {
                        revert(add(err, 0x20), mload(err))
                    }
                }
            }
        }
    }
}

/// @notice Clean-memory external gas meter so each call starts with a fresh 0-byte EVM memory frame.
contract Round3GasMeter {
    function measureWithdraw(
        StarkPool pool,
        bytes calldata proof,
        bytes32 root,
        bytes32 nullifierHash,
        address payable recipient,
        address payable relayer,
        uint256 fee
    ) external returns (uint256 gasUsed) {
        uint256 g0 = gasleft();
        pool.withdraw(proof, root, nullifierHash, recipient, relayer, fee);
        gasUsed = g0 - gasleft();
    }

    function measureVerify(
        StarkVerifier verifier,
        bytes calldata proof,
        IStarkVerifier.PublicInputs calldata pub
    ) external view returns (uint256 gasUsed) {
        uint256 g0 = gasleft();
        bool ok = verifier.verifyProof(proof, pub);
        gasUsed = g0 - gasleft();
        require(ok, "verify failed");
    }
}

/// @title Round3AdversarialTest
/// @notice Round 3 Deep Adversarial Security & Privacy Regression Suite for ZeroCurve v0.1 (`5/7/34/20`).
contract Round3AdversarialTest is Test {
    using stdJson for string;

    address internal constant DETERMINISTIC_DEPLOYER =
        address(0x1000000000000000000000000000000000000001);
    address internal constant EXPECTED_POOL_ADDR =
        address(0x5F8bD49CD9F0cB2bD5Bb9D4320DFe9B61023249D);

    uint256 internal constant EIP7825_TX_GAS_CAP = 16_777_216; // 2^24
    uint256 internal constant DEVP2P_TX_BYTE_CAP = 131_072; // 128 KiB
    uint256 internal constant EIP1559_ENVELOPE_CONSERVATIVE = 160;

    struct ProofVector {
        bytes32 commitment;
        bytes32 root;
        bytes32 nullifierHash;
        address payable recipient;
        address payable relayer;
        uint256 fee;
        uint256 chainId;
        address poolAddress;
        bytes proof;
    }

    function _loadVector(string memory path) internal view returns (ProofVector memory v) {
        string memory json = vm.readFile(path);
        v.commitment = json.readBytes32(".commitment");
        v.root = json.readBytes32(".root");
        v.nullifierHash = json.readBytes32(".nullifier_hash");
        v.recipient = payable(json.readAddress(".recipient"));
        v.relayer = payable(json.readAddress(".relayer"));
        v.fee = vm.parseUint(json.readString(".fee"));
        v.chainId = json.readUint(".chain_id");
        v.poolAddress = json.readAddress(".pool_address");
        v.proof = json.readBytes(".proof");
    }

    function _deployReal100EthPool(uint256 chainId)
        internal
        returns (StarkVerifier verifier, StarkPool pool)
    {
        vm.chainId(chainId);
        vm.startPrank(DETERMINISTIC_DEPLOYER);
        verifier = new StarkVerifier(10, 5, 7, 33, 20, 32, KoalaBear.W);
        pool = new StarkPool(IStarkVerifier(address(verifier)), 100 ether, 20);
        vm.stopPrank();
        assertEq(address(pool), EXPECTED_POOL_ADDR, "deterministic 100 ETH pool address mismatch");
    }

    function _canonicalDigest(uint256 seed) internal pure returns (bytes32) {
        uint256 h = uint256(keccak256(abi.encodePacked("ROUND3-CANONICAL", seed)));
        uint256 packed = 0;
        unchecked {
            for (uint256 i = 0; i < 8; ++i) {
                uint256 lane = ((h >> (224 - (i << 5))) & 0x7fffffff) % KoalaBear.MODULUS;
                if (i == 0 && lane == 0) lane = 1;
                packed |= (lane << (224 - (i << 5)));
            }
        }
        return bytes32(packed);
    }

    // =========================================================================
    // 1. 100 ETH Pool Full Lifecycle, Value Checks & Fee Edge Cases
    // =========================================================================

    function test_Round3_100EthPoolInvalidDepositValues() public {
        ProofVector memory v = _loadVector("../test-vectors/round3_100eth_withdraw.json");
        (, StarkPool pool) = _deployReal100EthPool(v.chainId);
        assertEq(pool.DENOMINATION(), 100 ether, "DENOMINATION must be 100 ether");

        address depositor = address(0xD001);
        vm.deal(depositor, 500 ether);

        // Wrong msg.value MUST revert with zero state mutation
        uint256[5] memory badValues = [
            uint256(0),
            uint256(1 ether),
            uint256(10 ether),
            uint256(100 ether - 1),
            uint256(100 ether + 1)
        ];
        for (uint256 i = 0; i < badValues.length; ++i) {
            vm.prank(depositor);
            vm.expectRevert(
                abi.encodeWithSelector(
                    StarkPool.InvalidDepositValue.selector, badValues[i], 100 ether
                )
            );
            pool.deposit{ value: badValues[i] }(v.commitment);
        }
        assertEq(pool.nextIndex(), 0);
        assertEq(address(pool).balance, 0);
    }

    function test_Round3_100EthPoolFullLifecycleAndFeeEdges() public {
        ProofVector memory v = _loadVector("../test-vectors/round3_100eth_withdraw.json");
        assertEq(v.fee, 0.5 ether, "expected 0.5 ETH fee");
        assertEq(v.proof.length, 124_124, "expected v0.2 5/7/33/20 proof length");

        (, StarkPool pool) = _deployReal100EthPool(v.chainId);
        assertEq(pool.DENOMINATION(), 100 ether, "DENOMINATION must be 100 ether");

        address depositor = address(0xD001);
        vm.deal(depositor, 200 ether);

        // Real 100 ETH deposit
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(v.commitment);
        assertEq(pool.nextIndex(), 1);
        assertEq(address(pool).balance, 100 ether);
        assertEq(pool.getLastRoot(), v.root, "on-chain 100 ETH root mismatch");

        // fee > 100 ether MUST revert with FeeExceedsDenomination
        vm.expectRevert(
            abi.encodeWithSelector(
                StarkPool.FeeExceedsDenomination.selector, 100 ether + 1, 100 ether
            )
        );
        pool.withdraw(v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, 100 ether + 1);

        vm.expectRevert(
            abi.encodeWithSelector(
                StarkPool.FeeExceedsDenomination.selector, type(uint256).max, 100 ether
            )
        );
        pool.withdraw(
            v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, type(uint256).max
        );

        // Real v0.2 5/7/33/20 withdrawal: 99.5 ETH to recipient, 0.5 ETH to relayer
        uint256 recBefore = v.recipient.balance;
        uint256 relBefore = v.relayer.balance;
        pool.withdraw(v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);

        assertEq(v.recipient.balance - recBefore, 99.5 ether, "recipient must receive 99.5 ETH");
        assertEq(v.relayer.balance - relBefore, 0.5 ether, "relayer must receive 0.5 ETH");
        assertEq(address(pool).balance, 0, "100 ETH pool must be cleanly emptied");
        assertTrue(pool.isSpent(v.nullifierHash), "nullifier must be locked");

        // Double-spend MUST revert
        vm.expectRevert(
            abi.encodeWithSelector(StarkPool.NullifierAlreadySpent.selector, v.nullifierHash)
        );
        pool.withdraw(v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);
    }

    function test_Round3_100EthPoolFee9999AndFullDenominationEdgeCases() public {
        // Part A: Real 5/7/34/20 proof with fee == 99.99 ether (recipient receives exactly 0.01 ether)
        uint256 snap = vm.snapshotState();
        {
            ProofVector memory v = _loadVector("../test-vectors/round3_100eth_fee9999.json");
            assertEq(v.fee, 99.99 ether, "expected 99.99 ETH fee");

            (, StarkPool pool) = _deployReal100EthPool(v.chainId);
            address depositor = address(0xD002);
            vm.deal(depositor, 100 ether);
            vm.prank(depositor);
            pool.deposit{ value: 100 ether }(v.commitment);
            assertEq(pool.getLastRoot(), v.root);

            uint256 recBefore = v.recipient.balance;
            uint256 relBefore = v.relayer.balance;
            pool.withdraw(v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);

            assertEq(v.recipient.balance - recBefore, 0.01 ether, "recipient must get 0.01 ETH");
            assertEq(v.relayer.balance - relBefore, 99.99 ether, "relayer must get 99.99 ETH");
            assertEq(address(pool).balance, 0);
            assertTrue(pool.isSpent(v.nullifierHash));
        }
        vm.revertToState(snap);

        // Part B: fee == 100 ether (Tornado Cash Classic parity: fee <= DENOMINATION allowed;
        // recipientAmount == 0 skips recipient transfer; relayer receives full 100 ether)
        Round3StubVerifier stub = new Round3StubVerifier();
        StarkPool stubPool = new StarkPool(IStarkVerifier(address(stub)), 100 ether, 20);
        bytes32 comm = _canonicalDigest(9999);
        vm.deal(address(this), 100 ether);
        stubPool.deposit{ value: 100 ether }(comm);

        bytes32 root = stubPool.getLastRoot();
        bytes32 nf = _canonicalDigest(10000);
        address payable rec = payable(address(0xABCD));
        address payable rel = payable(address(0xBEEF));
        IStarkVerifier.PublicInputs memory pub = IStarkVerifier.PublicInputs({
            root: root,
            nullifierHash: nf,
            recipient: rec,
            relayer: rel,
            fee: 100 ether,
            chainId: block.chainid,
            poolAddress: address(stubPool)
        });
        bytes memory proof = stub.makeProof(pub);

        uint256 recBefore2 = rec.balance;
        uint256 relBefore2 = rel.balance;
        stubPool.withdraw(proof, root, nf, rec, rel, 100 ether);
        assertEq(rec.balance, recBefore2, "recipient receives 0 when fee == DENOMINATION");
        assertEq(rel.balance - relBefore2, 100 ether, "relayer receives 100 ETH");
        assertEq(address(stubPool).balance, 0);
    }

    // =========================================================================
    // 2. Merkle Root Ring-Buffer Wraparound (105 Deposits, ROOT_HISTORY_SIZE = 100)
    // =========================================================================

    function test_Round3_MerkleRootRingBuffer105DepositsWraparound() public {
        Round3StubVerifier stub = new Round3StubVerifier();
        StarkPool pool = new StarkPool(IStarkVerifier(address(stub)), 100 ether, 20);

        uint32 histSize = pool.ROOT_HISTORY_SIZE();
        assertEq(histSize, 100, "ZeroCurve v0.2 StarkPool uses ROOT_HISTORY_SIZE = 100");

        // Record initial empty root at allRoots[0], then 105 deposits -> allRoots[1..105]
        bytes32[] memory allRoots = new bytes32[](107);
        allRoots[0] = pool.getLastRoot();

        address depositor = address(0xD105);
        vm.deal(depositor, 10_600 ether);

        for (uint256 i = 1; i <= 105; ++i) {
            vm.prank(depositor);
            pool.deposit{ value: 100 ether }(_canonicalDigest(i));
            allRoots[i] = pool.getLastRoot();
            assertEq(pool.nextIndex(), uint32(i));
            if (i == 104) {
                _assertRootWindow(pool, allRoots, 5, 104);
            }
        }

        // After 105 deposits (106 total roots: indices 0..105):
        //   - Evicted roots: indices 0..5 (6 roots, including 0..4)
        //   - Retained 100 roots: indices 6..105 (exact ring buffer window)
        uint256 firstValid = 106 - histSize; // 6
        assertEq(firstValid, 6);

        for (uint256 i = 0; i < firstValid; ++i) {
            assertFalse(pool.isKnownRoot(allRoots[i]), "evicted root MUST NOT be known");
        }
        for (uint256 i = firstValid; i <= 105; ++i) {
            assertTrue(pool.isKnownRoot(allRoots[i]), "recent 100 roots MUST remain valid");
        }
        assertFalse(pool.isKnownRoot(bytes32(0)), "zero root MUST never be known");

        // Withdrawal against evicted roots (0, 4, and exact boundary 5) MUST revert UnknownMerkleRoot
        uint256[3] memory evictedIdxs = [uint256(0), uint256(4), uint256(firstValid - 1)];
        for (uint256 k = 0; k < evictedIdxs.length; ++k) {
            bytes32 staleRoot = allRoots[evictedIdxs[k]];
            bytes32 nf = _canonicalDigest(2000 + k);
            bytes memory proof = stub.makeProof(
                IStarkVerifier.PublicInputs({
                    root: staleRoot,
                    nullifierHash: nf,
                    recipient: payable(address(0xCAFE)),
                    relayer: payable(address(0)),
                    fee: 0,
                    chainId: block.chainid,
                    poolAddress: address(pool)
                })
            );
            vm.expectRevert(abi.encodeWithSelector(StarkPool.UnknownMerkleRoot.selector, staleRoot));
            pool.withdraw(proof, staleRoot, nf, payable(address(0xCAFE)), payable(address(0)), 0);
        }

        // Withdrawal against exact oldest retained boundary (6) and newest (105) MUST succeed
        uint256[2] memory validBoundaryIdxs = [firstValid, uint256(105)];
        for (uint256 k = 0; k < validBoundaryIdxs.length; ++k) {
            bytes32 validRoot = allRoots[validBoundaryIdxs[k]];
            bytes32 nf = _canonicalDigest(3000 + k);
            address payable rec = payable(address(uint160(0xCAFE0 + k)));
            bytes memory proof = stub.makeProof(
                IStarkVerifier.PublicInputs({
                    root: validRoot,
                    nullifierHash: nf,
                    recipient: rec,
                    relayer: payable(address(0)),
                    fee: 0,
                    chainId: block.chainid,
                    poolAddress: address(pool)
                })
            );
            pool.withdraw(proof, validRoot, nf, rec, payable(address(0)), 0);
            assertEq(rec.balance, 100 ether);
            assertTrue(pool.isSpent(nf));
        }

        // 106th deposit MUST evict index 6 (exact off-by-one check) while retaining 7..106
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(106));
        allRoots[106] = pool.getLastRoot();

        assertFalse(pool.isKnownRoot(allRoots[6]), "index 6 MUST be evicted on 106th deposit");
        assertTrue(pool.isKnownRoot(allRoots[7]), "index 7 MUST be new oldest valid root");
        assertTrue(pool.isKnownRoot(allRoots[106]), "index 106 MUST be newest valid root");

        bytes32 nfEvicted = _canonicalDigest(4000);
        bytes memory proofEvicted = stub.makeProof(
            IStarkVerifier.PublicInputs({
                root: allRoots[6],
                nullifierHash: nfEvicted,
                recipient: payable(address(0xCAFE9)),
                relayer: payable(address(0)),
                fee: 0,
                chainId: block.chainid,
                poolAddress: address(pool)
            })
        );
        vm.expectRevert(abi.encodeWithSelector(StarkPool.UnknownMerkleRoot.selector, allRoots[6]));
        pool.withdraw(
            proofEvicted, allRoots[6], nfEvicted, payable(address(0xCAFE9)), payable(address(0)), 0
        );
    }

    function _assertRootWindow(
        StarkPool pool,
        bytes32[] memory allRoots,
        uint256 firstValid,
        uint256 lastValid
    ) internal view {
        for (uint256 k = 0; k < firstValid; ++k) {
            assertFalse(pool.isKnownRoot(allRoots[k]), "evicted root must not be known");
        }
        for (uint256 k = firstValid; k <= lastValid; ++k) {
            assertTrue(pool.isKnownRoot(allRoots[k]), "retained root must be known");
        }
    }

    // =========================================================================
    // 3. Forced ETH / Balance Accounting Attack (Pre-Deploy & Post-Deposit)
    // =========================================================================

    function test_Round3_ForcedEthBalanceAccountingAttack() public {
        ProofVector memory v = _loadVector("../test-vectors/round3_100eth_withdraw.json");

        // Pre-fund deterministic StarkPool address BEFORE deployment (coinbase / selfdestruct pre-funding)
        uint256 preForced = 7.77 ether;
        vm.deal(EXPECTED_POOL_ADDR, preForced);
        assertEq(EXPECTED_POOL_ADDR.balance, preForced);

        (, StarkPool pool) = _deployReal100EthPool(v.chainId);
        assertEq(address(pool).balance, preForced, "pre-funded forced ETH present");
        assertEq(pool.nextIndex(), 0, "forced ETH must not affect nextIndex");
        bytes32 emptyRoot = pool.getLastRoot();

        // Direct ETH transfer MUST revert with DirectEthNotAccepted
        vm.deal(address(0xBAD1), 5 ether);
        vm.prank(address(0xBAD1));
        (bool directOk, bytes memory directErr) = address(pool).call{ value: 1 ether }("");
        assertFalse(directOk, "direct ETH transfer must revert");
        assertEq(bytes4(directErr), StarkPool.DirectEthNotAccepted.selector);

        // Real 100 ETH deposit
        address depositor = address(0xD003);
        vm.deal(depositor, 100 ether);
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(v.commitment);
        assertEq(pool.getLastRoot(), v.root);
        assertTrue(pool.getLastRoot() != emptyRoot);

        // Force-send additional ETH via selfdestruct AFTER deposit
        uint256 postForced = 13.37 ether;
        vm.deal(address(0xBAD2), postForced);
        vm.prank(address(0xBAD2));
        new Round3ForceEthSender{ value: postForced }(payable(address(pool)));

        assertEq(address(pool).balance, 100 ether + preForced + postForced);
        assertEq(pool.nextIndex(), 1, "post-deposit forced ETH must not affect nextIndex");
        assertEq(pool.getLastRoot(), v.root, "post-deposit forced ETH must not affect root");

        // Withdraw: attacker can ONLY withdraw DENOMINATION (100 ETH split), never forced surplus
        uint256 recBefore = v.recipient.balance;
        uint256 relBefore = v.relayer.balance;
        pool.withdraw(v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);

        assertEq(v.recipient.balance - recBefore, 99.5 ether);
        assertEq(v.relayer.balance - relBefore, 0.5 ether);
        assertEq(
            address(pool).balance,
            preForced + postForced,
            "forced ETH surplus must remain untouched and cannot be siphoned"
        );
    }

    // =========================================================================
    // 4. Constant-Gas & Constant-Calldata Leaf-Index Privacy Check (Leaf 0 vs 1 vs 15)
    // =========================================================================

    function test_Round3_ConstantGasLeafIndexPrivacyCheck() public {
        string memory leavesJson = vm.readFile("../test-vectors/round3_16leaves.json");
        bytes32[] memory commitments = leavesJson.readBytes32Array(".commitments");
        assertEq(commitments.length, 16, "expected 16 leaves");

        ProofVector memory p0 = _loadVector("../test-vectors/round3_leaf0.json");
        ProofVector memory p1 = _loadVector("../test-vectors/round3_leaf1.json");
        ProofVector memory p15 = _loadVector("../test-vectors/round3_leaf15.json");

        assertEq(p0.root, p1.root, "leaf0 and leaf1 must share exact 16-leaf root");
        assertEq(p0.root, p15.root, "leaf0 and leaf15 must share exact 16-leaf root");

        // Strict constant proof length & ABI calldata length across all leaf indices
        assertEq(p0.proof.length, 124_124);
        assertEq(p1.proof.length, 124_124);
        assertEq(p15.proof.length, 124_124);

        bytes memory cd0 = abi.encodeCall(
            StarkPool.withdraw, (p0.proof, p0.root, p0.nullifierHash, p0.recipient, p0.relayer, p0.fee)
        );
        bytes memory cd1 = abi.encodeCall(
            StarkPool.withdraw, (p1.proof, p1.root, p1.nullifierHash, p1.recipient, p1.relayer, p1.fee)
        );
        bytes memory cd15 = abi.encodeCall(
            StarkPool.withdraw, (p15.proof, p15.root, p15.nullifierHash, p15.recipient, p15.relayer, p15.fee)
        );
        assertEq(cd0.length, 124_356, "exact calldata size for leaf 0");
        assertEq(cd1.length, 124_356, "exact calldata size for leaf 1");
        assertEq(cd15.length, 124_356, "exact calldata size for leaf 15");

        (StarkVerifier verifier, StarkPool pool) = _deployReal100EthPool(p0.chainId);
        address depositor = address(0xD016);
        vm.deal(depositor, 1600 ether);
        for (uint256 i = 0; i < 16; ++i) {
            vm.prank(depositor);
            pool.deposit{ value: 100 ether }(commitments[i]);
        }
        assertEq(pool.getLastRoot(), p0.root, "on-chain 16-leaf root must match Rust prover");

        Round3GasMeter meter = new Round3GasMeter();

        // Cold-storage isolated withdrawal gas measurement (identical pre-state via snapshot/revert,
        // fresh EVM memory frame per call via Round3GasMeter)
        uint256 snap = vm.snapshotState();
        uint256 coldGas0 = _measureWithdrawGas(meter, pool, p0);
        vm.revertToState(snap);
        uint256 coldGas1 = _measureWithdrawGas(meter, pool, p1);
        vm.revertToState(snap);
        uint256 coldGas15 = _measureWithdrawGas(meter, pool, p15);
        vm.revertToState(snap);

        // Warm-storage sequential withdrawal gas (leaf 0 warms code/root/recipient -> leaf 1 & 15 are warm)
        uint256 seqGas0 = _measureWithdrawGas(meter, pool, p0);
        uint256 seqGas1 = _measureWithdrawGas(meter, pool, p1);
        uint256 seqGas15 = _measureWithdrawGas(meter, pool, p15);

        // Direct verifier gas (pure STARK verification without pool storage)
        uint256 verGas0 = _measureVerifyGas(meter, verifier, p0);
        uint256 verGas1 = _measureVerifyGas(meter, verifier, p1);
        uint256 verGas15 = _measureVerifyGas(meter, verifier, p15);

        emit log_named_uint("Cold withdraw gas (leaf 0  = 0b0000)", coldGas0);
        emit log_named_uint("Cold withdraw gas (leaf 1  = 0b0001)", coldGas1);
        emit log_named_uint("Cold withdraw gas (leaf 15 = 0b1111)", coldGas15);
        emit log_named_uint("Warm sequential withdraw gas (leaf 0 )", seqGas0);
        emit log_named_uint("Warm sequential withdraw gas (leaf 1 )", seqGas1);
        emit log_named_uint("Warm sequential withdraw gas (leaf 15)", seqGas15);
        emit log_named_uint("Direct verifyProof gas (leaf 0 )", verGas0);
        emit log_named_uint("Direct verifyProof gas (leaf 1 )", verGas1);
        emit log_named_uint("Direct verifyProof gas (leaf 15)", verGas15);

        // Assert max cold-storage gas variance across leaf 0, 1, 15 is < 0.5% (pure random FRI cosetIdx noise)
        uint256 minCold = coldGas0 < coldGas1 ? coldGas0 : coldGas1;
        if (coldGas15 < minCold) minCold = coldGas15;
        uint256 maxCold = coldGas0 > coldGas1 ? coldGas0 : coldGas1;
        if (coldGas15 > maxCold) maxCold = coldGas15;
        uint256 spreadBps = ((maxCold - minCold) * 10_000) / minCold;
        emit log_named_uint("Cold withdraw max spread (bps)", spreadBps);
        assertLt(spreadBps, 50, "leaf index must not leak via withdrawal gas (>0.5% spread)");

        // Same check on warm sequential leaves 1 vs 15
        uint256 warmDiff = seqGas1 > seqGas15 ? seqGas1 - seqGas15 : seqGas15 - seqGas1;
        uint256 warmSpreadBps = (warmDiff * 10_000) / seqGas1;
        emit log_named_uint("Warm withdraw leaf1 vs leaf15 spread (bps)", warmSpreadBps);
        assertLt(warmSpreadBps, 50, "warm leaf index must not leak via withdrawal gas");
    }

    function _measureWithdrawGas(Round3GasMeter meter, StarkPool pool, ProofVector memory v)
        internal
        returns (uint256 gasUsed)
    {
        return meter.measureWithdraw(pool, v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);
    }

    function _measureVerifyGas(Round3GasMeter meter, StarkVerifier verifier, ProofVector memory v)
        internal
        view
        returns (uint256 gasUsed)
    {
        IStarkVerifier.PublicInputs memory pub = IStarkVerifier.PublicInputs({
            root: v.root,
            nullifierHash: v.nullifierHash,
            recipient: v.recipient,
            relayer: v.relayer,
            fee: v.fee,
            chainId: v.chainId,
            poolAddress: v.poolAddress
        });
        return meter.measureVerify(verifier, v.proof, pub);
    }

    // =========================================================================
    // 5. Calldata Malleability & Front-Running Protection
    // =========================================================================

    function test_Round3_CalldataMalleabilityAndFrontRunning() public {
        ProofVector memory v = _loadVector("../test-vectors/round3_100eth_withdraw.json");
        (, StarkPool pool) = _deployReal100EthPool(v.chainId);

        address depositor = address(0xD005);
        vm.deal(depositor, 100 ether);
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(v.commitment);

        // 5a. 1-bit flip on recipient
        address payable badRecipient = payable(address(uint160(address(v.recipient)) ^ 1));
        vm.expectRevert();
        pool.withdraw(v.proof, v.root, v.nullifierHash, badRecipient, v.relayer, v.fee);

        // 5b. 1-bit flip on relayer
        address payable badRelayer = payable(address(uint160(address(v.relayer)) ^ 1));
        vm.expectRevert();
        pool.withdraw(v.proof, v.root, v.nullifierHash, v.recipient, badRelayer, v.fee);

        // 5c. 1-bit flip on fee
        vm.expectRevert();
        pool.withdraw(v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee ^ 1);

        // 5d. 1-bit flip on root
        bytes32 badRoot = bytes32(uint256(v.root) ^ 1);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.UnknownMerkleRoot.selector, badRoot));
        pool.withdraw(v.proof, badRoot, v.nullifierHash, v.recipient, v.relayer, v.fee);

        // 5e. 1-bit flip on nullifierHash
        bytes32 badNf = bytes32(uint256(v.nullifierHash) ^ 1);
        vm.expectRevert();
        pool.withdraw(v.proof, v.root, badNf, v.recipient, v.relayer, v.fee);

        // 5f. Appending trailing bytes inside `proof` MUST revert InvalidProofLength
        bytes memory extended1 = bytes.concat(v.proof, hex"00");
        vm.expectRevert(
            abi.encodeWithSelector(
                StarkVerifier.InvalidProofLength.selector, 124_124, 124_125
            )
        );
        pool.withdraw(extended1, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);

        bytes memory extended32 = bytes.concat(v.proof, bytes32(uint256(0xdeadbeef)));
        vm.expectRevert(
            abi.encodeWithSelector(
                StarkVerifier.InvalidProofLength.selector, 124_124, 124_156
            )
        );
        pool.withdraw(extended32, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);

        // 5g. Truncating `proof` by 1 byte MUST revert InvalidProofLength
        bytes memory truncated = new bytes(v.proof.length - 1);
        for (uint256 i = 0; i < truncated.length; ++i) {
            truncated[i] = v.proof[i];
        }
        vm.expectRevert(
            abi.encodeWithSelector(
                StarkVerifier.InvalidProofLength.selector, 124_124, 124_123
            )
        );
        pool.withdraw(truncated, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee);

        // 5h. Raw ABI offset & length corruption tricks MUST revert cleanly with zero state mutation
        bytes memory validCd = abi.encodeCall(
            StarkPool.withdraw,
            (v.proof, v.root, v.nullifierHash, v.recipient, v.relayer, v.fee)
        );

        // Corrupt bytes offset (word 0 after 4-byte selector) to point past end of calldata
        bytes memory badOffsetCd = bytes.concat(validCd);
        assembly ("memory-safe") {
            mstore(add(add(badOffsetCd, 0x20), 4), 0x00100000)
        }
        (bool okOffset,) = address(pool).call(badOffsetCd);
        assertFalse(okOffset, "corrupted ABI offset must revert");

        // Corrupt bytes offset to overlap `root` slot (offset = 0x20)
        bytes memory overlapOffsetCd = bytes.concat(validCd);
        assembly ("memory-safe") {
            mstore(add(add(overlapOffsetCd, 0x20), 4), 0x20)
        }
        (bool okOverlap,) = address(pool).call(overlapOffsetCd);
        assertFalse(okOverlap, "overlapping ABI offset must revert");

        // Corrupt proof dynamic length word (at byte 4 + 6*32 = 196) to claim 124,125 bytes
        bytes memory badLenCd = bytes.concat(validCd);
        assembly ("memory-safe") {
            mstore(add(add(badLenCd, 0x20), 196), 124125)
        }
        (bool okBadLen,) = address(pool).call(badLenCd);
        assertFalse(okBadLen, "corrupted ABI proof length must revert");

        // Verify ZERO state mutation after all 10 malleability/front-run attacks
        assertFalse(pool.isSpent(v.nullifierHash));
        assertFalse(pool.isSpent(badNf));
        assertEq(address(pool).balance, 100 ether);

        // 5i. Outer trailing bytes after valid ABI payload: Solidity ignores trailing outer bytes,
        //     cannot alter payout or proof bindings, and still spends & locks the nullifier once.
        bytes memory outerTrailingCd = bytes.concat(validCd, hex"deadbeefcafebabe");
        uint256 recBefore = v.recipient.balance;
        uint256 relBefore = v.relayer.balance;
        (bool okOuter,) = address(pool).call(outerTrailingCd);
        assertTrue(okOuter, "valid inner payload executes with bound params");
        assertEq(v.recipient.balance - recBefore, 99.5 ether, "bound recipient payout unchanged");
        assertEq(v.relayer.balance - relBefore, 0.5 ether, "bound relayer fee unchanged");
        assertTrue(pool.isSpent(v.nullifierHash));

        // Replay of exact original calldata after trailing-byte call MUST revert (nullifier locked)
        (bool okReplay,) = address(pool).call(validCd);
        assertFalse(okReplay, "replay after outer-trailing call must revert");
    }

    // =========================================================================
    // 6. Zero-Address, Reverting, Gas-Griefing & Reentrant Recipients
    // =========================================================================

    function test_Round3_ZeroAddressRevertingAndReentrantRecipients() public {
        Round3StubVerifier stub = new Round3StubVerifier();
        StarkPool pool = new StarkPool(IStarkVerifier(address(stub)), 100 ether, 20);

        address depositor = address(0xD006);
        vm.deal(depositor, 400 ether);
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(601));
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(602));
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(603));

        bytes32 root = pool.getLastRoot();

        // 6a. recipient == address(0) MUST revert ZeroRecipient
        bytes32 nf0 = _canonicalDigest(610);
        bytes memory pZeroRec = stub.makeProof(
            IStarkVerifier.PublicInputs({
                root: root,
                nullifierHash: nf0,
                recipient: address(0),
                relayer: address(0),
                fee: 0,
                chainId: block.chainid,
                poolAddress: address(pool)
            })
        );
        vm.expectRevert(StarkPool.ZeroRecipient.selector);
        pool.withdraw(pZeroRec, root, nf0, payable(address(0)), payable(address(0)), 0);

        // 6b. relayer == address(0) with fee > 0 MUST revert ZeroRelayerWithNonZeroFee
        bytes32 nf1 = _canonicalDigest(611);
        bytes memory pZeroRelFee = stub.makeProof(
            IStarkVerifier.PublicInputs({
                root: root,
                nullifierHash: nf1,
                recipient: payable(address(0xA11CE)),
                relayer: address(0),
                fee: 1 wei,
                chainId: block.chainid,
                poolAddress: address(pool)
            })
        );
        vm.expectRevert(StarkPool.ZeroRelayerWithNonZeroFee.selector);
        pool.withdraw(pZeroRelFee, root, nf1, payable(address(0xA11CE)), payable(address(0)), 1 wei);

        // 6c. relayer == address(0) with fee == 0 MUST succeed cleanly
        bytes32 nf2 = _canonicalDigest(612);
        address payable cleanRec = payable(address(0xA11CE));
        bytes memory pZeroRelZeroFee = stub.makeProof(
            IStarkVerifier.PublicInputs({
                root: root,
                nullifierHash: nf2,
                recipient: cleanRec,
                relayer: address(0),
                fee: 0,
                chainId: block.chainid,
                poolAddress: address(pool)
            })
        );
        pool.withdraw(pZeroRelZeroFee, root, nf2, cleanRec, payable(address(0)), 0);
        assertEq(cleanRec.balance, 100 ether);
        assertTrue(pool.isSpent(nf2));
    }

    function test_Round3_Opus01PullPaymentFallbackOnRevertingAndGriefingRecipients() public {
        Round3StubVerifier stub = new Round3StubVerifier();
        StarkPool pool = new StarkPool(IStarkVerifier(address(stub)), 100 ether, 20);

        address depositor = address(0xD006);
        vm.deal(depositor, 200 ether);
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(604));
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(605));
        bytes32 root = pool.getLastRoot();

        // 6d. OPUS-01: Reverting contract recipient MUST NOT revert withdraw!
        //     Relayer gets full fee, nullifier is spent, pendingWithdrawals[revRec] is credited, and claim succeeds!
        {
            Round3RevertingRecipient revRec = new Round3RevertingRecipient();
            address payable relayerAddr = payable(address(0xBEEF1));
            uint256 relFee = 0.5 ether;
            bytes32 nfRev = _canonicalDigest(613);
            bytes memory pRev = stub.makeProof(
                IStarkVerifier.PublicInputs({
                    root: root,
                    nullifierHash: nfRev,
                    recipient: address(revRec),
                    relayer: relayerAddr,
                    fee: relFee,
                    chainId: block.chainid,
                    poolAddress: address(pool)
                })
            );
            pool.withdraw(pRev, root, nfRev, payable(address(revRec)), relayerAddr, relFee);
            assertTrue(pool.isSpent(nfRev));
            assertEq(relayerAddr.balance, relFee, "relayer paid despite reverting recipient");
            assertEq(pool.pendingWithdrawals(address(revRec)), 99.5 ether);
            revRec.setAcceptEth(true);
            revRec.claim(pool);
            assertEq(address(revRec).balance, 99.5 ether);
            assertEq(pool.pendingWithdrawals(address(revRec)), 0);
        }

        // 6e. OPUS-01: Gas-griefing contract recipient MUST NOT revert withdraw (gas-bounded to 100k)!
        {
            Round3GasGriefingRecipient griefRec = new Round3GasGriefingRecipient();
            address payable relayerAddr = payable(address(0xBEEF2));
            uint256 relFee = 0.5 ether;
            bytes32 nfGrief = _canonicalDigest(614);
            bytes memory pGrief = stub.makeProof(
                IStarkVerifier.PublicInputs({
                    root: root,
                    nullifierHash: nfGrief,
                    recipient: address(griefRec),
                    relayer: relayerAddr,
                    fee: relFee,
                    chainId: block.chainid,
                    poolAddress: address(pool)
                })
            );
            pool.withdraw(pGrief, root, nfGrief, payable(address(griefRec)), relayerAddr, relFee);
            assertTrue(pool.isSpent(nfGrief));
            assertEq(relayerAddr.balance, relFee, "relayer paid despite gas-griefing recipient");
            assertEq(pool.pendingWithdrawals(address(griefRec)), 99.5 ether);
            griefRec.setGrief(false);
            griefRec.claim(pool);
            assertEq(address(griefRec).balance, 99.5 ether);
            assertEq(pool.pendingWithdrawals(address(griefRec)), 0);
        }
    }

    function test_Round3_ReentrantRecipientsBlocked() public {
        Round3StubVerifier stub = new Round3StubVerifier();
        StarkPool pool = new StarkPool(IStarkVerifier(address(stub)), 100 ether, 20);

        address depositor = address(0xD006);
        vm.deal(depositor, 200 ether);
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(604));
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(_canonicalDigest(605));
        bytes32 root = pool.getLastRoot();

        // 6f. Reentrant contract recipient trying to re-enter withdraw() (both caught & propagated)
        Round3ReentrantRecipient reRec = new Round3ReentrantRecipient();
        bytes32 nfOuter1 = _canonicalDigest(615);
        bytes32 nfInner1 = _canonicalDigest(616);
        bytes memory pOuter1 = stub.makeProof(
            IStarkVerifier.PublicInputs({
                root: root,
                nullifierHash: nfOuter1,
                recipient: address(reRec),
                relayer: address(0),
                fee: 0,
                chainId: block.chainid,
                poolAddress: address(pool)
            })
        );
        bytes memory pInner1 = stub.makeProof(
            IStarkVerifier.PublicInputs({
                root: root,
                nullifierHash: nfInner1,
                recipient: address(reRec),
                relayer: address(0),
                fee: 0,
                chainId: block.chainid,
                poolAddress: address(pool)
            })
        );

        // Propagated inner revert -> recipient push fails, OPUS-01 credits pendingWithdrawals (no outer revert)
        uint256 snapRe = vm.snapshotState();
        reRec.armWithdrawReentry(pool, pInner1, root, nfInner1, true);
        pool.withdraw(pOuter1, root, nfOuter1, payable(address(reRec)), payable(address(0)), 0);
        assertTrue(pool.isSpent(nfOuter1));
        assertFalse(pool.isSpent(nfInner1));
        assertEq(pool.pendingWithdrawals(address(reRec)), 100 ether);
        vm.revertToState(snapRe);

        // Caught inner revert proves exact ReentrancyDetected selector while outer settles single 100 ETH only
        reRec.armWithdrawReentry(pool, pInner1, root, nfInner1, false);
        pool.withdraw(pOuter1, root, nfOuter1, payable(address(reRec)), payable(address(0)), 0);
        assertTrue(reRec.reentrancyBlocked(), "withdraw reentrancy MUST hit ReentrancyDetected");
        assertEq(reRec.caughtSelector(), StarkPool.ReentrancyDetected.selector);
        assertEq(address(reRec).balance, 100 ether, "only 1x denomination paid");
        assertTrue(pool.isSpent(nfOuter1));
        assertFalse(pool.isSpent(nfInner1));

        // 6g. Cross-function reentrancy: recipient receive() trying to call deposit() MUST hit ReentrancyDetected
        bytes32 nfOuter2 = _canonicalDigest(617);
        bytes memory pOuter2 = stub.makeProof(
            IStarkVerifier.PublicInputs({
                root: root,
                nullifierHash: nfOuter2,
                recipient: address(reRec),
                relayer: address(0),
                fee: 0,
                chainId: block.chainid,
                poolAddress: address(pool)
            })
        );
        reRec.armDepositReentry(pool, _canonicalDigest(618), false);
        pool.withdraw(pOuter2, root, nfOuter2, payable(address(reRec)), payable(address(0)), 0);
        assertTrue(reRec.reentrancyBlocked(), "deposit reentrancy MUST hit ReentrancyDetected");
        assertEq(reRec.caughtSelector(), StarkPool.ReentrancyDetected.selector);
        assertEq(pool.nextIndex(), 2, "reentrant deposit must not mutate tree");
        assertEq(address(pool).balance, 0);
    }

    // =========================================================================
    // 7. EIP-7825 (16.77M Gas) & L1 DevP2P 128 KiB Cap Check on 100 ETH Pool
    // =========================================================================

    function test_Round3_Eip7825AndL1DevP2p128KiBCapOn100EthPool() public {
        ProofVector memory v1 = _loadVector("../test-vectors/round3_100eth_withdraw.json");
        ProofVector memory v2 = _loadVector("../test-vectors/round3_100eth_fee9999.json");

        bytes memory cd1 = abi.encodeCall(
            StarkPool.withdraw,
            (v1.proof, v1.root, v1.nullifierHash, v1.recipient, v1.relayer, v1.fee)
        );
        bytes memory cd2 = abi.encodeCall(
            StarkPool.withdraw,
            (v2.proof, v2.root, v2.nullifierHash, v2.recipient, v2.relayer, v2.fee)
        );

        assertEq(cd1.length, 124_356, "100 ETH standard withdraw calldata must be 124,356 B");
        assertEq(cd2.length, 124_356, "100 ETH 99.99-fee withdraw calldata must be 124,356 B");

        uint256 estRlp1 = cd1.length + EIP1559_ENVELOPE_CONSERVATIVE;
        uint256 estRlp2 = cd2.length + EIP1559_ENVELOPE_CONSERVATIVE;
        assertLe(estRlp1, DEVP2P_TX_BYTE_CAP, "100 ETH withdraw RLP must stay <= 131,072 B");
        assertLe(estRlp2, DEVP2P_TX_BYTE_CAP, "100 ETH 99.99-fee RLP must stay <= 131,072 B");

        // Compute exact EIP-7623 calldata floor and measure full execution gas on 100 ETH pool
        (uint256 zeroBytes, uint256 nonZeroBytes) = _countCalldataBytes(cd1);
        uint256 eip2028Intrinsic = 21_000 + zeroBytes * 4 + nonZeroBytes * 16;
        uint256 eip7623Floor = 21_000 + zeroBytes * 10 + nonZeroBytes * 40;

        (, StarkPool pool) = _deployReal100EthPool(v1.chainId);
        address depositor = address(0xD007);
        vm.deal(depositor, 100 ether);
        vm.prank(depositor);
        pool.deposit{ value: 100 ether }(v1.commitment);

        Round3GasMeter meter = new Round3GasMeter();
        uint256 execGas = _measureWithdrawGas(meter, pool, v1);
        uint256 totalTxGas = execGas + eip2028Intrinsic;
        uint256 finalChargedGas = totalTxGas > eip7623Floor ? totalTxGas : eip7623Floor;

        emit log_named_uint("100 ETH withdraw calldata (bytes)", cd1.length);
        emit log_named_uint("100 ETH withdraw est. signed RLP (bytes)", estRlp1);
        emit log_named_uint("DevP2P 128 KiB headroom (bytes)", DEVP2P_TX_BYTE_CAP - estRlp1);
        emit log_named_uint("Calldata zero bytes", zeroBytes);
        emit log_named_uint("Calldata non-zero bytes", nonZeroBytes);
        emit log_named_uint("EIP-2028 intrinsic calldata gas", eip2028Intrinsic);
        emit log_named_uint("EIP-7623 Pectra calldata floor gas", eip7623Floor);
        emit log_named_uint("100 ETH StarkPool.withdraw() execution gas", execGas);
        emit log_named_uint("100 ETH total L1 tx gas (Prague)", finalChargedGas);
        emit log_named_uint("EIP-7825 16.77M gas headroom", EIP7825_TX_GAS_CAP - finalChargedGas);

        assertLt(finalChargedGas, EIP7825_TX_GAS_CAP, "100 ETH tx gas must stay under EIP-7825 cap");
    }

    function _countCalldataBytes(bytes memory data)
        internal
        pure
        returns (uint256 zeroCount, uint256 nonZeroCount)
    {
        uint256 len = data.length;
        unchecked {
            for (uint256 i = 0; i < len; ++i) {
                if (data[i] == 0x00) {
                    ++zeroCount;
                } else {
                    ++nonZeroCount;
                }
            }
        }
    }
}
