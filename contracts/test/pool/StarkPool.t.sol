// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {IStarkVerifier} from "../../src/interfaces/IStarkVerifier.sol";
import {IncrementalMerkleTree} from "../../src/pool/IncrementalMerkleTree.sol";
import {Poseidon2KoalaBear16} from "../../src/pool/Poseidon2KoalaBear16.sol";
import {StarkPool} from "../../src/pool/StarkPool.sol";

/// @notice TEST-ONLY stub verifier. Never deployed in production and kept strictly inside `test/`.
/// @dev Checks that `proof` equals `abi.encode(publicInputs)` when `strictMode` is enabled,
///      allowing tests to assert exact public-input binding (including `chainId` and `poolAddress`).
contract StubStarkVerifier is IStarkVerifier {
    uint32 public override MERKLE_TREE_LEVELS = 20;
    bool public acceptAll = false;
    bool public forceReject = false;

    function setMerkleTreeLevels(uint32 _levels) external {
        MERKLE_TREE_LEVELS = _levels;
    }

    function setAcceptAll(bool _acceptAll) external {
        acceptAll = _acceptAll;
    }

    function setForceReject(bool _forceReject) external {
        forceReject = _forceReject;
    }

    function makeValidProof(PublicInputs memory inputs) external pure returns (bytes memory) {
        return abi.encode(inputs);
    }

    function verifyProof(bytes calldata proof, PublicInputs calldata publicInputs) external view returns (bool) {
        if (forceReject) return false;
        if (acceptAll) return true;
        return keccak256(proof) == keccak256(abi.encode(publicInputs));
    }
}

/// @notice Malicious recipient / relayer attempting reentrancy against `StarkPool.withdraw` or `deposit`.
contract ReentrantAttacker {
    StarkPool public immutable POOL;
    bytes public attackProof;
    bytes32 public attackRoot;
    bytes32 public attackNullifier;
    address payable public attackRecipient;
    address payable public attackRelayer;
    uint256 public attackFee;
    bool public catchInnerRevert;
    bool public attackDepositInstead;

    bool public reentered;
    bool public innerCallSucceeded;
    bytes4 public innerRevertSelector;

    constructor(StarkPool _pool) {
        POOL = _pool;
    }

    function configureWithdrawAttack(
        bytes memory _proof,
        bytes32 _root,
        bytes32 _nullifier,
        address payable _recipient,
        address payable _relayer,
        uint256 _fee,
        bool _catchInnerRevert
    ) external {
        attackProof = _proof;
        attackRoot = _root;
        attackNullifier = _nullifier;
        attackRecipient = _recipient;
        attackRelayer = _relayer;
        attackFee = _fee;
        catchInnerRevert = _catchInnerRevert;
        attackDepositInstead = false;
        reentered = false;
        innerCallSucceeded = false;
        innerRevertSelector = bytes4(0);
    }

    function configureDepositAttack(bool _catchInnerRevert) external {
        attackDepositInstead = true;
        catchInnerRevert = _catchInnerRevert;
        reentered = false;
        innerCallSucceeded = false;
        innerRevertSelector = bytes4(0);
    }

    receive() external payable {
        if (reentered) return;
        reentered = true;

        if (attackDepositInstead) {
            if (catchInnerRevert) {
                try POOL.deposit{value: POOL.DENOMINATION()}(bytes32(uint256(1))) {
                    innerCallSucceeded = true;
                } catch (bytes memory err) {
                    if (err.length >= 4) {
                        innerRevertSelector = bytes4(err);
                    }
                }
            } else {
                POOL.deposit{value: POOL.DENOMINATION()}(bytes32(uint256(1)));
            }
            return;
        }

        if (catchInnerRevert) {
            try POOL.withdraw(
                attackProof, attackRoot, attackNullifier, attackRecipient, attackRelayer, attackFee
            ) {
                innerCallSucceeded = true;
            } catch (bytes memory err) {
                if (err.length >= 4) {
                    innerRevertSelector = bytes4(err);
                }
            }
        } else {
            POOL.withdraw(attackProof, attackRoot, attackNullifier, attackRecipient, attackRelayer, attackFee);
        }
    }
}

/// @notice Rejecting ETH receiver that can toggle acceptance to test OPUS-01 pull-payment claims.
contract RejectEthReceiver {
    bool public acceptEth;

    function setAcceptEth(bool accept) external {
        acceptEth = accept;
    }

    function claimFrom(StarkPool pool) external {
        pool.claimPendingWithdrawal();
    }

    receive() external payable {
        if (!acceptEth) revert("no eth");
    }
}

/// @notice Gas-griefing recipient that burns >100k gas on direct push, then claims via pull-payment.
contract GasGriefEthReceiver {
    bool public griefMode = true;
    uint256 public sink;

    function setGriefMode(bool mode) external {
        griefMode = mode;
    }

    function claimFrom(StarkPool pool) external {
        pool.claimPendingWithdrawal();
    }

    receive() external payable {
        if (griefMode) {
            uint256 acc = 0;
            for (uint256 i = 0; i < 10_000; ++i) {
                acc += uint256(keccak256(abi.encode(i, acc)));
            }
            sink = acc;
        }
    }
}

contract StarkPoolTest is Test {
    uint256 internal constant DENOMINATION = 0.1 ether;
    uint32 internal constant DEPTH = 20;

    StubStarkVerifier internal verifier;
    StarkPool internal pool;

    address internal alice = makeAddr("alice");
    address payable internal bob = payable(makeAddr("bob"));
    address payable internal relayer = payable(makeAddr("relayer"));

    event Deposit(bytes32 indexed commitment, uint32 leafIndex, uint256 timestamp);
    event Withdrawal(address to, bytes32 nullifierHash, address indexed relayer, uint256 fee);
    event WithdrawalCredited(address indexed recipient, uint256 amount);
    event PendingWithdrawalClaimed(address indexed recipient, uint256 amount);

    function setUp() public {
        verifier = new StubStarkVerifier();
        pool = new StarkPool(verifier, DENOMINATION, DEPTH);
        vm.deal(alice, 100 ether);
    }

    function _commitment(uint32 seed) internal pure returns (bytes32) {
        uint32[8] memory d = [seed, seed + 11, seed + 22, seed + 33, seed + 44, seed + 55, seed + 66, seed + 77];
        return Poseidon2KoalaBear16.packDigest(d);
    }

    function _nullifier(uint32 seed) internal pure returns (bytes32) {
        uint32[8] memory d = [
            seed + 1000,
            seed + 1001,
            seed + 1002,
            seed + 1003,
            seed + 1004,
            seed + 1005,
            seed + 1006,
            seed + 1007
        ];
        return Poseidon2KoalaBear16.packDigest(d);
    }

    function _buildProof(
        StarkPool targetPool,
        bytes32 root,
        bytes32 nullifierHash,
        address recipient,
        address relayerAddr,
        uint256 fee
    ) internal view returns (bytes memory) {
        return verifier.makeValidProof(
            IStarkVerifier.PublicInputs({
                root: root,
                nullifierHash: nullifierHash,
                recipient: recipient,
                relayer: relayerAddr,
                fee: fee,
                chainId: block.chainid,
                poolAddress: address(targetPool)
            })
        );
    }

    // -------------------------------------------------------------------------
    // Constructor & Immutability
    // -------------------------------------------------------------------------

    function test_ConstructorImmutablesAndValidation() public {
        assertEq(pool.DENOMINATION(), DENOMINATION);
        assertEq(address(pool.VERIFIER()), address(verifier));
        assertEq(pool.LEVELS(), DEPTH);

        vm.expectRevert(StarkPool.ZeroVerifierAddress.selector);
        new StarkPool(IStarkVerifier(address(0)), DENOMINATION, DEPTH);

        vm.expectRevert(StarkPool.VerifierHasNoCode.selector);
        new StarkPool(IStarkVerifier(address(0xdead)), DENOMINATION, DEPTH);

        vm.expectRevert(StarkPool.ZeroDenomination.selector);
        new StarkPool(verifier, 0, DEPTH);

        vm.expectRevert(abi.encodeWithSelector(StarkPool.IncompatibleVerifierDepth.selector, 16, 20));
        new StarkPool(verifier, DENOMINATION, 16);

        vm.expectRevert(abi.encodeWithSelector(IncrementalMerkleTree.InvalidTreeLevels.selector, 0));
        new StarkPool(verifier, DENOMINATION, 0);
    }

    function test_DirectEthTransferReverts() public {
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(pool).call{value: DENOMINATION}("");
        assertFalse(ok);
        assertEq(bytes4(ret), StarkPool.DirectEthNotAccepted.selector);
    }

    // -------------------------------------------------------------------------
    // Deposit
    // -------------------------------------------------------------------------

    function test_DepositExactEthUpdatesTreeAndEmitsEvent() public {
        bytes32 c0 = _commitment(1);
        bytes32 rootBefore = pool.getLastRoot();

        vm.expectEmit(true, false, false, true, address(pool));
        emit Deposit(c0, 0, block.timestamp);

        vm.prank(alice);
        uint256 g0 = gasleft();
        pool.deposit{value: DENOMINATION}(c0);
        uint256 depositGas0 = g0 - gasleft();

        assertEq(address(pool).balance, DENOMINATION);
        assertTrue(pool.commitments(c0));
        assertEq(pool.nextIndex(), 1);
        bytes32 rootAfter0 = pool.getLastRoot();
        assertTrue(rootAfter0 != rootBefore);
        assertTrue(pool.isKnownRoot(rootBefore));
        assertTrue(pool.isKnownRoot(rootAfter0));

        // Second deposit
        bytes32 c1 = _commitment(2);
        vm.prank(alice);
        uint256 g1 = gasleft();
        pool.deposit{value: DENOMINATION}(c1);
        uint256 depositGas1 = g1 - gasleft();

        assertEq(address(pool).balance, 2 * DENOMINATION);
        assertEq(pool.nextIndex(), 2);

        console2.log("StarkPool deposit gas (1st, depth 20):", depositGas0);
        console2.log("StarkPool deposit gas (2nd, depth 20):", depositGas1);
    }

    function test_DepositWrongEthReverts() public {
        bytes32 c0 = _commitment(1);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.InvalidDepositValue.selector, 0, DENOMINATION));
        pool.deposit{value: 0}(c0);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(StarkPool.InvalidDepositValue.selector, DENOMINATION - 1, DENOMINATION)
        );
        pool.deposit{value: DENOMINATION - 1}(c0);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(StarkPool.InvalidDepositValue.selector, DENOMINATION + 1, DENOMINATION)
        );
        pool.deposit{value: DENOMINATION + 1}(c0);
    }

    function test_DepositDuplicateCommitmentReverts() public {
        bytes32 c0 = _commitment(42);
        vm.prank(alice);
        pool.deposit{value: DENOMINATION}(c0);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.CommitmentAlreadySubmitted.selector, c0));
        pool.deposit{value: DENOMINATION}(c0);
    }

    function test_DepositNonCanonicalCommitmentReverts() public {
        bytes32 bad = bytes32(uint256(Poseidon2KoalaBear16.MODULUS) << 224);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.NonCanonicalCommitment.selector, bad));
        pool.deposit{value: DENOMINATION}(bad);

        vm.prank(alice);
        vm.expectRevert(StarkPool.InvalidZeroCommitment.selector);
        pool.deposit{value: DENOMINATION}(bytes32(0));

        bytes32 zeroVal = pool.ZERO_VALUE();
        vm.prank(alice);
        vm.expectRevert(StarkPool.InvalidZeroCommitment.selector);
        pool.deposit{value: DENOMINATION}(zeroVal);
    }

    // -------------------------------------------------------------------------
    // Withdraw
    // -------------------------------------------------------------------------

    function test_WithdrawZeroFeePaysFullDenominationToRecipient() public {
        bytes32 c0 = _commitment(10);
        vm.prank(alice);
        pool.deposit{value: DENOMINATION}(c0);

        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(10);
        bytes memory proof = _buildProof(pool, root, nf, bob, address(0), 0);

        uint256 bobBefore = bob.balance;
        vm.expectEmit(false, true, false, true, address(pool));
        emit Withdrawal(bob, nf, address(0), 0);

        pool.withdraw(proof, root, nf, bob, payable(address(0)), 0);

        assertEq(bob.balance - bobBefore, DENOMINATION);
        assertEq(address(pool).balance, 0);
        assertTrue(pool.isSpent(nf));
        assertTrue(pool.nullifierHashes(nf));
    }

    function test_WithdrawWithRelayerFeeSplitsPayout() public {
        bytes32 c0 = _commitment(11);
        vm.prank(alice);
        pool.deposit{value: DENOMINATION}(c0);

        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(11);
        uint256 fee = 0.01 ether;
        bytes memory proof = _buildProof(pool, root, nf, bob, relayer, fee);

        uint256 bobBefore = bob.balance;
        uint256 relayerBefore = relayer.balance;

        vm.expectEmit(false, true, false, true, address(pool));
        emit Withdrawal(bob, nf, relayer, fee);

        pool.withdraw(proof, root, nf, bob, relayer, fee);

        assertEq(bob.balance - bobBefore, DENOMINATION - fee);
        assertEq(relayer.balance - relayerBefore, fee);
        assertEq(address(pool).balance, 0);
        assertTrue(pool.isSpent(nf));
    }

    function test_WithdrawWithMaxFeeEqualsDenomination() public {
        bytes32 c0 = _commitment(12);
        vm.prank(alice);
        pool.deposit{value: DENOMINATION}(c0);

        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(12);
        bytes memory proof = _buildProof(pool, root, nf, bob, relayer, DENOMINATION);

        uint256 bobBefore = bob.balance;
        uint256 relayerBefore = relayer.balance;

        pool.withdraw(proof, root, nf, bob, relayer, DENOMINATION);

        assertEq(bob.balance, bobBefore);
        assertEq(relayer.balance - relayerBefore, DENOMINATION);
        assertTrue(pool.isSpent(nf));
    }

    function test_WithdrawDoubleSpendReverts() public {
        vm.startPrank(alice);
        pool.deposit{value: DENOMINATION}(_commitment(20));
        pool.deposit{value: DENOMINATION}(_commitment(21));
        vm.stopPrank();

        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(20);
        bytes memory proof = _buildProof(pool, root, nf, bob, relayer, 0.005 ether);

        pool.withdraw(proof, root, nf, bob, relayer, 0.005 ether);

        vm.expectRevert(abi.encodeWithSelector(StarkPool.NullifierAlreadySpent.selector, nf));
        pool.withdraw(proof, root, nf, bob, relayer, 0.005 ether);
    }

    function test_WithdrawUnknownRootAndRolloverReverts() public {
        // Use smaller depth tree so 101 deposits run fast while exercising exact 100-root buffer.
        verifier.setMerkleTreeLevels(8);
        StarkPool smallPool = new StarkPool(verifier, DENOMINATION, 8);
        verifier.setMerkleTreeLevels(DEPTH);
        assertEq(smallPool.ROOT_HISTORY_SIZE(), 100);

        vm.prank(alice);
        smallPool.deposit{value: DENOMINATION}(_commitment(100));
        bytes32 root1 = smallPool.getLastRoot();

        // Unknown arbitrary root reverts
        bytes32 bogusRoot = bytes32(uint256(0x123456));
        bytes32 nf = _nullifier(100);
        bytes memory bogusProof = _buildProof(smallPool, bogusRoot, nf, bob, address(0), 0);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.UnknownMerkleRoot.selector, bogusRoot));
        smallPool.withdraw(bogusProof, bogusRoot, nf, bob, payable(address(0)), 0);

        // Zero root reverts
        bytes memory zeroProof = _buildProof(smallPool, bytes32(0), nf, bob, address(0), 0);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.UnknownMerkleRoot.selector, bytes32(0)));
        smallPool.withdraw(zeroProof, bytes32(0), nf, bob, payable(address(0)), 0);

        // Push 99 more deposits -> root1 is still the oldest retained root in the 100-root buffer.
        vm.startPrank(alice);
        for (uint32 i = 1; i <= 99; ++i) {
            smallPool.deposit{value: DENOMINATION}(_commitment(100 + i));
        }
        vm.stopPrank();
        assertTrue(smallPool.isKnownRoot(root1));

        // 100th additional deposit evicts root1 from the 100-root buffer.
        vm.prank(alice);
        smallPool.deposit{value: DENOMINATION}(_commitment(300));
        assertFalse(smallPool.isKnownRoot(root1));

        bytes memory staleProof = _buildProof(smallPool, root1, nf, bob, address(0), 0);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.UnknownMerkleRoot.selector, root1));
        smallPool.withdraw(staleProof, root1, nf, bob, payable(address(0)), 0);
    }

    function test_WithdrawFeeExceedsDenominationReverts() public {
        vm.prank(alice);
        pool.deposit{value: DENOMINATION}(_commitment(30));

        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(30);
        uint256 badFee = DENOMINATION + 1;
        bytes memory proof = _buildProof(pool, root, nf, bob, relayer, badFee);

        vm.expectRevert(abi.encodeWithSelector(StarkPool.FeeExceedsDenomination.selector, badFee, DENOMINATION));
        pool.withdraw(proof, root, nf, bob, relayer, badFee);
    }

    function test_WithdrawZeroRecipientOrZeroRelayerWithFeeReverts() public {
        vm.prank(alice);
        pool.deposit{value: DENOMINATION}(_commitment(31));

        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(31);
        bytes memory proof = _buildProof(pool, root, nf, address(0), address(0), 0);

        vm.expectRevert(StarkPool.ZeroRecipient.selector);
        pool.withdraw(proof, root, nf, payable(address(0)), payable(address(0)), 0);

        bytes memory proof2 = _buildProof(pool, root, nf, bob, address(0), 1);
        vm.expectRevert(StarkPool.ZeroRelayerWithNonZeroFee.selector);
        pool.withdraw(proof2, root, nf, bob, payable(address(0)), 1);
    }

    function test_WithdrawInvalidProofRevertsAndLeavesNullifierUnspent() public {
        vm.prank(alice);
        pool.deposit{value: DENOMINATION}(_commitment(32));

        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(32);

        vm.expectRevert(StarkPool.InvalidProof.selector);
        pool.withdraw(hex"deadbeef", root, nf, bob, payable(address(0)), 0);

        assertFalse(pool.isSpent(nf));
    }

    function test_CrossChainAndCrossPoolReplayPrevented() public {
        verifier.setMerkleTreeLevels(8);
        StarkPool poolA = new StarkPool(verifier, DENOMINATION, 8);
        StarkPool poolB = new StarkPool(verifier, DENOMINATION, 8);
        verifier.setMerkleTreeLevels(DEPTH);

        bytes32 c0 = _commitment(50);
        vm.startPrank(alice);
        poolA.deposit{value: DENOMINATION}(c0);
        poolB.deposit{value: DENOMINATION}(c0);
        vm.stopPrank();

        bytes32 root = poolA.getLastRoot();
        assertEq(root, poolB.getLastRoot());
        bytes32 nf = _nullifier(50);

        // Proof bound to (chainid=1, poolA)
        vm.chainId(1);
        bytes memory proofForChain1PoolA = _buildProof(poolA, root, nf, bob, address(0), 0);

        // Replay on poolB (different poolAddress) must fail verification
        vm.expectRevert(StarkPool.InvalidProof.selector);
        poolB.withdraw(proofForChain1PoolA, root, nf, bob, payable(address(0)), 0);

        // Replay on chainid=10 (different chainId) must fail verification
        vm.chainId(10);
        vm.expectRevert(StarkPool.InvalidProof.selector);
        poolA.withdraw(proofForChain1PoolA, root, nf, bob, payable(address(0)), 0);

        // Original chainid=1 and poolA succeeds
        vm.chainId(1);
        poolA.withdraw(proofForChain1PoolA, root, nf, bob, payable(address(0)), 0);
        assertTrue(poolA.isSpent(nf));
    }

    // -------------------------------------------------------------------------
    // Reentrancy & Transfer Failures
    // -------------------------------------------------------------------------

    function _newSmallPool() internal returns (StarkPool smallPool) {
        verifier.setMerkleTreeLevels(8);
        smallPool = new StarkPool(verifier, DENOMINATION, 8);
        verifier.setMerkleTreeLevels(DEPTH);
    }

    function test_ReentrancyViaRecipientBlocked() public {
        StarkPool smallPool = _newSmallPool();
        vm.startPrank(alice);
        smallPool.deposit{value: DENOMINATION}(_commitment(60));
        smallPool.deposit{value: DENOMINATION}(_commitment(61));
        vm.stopPrank();

        bytes32 root = smallPool.getLastRoot();
        ReentrantAttacker attacker = new ReentrantAttacker(smallPool);

        bytes32 nf1 = _nullifier(60);
        bytes32 nf2 = _nullifier(61);
        bytes memory proof1 = _buildProof(smallPool, root, nf1, address(attacker), address(0), 0);
        bytes memory proof2 = _buildProof(smallPool, root, nf2, address(attacker), address(0), 0);

        // Case 1: Attacker does not catch inner revert -> inner reentrancy reverts recipient call,
        // OPUS-01 pull-payment credits pendingWithdrawals[attacker] instead of reverting outer withdraw!
        uint256 snap = vm.snapshotState();
        attacker.configureWithdrawAttack(proof2, root, nf2, payable(address(attacker)), payable(address(0)), 0, false);
        smallPool.withdraw(proof1, root, nf1, payable(address(attacker)), payable(address(0)), 0);
        assertTrue(smallPool.isSpent(nf1));
        assertFalse(smallPool.isSpent(nf2));
        assertEq(smallPool.pendingWithdrawals(address(attacker)), DENOMINATION);
        assertEq(address(attacker).balance, 0);
        assertEq(address(smallPool).balance, 2 * DENOMINATION);
        vm.revertToState(snap);

        // Case 2: Attacker catches inner revert -> inner call fails specifically with ReentrancyDetected,
        // outer call pays only DENOMINATION once and nf2 remains unspent.
        attacker.configureWithdrawAttack(proof2, root, nf2, payable(address(attacker)), payable(address(0)), 0, true);
        smallPool.withdraw(proof1, root, nf1, payable(address(attacker)), payable(address(0)), 0);

        assertTrue(attacker.reentered());
        assertFalse(attacker.innerCallSucceeded());
        assertEq(attacker.innerRevertSelector(), StarkPool.ReentrancyDetected.selector);
        assertEq(address(attacker).balance, DENOMINATION);
        assertEq(address(smallPool).balance, DENOMINATION);
        assertTrue(smallPool.isSpent(nf1));
        assertFalse(smallPool.isSpent(nf2));
    }

    function test_ReentrancyViaRelayerBlocked() public {
        StarkPool smallPool = _newSmallPool();
        vm.startPrank(alice);
        smallPool.deposit{value: DENOMINATION}(_commitment(70));
        smallPool.deposit{value: DENOMINATION}(_commitment(71));
        vm.stopPrank();

        bytes32 root = smallPool.getLastRoot();
        ReentrantAttacker evilRelayer = new ReentrantAttacker(smallPool);
        uint256 fee = 0.01 ether;

        bytes32 nf1 = _nullifier(70);
        bytes32 nf2 = _nullifier(71);
        bytes memory proof1 = _buildProof(smallPool, root, nf1, bob, address(evilRelayer), fee);
        bytes memory proof2 = _buildProof(smallPool, root, nf2, bob, address(evilRelayer), fee);

        evilRelayer.configureWithdrawAttack(proof2, root, nf2, bob, payable(address(evilRelayer)), fee, true);
        smallPool.withdraw(proof1, root, nf1, bob, payable(address(evilRelayer)), fee);

        assertTrue(evilRelayer.reentered());
        assertFalse(evilRelayer.innerCallSucceeded());
        assertEq(evilRelayer.innerRevertSelector(), StarkPool.ReentrancyDetected.selector);
        assertEq(address(evilRelayer).balance, fee);
        assertEq(address(smallPool).balance, DENOMINATION);
    }

    function test_CrossFunctionReentrancyWithdrawToDepositBlocked() public {
        StarkPool smallPool = _newSmallPool();
        vm.prank(alice);
        smallPool.deposit{value: DENOMINATION}(_commitment(80));

        ReentrantAttacker attacker = new ReentrantAttacker(smallPool);
        vm.deal(address(attacker), DENOMINATION);
        attacker.configureDepositAttack(true);

        bytes32 root = smallPool.getLastRoot();
        bytes32 nf = _nullifier(80);
        bytes memory proof = _buildProof(smallPool, root, nf, address(attacker), address(0), 0);

        smallPool.withdraw(proof, root, nf, payable(address(attacker)), payable(address(0)), 0);

        assertTrue(attacker.reentered());
        assertFalse(attacker.innerCallSucceeded());
        assertEq(attacker.innerRevertSelector(), StarkPool.ReentrancyDetected.selector);
    }

    function test_Opus01_PullPaymentFallbackForRevertingAndGasGriefingRecipients() public {
        StarkPool smallPool = _newSmallPool();
        vm.startPrank(alice);
        smallPool.deposit{value: DENOMINATION}(_commitment(90));
        smallPool.deposit{value: DENOMINATION}(_commitment(91));
        smallPool.deposit{value: DENOMINATION}(_commitment(92));
        vm.stopPrank();

        bytes32 root = smallPool.getLastRoot();
        uint256 fee = 0.01 ether;
        uint256 expectedRecAmt = DENOMINATION - fee;

        // 1. Relayer refusing ETH still reverts RelayerTransferFailed (relayer must accept ETH)
        RejectEthReceiver rejector = new RejectEthReceiver();
        bytes32 nfRelBad = _nullifier(90);
        bytes memory proofRelayer = _buildProof(smallPool, root, nfRelBad, bob, address(rejector), fee);
        vm.expectRevert(StarkPool.RelayerTransferFailed.selector);
        smallPool.withdraw(proofRelayer, root, nfRelBad, bob, payable(address(rejector)), fee);
        assertFalse(smallPool.isSpent(nfRelBad));

        // 2. Reverting contract recipient: withdraw SUCCEEDS, pays relayer full fee, marks nullifier spent,
        //    credits pendingWithdrawals[rejector], and emits WithdrawalCredited + Withdrawal!
        uint256 relBalBefore = relayer.balance;
        bytes memory proofRecRev = _buildProof(smallPool, root, nfRelBad, address(rejector), relayer, fee);
        vm.expectEmit(true, false, false, true, address(smallPool));
        emit WithdrawalCredited(address(rejector), expectedRecAmt);
        vm.expectEmit(false, true, false, true, address(smallPool));
        emit Withdrawal(address(rejector), nfRelBad, relayer, fee);
        smallPool.withdraw(proofRecRev, root, nfRelBad, payable(address(rejector)), relayer, fee);

        assertTrue(smallPool.isSpent(nfRelBad));
        assertEq(relayer.balance - relBalBefore, fee, "relayer MUST receive full fee");
        assertEq(address(rejector).balance, 0);
        assertEq(smallPool.pendingWithdrawals(address(rejector)), expectedRecAmt);

        // Claiming while still rejecting ETH reverts RecipientTransferFailed and preserves pending balance
        vm.expectRevert(StarkPool.RecipientTransferFailed.selector);
        rejector.claimFrom(smallPool);
        assertEq(smallPool.pendingWithdrawals(address(rejector)), expectedRecAmt);

        // Once recipient accepts ETH, claimPendingWithdrawal() transfers full credited amount cleanly
        rejector.setAcceptEth(true);
        vm.expectEmit(true, false, false, true, address(smallPool));
        emit PendingWithdrawalClaimed(address(rejector), expectedRecAmt);
        rejector.claimFrom(smallPool);
        assertEq(address(rejector).balance, expectedRecAmt);
        assertEq(smallPool.pendingWithdrawals(address(rejector)), 0);

        // Second claim reverts NothingToClaim
        vm.expectRevert(StarkPool.NothingToClaim.selector);
        rejector.claimFrom(smallPool);

        // 3. Gas-griefing contract recipient (burns >100k gas in receive()): bounded to RECIPIENT_TRANSFER_GAS_LIMIT,
        //    withdraw SUCCEEDS without reverting, pays relayer full fee, marks nullifier spent, credits pendingWithdrawals!
        GasGriefEthReceiver griefer = new GasGriefEthReceiver();
        bytes32 nfGrief = _nullifier(91);
        bytes memory proofGrief = _buildProof(smallPool, root, nfGrief, address(griefer), relayer, fee);
        uint256 relBalBefore2 = relayer.balance;
        smallPool.withdraw(proofGrief, root, nfGrief, payable(address(griefer)), relayer, fee);

        assertTrue(smallPool.isSpent(nfGrief));
        assertEq(relayer.balance - relBalBefore2, fee, "relayer MUST receive full fee vs gas-griefer");
        assertEq(address(griefer).balance, 0);
        assertEq(smallPool.pendingWithdrawals(address(griefer)), expectedRecAmt);

        // Griefer disables griefing and claims pending withdrawal cleanly
        griefer.setGriefMode(false);
        griefer.claimFrom(smallPool);
        assertEq(address(griefer).balance, expectedRecAmt);
        assertEq(smallPool.pendingWithdrawals(address(griefer)), 0);

        // Uncredited address calling claimPendingWithdrawal() reverts NothingToClaim
        vm.prank(bob);
        vm.expectRevert(StarkPool.NothingToClaim.selector);
        smallPool.claimPendingWithdrawal();
    }

    function test_IsSpentArray() public {
        StarkPool smallPool = _newSmallPool();
        vm.prank(alice);
        smallPool.deposit{value: DENOMINATION}(_commitment(95));

        bytes32 root = smallPool.getLastRoot();
        bytes32 nfSpent = _nullifier(95);
        bytes32 nfUnspent = _nullifier(96);
        bytes memory proof = _buildProof(smallPool, root, nfSpent, bob, address(0), 0);
        smallPool.withdraw(proof, root, nfSpent, bob, payable(address(0)), 0);

        bytes32[] memory query = new bytes32[](2);
        query[0] = nfSpent;
        query[1] = nfUnspent;
        bool[] memory res = smallPool.isSpentArray(query);
        assertTrue(res[0]);
        assertFalse(res[1]);
    }
}
