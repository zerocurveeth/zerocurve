// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { stdJson } from "forge-std/StdJson.sol";
import { IStarkVerifier } from "../../src/interfaces/IStarkVerifier.sol";
import { StarkPool } from "../../src/pool/StarkPool.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { StarkVerifier } from "../../src/verifier/StarkVerifier.sol";

/// @title EndToEndPoolWithdrawTest
/// @notice Full Ethereum L1 end-to-end test verifying REAL Rust-generated ZK-STARK proofs
///         (`test-vectors/e2e_withdraw.json` and `test-vectors/e2e_withdraw_115bit.json`)
///         through the immutable `StarkVerifier` and `StarkPool` (Depth-20 Poseidon2-KoalaBear16).
contract EndToEndPoolWithdrawTest is Test {
    using stdJson for string;

    address internal constant DETERMINISTIC_DEPLOYER =
        address(0x1000000000000000000000000000000000000001);
    address internal constant EXPECTED_POOL_ADDR =
        address(0x5F8bD49CD9F0cB2bD5Bb9D4320DFe9B61023249D);

    function testRealRustProof100BitProfileEndToEndDepositWithdrawAndSecurity() public {
        _runEndToEndVector(
            "../test-vectors/e2e_withdraw.json",
            "v0.2 Default (Ext6, blowup=32, 7r, 33q, 20-bit PoW: 101.87b proven BCIKS20 / 173.55b conj, 124,124 B < 128 KiB P2P cap)",
            true
        );
    }

    function testRealRustProof115BitDeployDefaultProfileEndToEnd() public {
        _runEndToEndVector(
            "../test-vectors/e2e_withdraw_115bit.json",
            "v0.2 Rate-8 (Ext6, blowup=8, 8r, 54q, 20-bit PoW: 100.53b proven BCIKS20 / 173.55b conj, 185,428 B)",
            false
        );
    }

    function _runEndToEndVector(string memory vectorPath, string memory label, bool enforceP2p128KiBCap) internal {
        string memory json = vm.readFile(vectorPath);

        uint256 logTraceLen = json.readUint(".log_trace_len");
        uint256 logBlowup = json.readUint(".log_blowup");
        uint256 friRounds = json.readUint(".fri_num_rounds");
        uint256 friQueries = json.readUint(".fri_num_queries");
        uint256 friPowBits = json.readUint(".fri_pow_bits");
        uint256 digestBytes = json.readUint(".effective_digest_bytes");
        uint256 domainShift = json.readUint(".domain_shift");

        bytes32 commitment = json.readBytes32(".commitment");
        bytes32 expectedRoot = json.readBytes32(".root");
        bytes32 nullifierHash = json.readBytes32(".nullifier_hash");
        address payable recipient = payable(json.readAddress(".recipient"));
        address payable relayer = payable(json.readAddress(".relayer"));
        uint256 fee = vm.parseUint(json.readString(".fee"));
        uint256 chainId = json.readUint(".chain_id");
        address expectedPool = json.readAddress(".pool_address");
        bytes memory proof = json.readBytes(".proof");

        if (enforceP2p128KiBCap) {
            uint256 paddedProofLen = ((proof.length + 31) / 32) * 32;
            uint256 calldataBytes = 4 + (6 * 32) + 32 + paddedProofLen;
            assertLe(
                calldataBytes + 160,
                131_072,
                "Default withdrawal RLP tx exceeds Ethereum 128 KiB P2P txpool limit"
            );
        }

        assertEq(expectedPool, EXPECTED_POOL_ADDR, "vector pool_address mismatch");
        vm.chainId(chainId);

        // Deploy real immutable StarkVerifier (nonce 0) and StarkPool (nonce 1, depth 20, 1 ETH)
        vm.startPrank(DETERMINISTIC_DEPLOYER);
        StarkVerifier verifier = new StarkVerifier(
            logTraceLen, logBlowup, friRounds, friQueries, friPowBits, digestBytes, domainShift
        );
        StarkPool pool = new StarkPool(IStarkVerifier(address(verifier)), 1 ether, 20);
        vm.stopPrank();

        assertEq(address(pool), EXPECTED_POOL_ADDR, "StarkPool deterministic address mismatch");

        // 1. Real L1 deposit of 1 ETH into StarkPool (Depth-20 Poseidon2-KoalaBear16 tree)
        address depositor = address(0xDDdDddDdDdddDDddDDddDDDDdDdDDdDDdDDDDDDd);
        vm.deal(depositor, 2 ether);
        vm.prank(depositor);
        uint256 depGasBefore = gasleft();
        pool.deposit{ value: 1 ether }(commitment);
        uint256 depGas = depGasBefore - gasleft();

        bytes32 onchainRoot = pool.getLastRoot();
        assertEq(onchainRoot, expectedRoot, "On-chain Poseidon2 Depth-20 root MUST match Rust prover");

        emit log_named_string("Profile", label);
        emit log_named_uint("Proof size (bytes)", proof.length);
        emit log_named_uint("StarkVerifier deployed size (bytes)", address(verifier).code.length);
        emit log_named_uint("StarkPool deployed size (bytes)", address(pool).code.length);
        emit log_named_uint("L1 deposit() gas (Depth 20)", depGas);

        // 2. Negative security tests BEFORE spending the real note:

        // 2a. Front-running attack: tampering `recipient` MUST revert
        vm.expectRevert();
        pool.withdraw(proof, onchainRoot, nullifierHash, payable(address(0xdead)), relayer, fee);

        // 2b. Relayer swap attack: tampering `relayer` MUST revert
        vm.expectRevert();
        pool.withdraw(proof, onchainRoot, nullifierHash, recipient, payable(address(0xbeef)), fee);

        // 2c. Fee tampering attack: changing `fee` by 1 wei MUST revert
        vm.expectRevert();
        pool.withdraw(proof, onchainRoot, nullifierHash, recipient, relayer, fee + 1);

        // 2d. Root tampering attack: changing `root` MUST revert
        bytes32 fakeRoot = _tweakCanonicalDigest(onchainRoot);
        vm.expectRevert();
        pool.withdraw(proof, fakeRoot, nullifierHash, recipient, relayer, fee);

        // 2e. Single-bit flip inside the real Rust proof MUST revert (test header, OOD, and query regions)
        uint256[4] memory bitOffsets = [uint256(0), uint256(80), proof.length / 2, proof.length - 1];
        for (uint256 i = 0; i < bitOffsets.length; ++i) {
            bytes memory flipped = _copyAndFlipBit(proof, bitOffsets[i]);
            vm.expectRevert();
            pool.withdraw(flipped, onchainRoot, nullifierHash, recipient, relayer, fee);
        }

        // 2f. Cross-chain replay attack: verifying on a different chainId MUST revert
        vm.chainId(1);
        vm.expectRevert();
        pool.withdraw(proof, onchainRoot, nullifierHash, recipient, relayer, fee);
        vm.chainId(chainId);

        // Ensure nullifier is STILL unspent after all rejected attacks
        assertFalse(pool.isSpent(nullifierHash));

        // 3. Direct verifier gas measurement + real StarkPool.withdraw() settlement!
        IStarkVerifier.PublicInputs memory pub = IStarkVerifier.PublicInputs({
            root: onchainRoot,
            nullifierHash: nullifierHash,
            recipient: recipient,
            relayer: relayer,
            fee: fee,
            chainId: chainId,
            poolAddress: address(pool)
        });
        uint256 verGasBefore = gasleft();
        bool verified = verifier.verifyProof(proof, pub);
        uint256 verGas = verGasBefore - gasleft();
        assertTrue(verified, "Direct StarkVerifier.verifyProof MUST return true");

        uint256 recBalBefore = recipient.balance;
        uint256 relBalBefore = relayer.balance;

        uint256 wdGasBefore = gasleft();
        pool.withdraw(proof, onchainRoot, nullifierHash, recipient, relayer, fee);
        uint256 wdGas = wdGasBefore - gasleft();

        emit log_named_uint("StarkVerifier.verifyProof() gas", verGas);
        emit log_named_uint("StarkPool.withdraw() total gas (incl. STARK verify + ETH payouts)", wdGas);

        assertEq(recipient.balance - recBalBefore, 1 ether - fee, "recipient payout mismatch");
        assertEq(relayer.balance - relBalBefore, fee, "relayer fee mismatch");
        assertTrue(pool.isSpent(nullifierHash), "nullifier must be marked spent");

        // 4. Double-spend replay MUST revert
        vm.expectRevert(
            abi.encodeWithSelector(StarkPool.NullifierAlreadySpent.selector, nullifierHash)
        );
        pool.withdraw(proof, onchainRoot, nullifierHash, recipient, relayer, fee);
    }

    function _tweakCanonicalDigest(bytes32 d) internal pure returns (bytes32) {
        uint256 lane0 = uint256(d) >> 224;
        uint256 nextLane0 = (lane0 + 1) % KoalaBear.MODULUS;
        uint256 cleared = uint256(d) & ((uint256(1) << 224) - 1);
        return bytes32((nextLane0 << 224) | cleared);
    }

    function _copyAndFlipBit(bytes memory src, uint256 offset)
        internal
        pure
        returns (bytes memory dst)
    {
        dst = new bytes(src.length);
        for (uint256 i = 0; i < src.length; ++i) {
            dst[i] = src[i];
        }
        dst[offset] = bytes1(uint8(dst[offset]) ^ 0x01);
    }
}
