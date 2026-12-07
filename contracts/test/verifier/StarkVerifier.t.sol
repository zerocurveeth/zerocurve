// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { IStarkVerifier } from "../../src/interfaces/IStarkVerifier.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { Poseidon2Air } from "../../src/verifier/Poseidon2Air.sol";
import { StarkVerifier } from "../../src/verifier/StarkVerifier.sol";

contract StarkVerifierTest is Test {
    StarkVerifier internal verifierAlpha;
    StarkVerifier internal verifierRate8;

    function setUp() public {
        // Alpha default hardened L1-P2P profile (rate 1/32, 7 rounds, 34 queries + 20-bit PoW = 105b proven Johnson / 111.6b conj)
        verifierAlpha = new StarkVerifier(10, 5, 7, 34, 20, 32, KoalaBear.W);
        // Alpha rate-1/8 hardened profile (rate 1/8, 8 rounds, 50 queries + 20-bit PoW = 95b proven Johnson / 111.6b conj)
        verifierRate8 = new StarkVerifier(10, 3, 8, 50, 20, 32, KoalaBear.W);
    }

    function testDeployedBytecodeStrictlyUnderEip170Limit() public {
        uint256 codeSize = address(verifierAlpha).code.length;
        emit log_named_uint("StarkVerifier deployed runtime bytecode (bytes)", codeSize);
        assertGt(codeSize, 0);
        assertLt(codeSize, 24_576, "StarkVerifier must be strictly under EIP-170 24,576-byte limit");
        assertEq(verifierAlpha.MERKLE_TREE_LEVELS(), 20);
    }

    function testExpectedProofLengthsMatchCompactWireFormat() public view {
        assertEq(verifierAlpha.EXPECTED_PROOF_LEN(), 120_756);
        assertEq(verifierRate8.EXPECTED_PROOF_LEN(), 160_916);
    }

    /// @notice Hard regression test for Ethereum L1/Sepolia 128 KiB (131,072 B) P2P txpool cap.
    ///         Geth/Reth/Nethermind/Besu reject any EIP-1559 RLP tx > 131,072 B at the mempool.
    function testWithdrawalRlpTxSizeStrictlyUnderEthereumP2p128KiBLimit() public view {
        uint256 proofLen = verifierAlpha.EXPECTED_PROOF_LEN();
        // Exact ABI calldata size for StarkPool.withdraw(bytes,bytes32,bytes32,address,address,uint256)
        uint256 paddedProofLen = ((proofLen + 31) / 32) * 32;
        uint256 calldataBytes = 4 + (6 * 32) + 32 + paddedProofLen;
        // Conservative upper bound for EIP-1559 RLP tx envelope (type, list prefix, chainId, nonce,
        // maxPriorityFee, maxFee, gas, to, value, data prefix, accessList, v/r/s <= 160 bytes)
        uint256 maxRlpEnvelopeBytes = 160;
        uint256 worstCaseRlpTxBytes = calldataBytes + maxRlpEnvelopeBytes;

        assertEq(calldataBytes, 120_996);
        assertLe(
            worstCaseRlpTxBytes,
            131_072,
            "Alpha default withdrawal RLP tx MUST fit strictly under Ethereum 128 KiB (131,072 B) P2P txpool limit"
        );
    }

    function testInvalidConfigReverts() public {
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(4, 4, 8, 40, 20, 32, 3); // wrong logTraceLen != 10

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 4, 8, 40, 20, 20, 3); // digestBytes != 32

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 4, 8, 0, 20, 32, 3); // zero queries

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 4, 8, 40, 0, 32, 3); // friPowBits == 0 rejected (Audit S-05)

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 4, 8, 40, 20, 32, 1); // domainShift in subgroup H rejected (Audit S-05)

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 1, 2, 1, 1, 32, 3); // below 80-bit conjectured security floor (Audit S-05)
    }

    function testTruncatedProofReverts() public {
        IStarkVerifier.PublicInputs memory pub = IStarkVerifier.PublicInputs({
            root: bytes32(uint256(1) << 224),
            nullifierHash: bytes32(uint256(2) << 224),
            recipient: address(0x111122223333444455556666777788889999aAaa),
            relayer: address(0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB),
            fee: 0.01 ether,
            chainId: block.chainid,
            poolAddress: address(this)
        });

        vm.expectRevert(
            abi.encodeWithSelector(StarkVerifier.InvalidProofLength.selector, 120_756, 32)
        );
        verifierAlpha.verifyProof(new bytes(32), pub);
    }

    function testDomainTagProducesCanonical30BitKoalaBearLanes() public pure {
        uint256[8] memory tag = Poseidon2Air.domainTagExt4(
            31337, address(0x5F8bD49CD9F0cB2bD5Bb9D4320DFe9B61023249D)
        );
        for (uint256 i = 0; i < 8; ++i) {
            uint256 lane = tag[i] >> 224;
            assertLt(lane, 1 << 30);
            assertLt(lane, KoalaBear.MODULUS);
        }
    }
}
