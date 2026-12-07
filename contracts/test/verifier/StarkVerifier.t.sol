// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";
import { IStarkVerifier } from "../../src/interfaces/IStarkVerifier.sol";
import { KoalaBear } from "../../src/verifier/KoalaBear.sol";
import { Ext6 } from "../../src/verifier/KoalaBearExt6.sol";
import { Poseidon2Air } from "../../src/verifier/Poseidon2Air.sol";
import { StarkVerifier } from "../../src/verifier/StarkVerifier.sol";

contract StarkVerifierTest is Test {
    StarkVerifier internal verifierDefault;
    StarkVerifier internal verifierRate8;

    function setUp() public {
        // ZeroCurve v0.2 default Mainnet/L1-P2P profile: 5/7/33/20 over F_{p^6}
        // (101.87b strict proven BCIKS20 / 102.50b Johnson / 173.55b conj, 124,124 B)
        verifierDefault = new StarkVerifier(10, 5, 7, 33, 20, 32, KoalaBear.W);
        // ZeroCurve v0.2 rate-1/8 profile: 3/8/54/20 over F_{p^6}
        // (100.53b strict proven BCIKS20 / 101.00b Johnson / 173.55b conj, 185,428 B)
        verifierRate8 = new StarkVerifier(10, 3, 8, 54, 20, 32, KoalaBear.W);
    }

    function testDeployedBytecodeStrictlyUnderEip170Limit() public {
        uint256 codeSize = address(verifierDefault).code.length;
        emit log_named_uint("StarkVerifier deployed runtime bytecode (bytes)", codeSize);
        assertGt(codeSize, 0);
        assertLt(codeSize, 24_576, "StarkVerifier must be strictly under EIP-170 24,576-byte limit");
        assertEq(verifierDefault.MERKLE_TREE_LEVELS(), 20);
        assertEq(verifierDefault.EXT_DEGREE(), 6);
        assertEq(
            keccak256(verifierDefault.DOMAIN_SEPARATOR()),
            keccak256("STARK_ETH_POOL_KOALABEAR_EXT6_V0_2")
        );
    }

    function testExpectedProofLengthsMatchCompactWireFormat() public view {
        assertEq(verifierDefault.EXPECTED_PROOF_LEN(), 124_124);
        assertEq(verifierRate8.EXPECTED_PROOF_LEN(), 185_428);
    }

    /// @notice Hard regression test for Ethereum L1/Sepolia 128 KiB (131,072 B) DevP2P txpool cap.
    ///         Geth/Reth/Nethermind/Besu reject any EIP-1559 RLP tx > 131,072 B at the mempool.
    function testWithdrawalRlpTxSizeStrictlyUnderEthereumP2p128KiBLimit() public view {
        uint256 proofLen = verifierDefault.EXPECTED_PROOF_LEN();
        // Exact ABI calldata size for StarkPool.withdraw(bytes,bytes32,bytes32,address,address,uint256)
        uint256 paddedProofLen = ((proofLen + 31) / 32) * 32;
        uint256 calldataBytes = 4 + (6 * 32) + 32 + paddedProofLen;
        // Conservative upper bound for EIP-1559 RLP tx envelope (<= 168 bytes)
        uint256 maxRlpEnvelopeBytes = 168;
        uint256 worstCaseRlpTxBytes = calldataBytes + maxRlpEnvelopeBytes;

        assertEq(calldataBytes, 124_356);
        assertEq(worstCaseRlpTxBytes, 124_524);
        assertLe(
            worstCaseRlpTxBytes,
            131_072,
            "v0.2 default withdrawal RLP tx MUST fit strictly under Ethereum 128 KiB (131,072 B) P2P cap"
        );
    }

    function testInvalidConfigAndOpus07JohnsonFloor() public {
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(4, 5, 7, 33, 20, 32, 3); // wrong logTraceLen != 10

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 33, 20, 20, 3); // digestBytes != 32

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 0, 20, 32, 3); // zero queries

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 40, 0, 32, 3); // friPowBits == 0 rejected (Audit S-05)

        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 33, 20, 32, 1); // domainShift in subgroup H rejected (Audit S-05)

        // OPUS-07: Strict Johnson floor (friNumQueries * logBlowup + 2 * friPowBits) >= 200
        // 31 * 5 + 2 * 20 = 195 < 200 -> MUST revert!
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 31, 20, 32, 3);

        // 50 * 3 + 2 * 20 = 190 < 200 -> MUST revert!
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 3, 8, 50, 20, 32, 3);

        // 53 * 3 + 2 * 20 = 199 < 200 -> exact off-by-one boundary MUST revert!
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 3, 8, 53, 20, 32, 3);

        // 32 * 5 + 2 * 20 = 200 >= 200 -> exact boundary MUST succeed!
        StarkVerifier boundary = new StarkVerifier(10, 5, 7, 32, 20, 32, 3);
        assertEq(boundary.FRI_NUM_QUERIES(), 32);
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
            abi.encodeWithSelector(StarkVerifier.InvalidProofLength.selector, 124_124, 32)
        );
        verifierDefault.verifyProof(new bytes(32), pub);
    }

    function testDomainTagProducesCanonical30BitKoalaBearLanes() public pure {
        Ext6[8] memory tag = Poseidon2Air.domainTagExt6(
            31337, address(0x5F8bD49CD9F0cB2bD5Bb9D4320DFe9B61023249D)
        );
        for (uint256 i = 0; i < 8; ++i) {
            uint256 lane = Ext6.unwrap(tag[i]);
            assertLt(lane, 1 << 30);
            assertLt(lane, KoalaBear.MODULUS);
        }
    }
}
