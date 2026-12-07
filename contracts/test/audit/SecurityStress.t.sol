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
import { KeccakTranscript } from "../../src/verifier/KeccakTranscript.sol";
import { KeccakMerkleVerifier } from "../../src/verifier/KeccakMerkleVerifier.sol";
import { StarkVerifier } from "../../src/verifier/StarkVerifier.sol";

/// @notice External harness exposing internal library functions so revert selectors can be asserted cleanly.
contract AuditLibraryHarness {
    using KeccakTranscript for KeccakTranscript.State;

    function kbValidate(uint256 a) external pure returns (uint256) {
        return KoalaBear.validate(a);
    }

    function kbInv(uint256 a) external pure returns (uint256) {
        return KoalaBear.inv(a);
    }

    function ext6Validate(Ext6 packed) external pure returns (Ext6) {
        return KoalaBearExt6.validate(packed);
    }

    function ext6Pack6(
        uint256 c0,
        uint256 c1,
        uint256 c2,
        uint256 c3,
        uint256 c4,
        uint256 c5
    ) external pure returns (Ext6) {
        return KoalaBearExt6.pack6(c0, c1, c2, c3, c4, c5);
    }

    function ext6Inv(Ext6 packed) external pure returns (Ext6) {
        return KoalaBearExt6.inv(packed);
    }

    function hashLeafBase(uint256[] memory values, uint256 effectiveDigestBytes)
        external
        pure
        returns (bytes32)
    {
        return KeccakMerkleVerifier.hashLeafBase(values, effectiveDigestBytes);
    }

    function verifySinglePath(
        bytes32 leafHash,
        uint256 index,
        bytes32[] memory siblings,
        bytes32 expectedRoot,
        uint256 effectiveDigestBytes
    ) external pure returns (bool) {
        return KeccakMerkleVerifier.verifySinglePath(
            leafHash, index, siblings, expectedRoot, effectiveDigestBytes
        );
    }

    function observeBytesCalldataAndHash(
        bytes calldata data,
        uint256 offset,
        uint256 len
    ) external pure returns (bytes32, uint256) {
        KeccakTranscript.State memory tr = KeccakTranscript.init("");
        tr.observeBytesCalldata(data, offset, len);
        return (tr.debugInputHash(), tr.inputLen);
    }
}

/// @notice Minimal deterministic test verifier used solely for StarkPool economic/reentrancy stress tests.
contract AuditStubVerifier is IStarkVerifier {
    uint32 public override MERKLE_TREE_LEVELS = 20;

    function setMerkleTreeLevels(uint32 _levels) external {
        MERKLE_TREE_LEVELS = _levels;
    }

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

/// @notice Malicious recipient/relayer that attempts reentrancy into both withdraw() and deposit().
contract AuditReentrantReceiver {
    StarkPool public immutable POOL;
    bytes public reenterProof;
    bytes32 public reenterRoot;
    bytes32 public reenterNullifier;
    address payable public reenterRecipient;
    address payable public reenterRelayer;
    uint256 public reenterFee;
    bool public attackDeposit;
    bool public entered;
    bytes4 public caughtSelector;

    constructor(StarkPool _pool) {
        POOL = _pool;
    }

    function armWithdraw(
        bytes memory proof,
        bytes32 root,
        bytes32 nullifierHash,
        address payable recipient,
        address payable relayer,
        uint256 fee
    ) external {
        reenterProof = proof;
        reenterRoot = root;
        reenterNullifier = nullifierHash;
        reenterRecipient = recipient;
        reenterRelayer = relayer;
        reenterFee = fee;
        attackDeposit = false;
        entered = false;
        caughtSelector = bytes4(0);
    }

    function armDeposit() external {
        attackDeposit = true;
        entered = false;
        caughtSelector = bytes4(0);
    }

    receive() external payable {
        if (entered) return;
        entered = true;
        if (attackDeposit) {
            try POOL.deposit{ value: POOL.DENOMINATION() }(bytes32(uint256(777))) {
                caughtSelector = bytes4(0xffffffff);
            } catch (bytes memory err) {
                if (err.length >= 4) caughtSelector = bytes4(err);
            }
        } else {
            try POOL.withdraw(
                reenterProof,
                reenterRoot,
                reenterNullifier,
                reenterRecipient,
                reenterRelayer,
                reenterFee
            ) {
                caughtSelector = bytes4(0xffffffff);
            } catch (bytes memory err) {
                if (err.length >= 4) caughtSelector = bytes4(err);
            }
        }
    }
}

/// @notice Malicious recipient/relayer returning a large returndata payload to test returndata-bomb exposure.
contract ReturndataBombReceiver {
    uint256 public immutable RETURN_BYTES;

    constructor(uint256 _returnBytes) {
        RETURN_BYTES = _returnBytes;
    }

    receive() external payable {
        uint256 sz = RETURN_BYTES;
        assembly {
            return(0, sz)
        }
    }
}

/// @notice Receiver that unconditionally reverts on ETH receipt.
contract AlwaysRevertReceiver {
    receive() external payable {
        revert("REFUSED");
    }
}

/// @notice Helper that force-sends ETH via SELFDESTRUCT (same-tx creation + destroy works post-EIP-6780).
contract EthForceSender {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @title SecurityStressTest
/// @notice Independent Solidity / EVM assembly security audit fuzzing, stress tests, and finding PoCs.
contract SecurityStressTest is Test {
    using stdJson for string;

    uint256 internal constant P = KoalaBear.MODULUS; // 0x7f000001 = 2,130,706,433
    uint256 internal constant W = KoalaBear.W; // 3

    AuditLibraryHarness internal harness;
    StarkVerifier internal realVerifier;
    bytes internal realProof;
    IStarkVerifier.PublicInputs internal realPub;

    function setUp() public {
        harness = new AuditLibraryHarness();

        // Load real 100-bit Rust proof vector for StarkVerifier fuzzing & mutation tests
        string memory json = vm.readFile("../test-vectors/e2e_withdraw.json");
        realVerifier = new StarkVerifier(
            json.readUint(".log_trace_len"),
            json.readUint(".log_blowup"),
            json.readUint(".fri_num_rounds"),
            json.readUint(".fri_num_queries"),
            json.readUint(".fri_pow_bits"),
            json.readUint(".effective_digest_bytes"),
            json.readUint(".domain_shift")
        );
        realProof = json.readBytes(".proof");
        realPub = IStarkVerifier.PublicInputs({
            root: json.readBytes32(".root"),
            nullifierHash: json.readBytes32(".nullifier_hash"),
            recipient: json.readAddress(".recipient"),
            relayer: json.readAddress(".relayer"),
            fee: vm.parseUint(json.readString(".fee")),
            chainId: json.readUint(".chain_id"),
            poolAddress: json.readAddress(".pool_address")
        });

        assertTrue(realVerifier.verifyProof(realProof, realPub), "baseline real proof must verify");
    }

    // =========================================================================
    // 1. KoalaBear Base Field Fuzz & Edge Tests
    // =========================================================================

    function testFuzz_KoalaBear_FieldOps(uint32 rawA, uint32 rawB, uint32 rawExp) public pure {
        uint256 a = uint256(rawA) % P;
        uint256 b = uint256(rawB) % P;
        uint256 exp = uint256(rawExp) % 64;

        // add / sub / neg
        uint256 s = KoalaBear.add(a, b);
        assertLt(s, P);
        assertEq(s, (a + b) % P);

        uint256 d = KoalaBear.sub(a, b);
        assertLt(d, P);
        assertEq(d, (a + P - b) % P);
        assertEq(KoalaBear.add(d, b), a);

        uint256 na = KoalaBear.neg(a);
        assertLt(na, P);
        assertEq(KoalaBear.add(a, na), 0);

        // mul / square
        uint256 prod = KoalaBear.mul(a, b);
        assertLt(prod, P);
        assertEq(prod, mulmod(a, b, P));
        assertEq(KoalaBear.square(a), mulmod(a, a, P));

        // pow matches iterative reference
        uint256 refPow = 1;
        for (uint256 i = 0; i < exp; ++i) {
            refPow = mulmod(refPow, a, P);
        }
        assertEq(KoalaBear.pow(a, exp), refPow);

        // inv / div
        if (b != 0) {
            uint256 invB = KoalaBear.inv(b);
            assertLt(invB, P);
            assertEq(KoalaBear.mul(b, invB), 1);
            uint256 q = KoalaBear.div(a, b);
            assertEq(KoalaBear.mul(q, b), a);
        }
    }

    function test_KoalaBear_EdgeValuesAndNonCanonicalHazards() public {
        // Explicit edge values: 0, 1, P-1, P, uint32.max
        assertEq(KoalaBear.add(0, 0), 0);
        assertEq(KoalaBear.add(P - 1, 1), 0);
        assertEq(KoalaBear.add(P - 1, P - 1), P - 2);
        assertEq(KoalaBear.sub(0, 1), P - 1);
        assertEq(KoalaBear.sub(0, P - 1), 1);
        assertEq(KoalaBear.neg(0), 0);
        assertEq(KoalaBear.neg(1), P - 1);
        assertEq(KoalaBear.neg(P - 1), 1);
        assertEq(KoalaBear.pow(0, 0), 1);
        assertEq(KoalaBear.pow(P, 0), 1);
        assertEq(KoalaBear.pow(P, 1), 0);
        assertEq(KoalaBear.pow(P - 1, 2), 1);
        assertEq(KoalaBear.inv(1), 1);
        assertEq(KoalaBear.inv(P - 1), P - 1);
        assertEq(KoalaBear.inv(2), KoalaBear.INV_TWO);

        // Zero inverse & non-canonical zero inverse must revert
        vm.expectRevert(KoalaBear.ZeroInverse.selector);
        harness.kbInv(0);
        vm.expectRevert(KoalaBear.ZeroInverse.selector);
        harness.kbInv(P);

        // validate() must reject MODULUS and uint32.max
        vm.expectRevert(abi.encodeWithSelector(KoalaBear.FieldElementOutOfRange.selector, P));
        harness.kbValidate(P);
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBear.FieldElementOutOfRange.selector, type(uint32).max)
        );
        harness.kbValidate(type(uint32).max);

        // Audit S-07 PoC: unchecked add/sub/neg silently corrupt/underflow on non-canonical inputs
        assertEq(KoalaBear.add(P, P), P, "S-07: add(P, P) returns non-canonical P");
        assertEq(
            KoalaBear.sub(0, P + 1),
            type(uint256).max,
            "S-07: sub(0, P+1) silently underflows mod 2^256"
        );
        assertEq(
            KoalaBear.neg(P + 1),
            type(uint256).max,
            "S-07: neg(P+1) silently underflows mod 2^256"
        );
    }

    // =========================================================================
    // 2. KoalaBearExt6 Extension Field Fuzz & Edge Tests
    // =========================================================================

    function testFuzz_KoalaBearExt6_AllOps(
        uint256 rawA,
        uint256 rawB,
        uint32 rawScalar,
        uint8 rawExp
    ) public pure {
        uint256[6] memory ca = [
            (rawA & 0xffffffff) % P,
            ((rawA >> 32) & 0xffffffff) % P,
            ((rawA >> 64) & 0xffffffff) % P,
            ((rawA >> 96) & 0xffffffff) % P,
            ((rawA >> 128) & 0xffffffff) % P,
            ((rawA >> 160) & 0xffffffff) % P
        ];
        uint256[6] memory cb = [
            (rawB & 0xffffffff) % P,
            ((rawB >> 32) & 0xffffffff) % P,
            ((rawB >> 64) & 0xffffffff) % P,
            ((rawB >> 96) & 0xffffffff) % P,
            ((rawB >> 128) & 0xffffffff) % P,
            ((rawB >> 160) & 0xffffffff) % P
        ];
        uint256 scalar = uint256(rawScalar) % P;
        uint256 exp = uint256(rawExp) % 12;

        Ext6 pa = KoalaBearExt6.pack(ca);
        Ext6 pb = KoalaBearExt6.pack6(cb[0], cb[1], cb[2], cb[3], cb[4], cb[5]);
        assertEq(Ext6.unwrap(KoalaBearExt6.validate(pa)), Ext6.unwrap(pa));
        assertEq(Ext6.unwrap(KoalaBearExt6.validate(pb)), Ext6.unwrap(pb));

        // Pack / unpack roundtrip
        uint256[6] memory ua = KoalaBearExt6.unpack(pa);
        for (uint256 i = 0; i < 6; ++i) {
            assertEq(ua[i], ca[i]);
        }

        // add / sub / neg
        Ext6 sum = KoalaBearExt6.add(pa, pb);
        Ext6 diff = KoalaBearExt6.sub(pa, pb);
        KoalaBearExt6.validate(sum);
        KoalaBearExt6.validate(diff);
        assertEq(Ext6.unwrap(KoalaBearExt6.add(diff, pb)), Ext6.unwrap(pa));
        assertEq(Ext6.unwrap(KoalaBearExt6.sub(sum, pb)), Ext6.unwrap(pa));
        assertEq(
            Ext6.unwrap(KoalaBearExt6.add(pa, KoalaBearExt6.neg(pa))),
            Ext6.unwrap(KoalaBearExt6.ZERO)
        );

        // mul / square / mulBase
        Ext6 prod = KoalaBearExt6.mul(pa, pb);
        KoalaBearExt6.validate(prod);
        assertEq(Ext6.unwrap(prod), Ext6.unwrap(KoalaBearExt6.mul(pb, pa)));
        assertEq(
            Ext6.unwrap(KoalaBearExt6.square(pa)),
            Ext6.unwrap(KoalaBearExt6.mul(pa, pa))
        );
        assertEq(
            Ext6.unwrap(KoalaBearExt6.mulBase(pa, scalar)),
            Ext6.unwrap(KoalaBearExt6.mul(pa, KoalaBearExt6.fromBase(scalar)))
        );

        // Distributivity: (a + b) * a == a^2 + b*a
        assertEq(
            Ext6.unwrap(KoalaBearExt6.mul(sum, pa)),
            Ext6.unwrap(KoalaBearExt6.add(KoalaBearExt6.square(pa), KoalaBearExt6.mul(pb, pa)))
        );

        // pow matches repeated mul
        Ext6 refPow = KoalaBearExt6.ONE;
        for (uint256 i = 0; i < exp; ++i) {
            refPow = KoalaBearExt6.mul(refPow, pa);
        }
        assertEq(Ext6.unwrap(KoalaBearExt6.pow(pa, exp)), Ext6.unwrap(refPow));

        // inv / div
        if (Ext6.unwrap(pb) != 0) {
            Ext6 invB = KoalaBearExt6.inv(pb);
            KoalaBearExt6.validate(invB);
            assertEq(
                Ext6.unwrap(KoalaBearExt6.mul(pb, invB)),
                Ext6.unwrap(KoalaBearExt6.ONE)
            );
            assertEq(
                Ext6.unwrap(KoalaBearExt6.mul(KoalaBearExt6.div(pa, pb), pb)),
                Ext6.unwrap(pa)
            );
        }
    }

    function test_KoalaBearExt6_EdgesAndNonCanonicalHazards() public {
        // Edge canonical max element [P-1, P-1, P-1, P-1, P-1, P-1]
        Ext6 maxCanonical = KoalaBearExt6.pack6(P - 1, P - 1, P - 1, P - 1, P - 1, P - 1);
        assertEq(
            Ext6.unwrap(KoalaBearExt6.add(maxCanonical, KoalaBearExt6.ONE)),
            Ext6.unwrap(KoalaBearExt6.pack6(0, P - 1, P - 1, P - 1, P - 1, P - 1))
        );
        assertEq(
            Ext6.unwrap(KoalaBearExt6.mul(maxCanonical, KoalaBearExt6.inv(maxCanonical))),
            Ext6.unwrap(KoalaBearExt6.ONE)
        );
        assertEq(
            Ext6.unwrap(KoalaBearExt6.pow(KoalaBearExt6.ZERO, 0)),
            Ext6.unwrap(KoalaBearExt6.ONE)
        );

        // inv(0) -> ZeroExt6Inverse
        vm.expectRevert(KoalaBearExt6.ZeroExt6Inverse.selector);
        harness.ext6Inv(KoalaBearExt6.ZERO);

        // Non-canonical inputs rejected by pack6 / validate
        vm.expectRevert(abi.encodeWithSelector(KoalaBearExt6.BaseScalarOutOfRange.selector, P));
        harness.ext6Pack6(P, 0, 0, 0, 0, 0);
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBearExt6.BaseScalarOutOfRange.selector, type(uint32).max)
        );
        harness.ext6Pack6(0, 0, 0, 0, 0, type(uint32).max);

        uint256 dirtyHigh = Ext6.unwrap(KoalaBearExt6.ONE) | (uint256(1) << 192);
        vm.expectRevert(
            abi.encodeWithSelector(KoalaBearExt6.PackedExt6OutOfRange.selector, dirtyHigh)
        );
        harness.ext6Validate(Ext6.wrap(dirtyHigh));

        // inv(PACKED_MODULUS) cleanly reverts with ZeroExt6Inverse
        vm.expectRevert(KoalaBearExt6.ZeroExt6Inverse.selector);
        harness.ext6Inv(Ext6.wrap(KoalaBearExt6.PACKED_MODULUS));
    }

    // =========================================================================
    // 3. StarkVerifier Fuzzing (Malformed, Truncated, Oversized, Single-Byte Mutated)
    // =========================================================================

    function testFuzz_StarkVerifier_RandomMalformedCalldata(
        bytes calldata randomProof,
        bytes32 root,
        bytes32 nf,
        address recipient,
        address relayer,
        uint256 fee
    ) public view {
        IStarkVerifier.PublicInputs memory pub = IStarkVerifier.PublicInputs({
            root: root,
            nullifierHash: nf,
            recipient: recipient,
            relayer: relayer,
            fee: fee,
            chainId: block.chainid,
            poolAddress: address(this)
        });

        try realVerifier.verifyProof(randomProof, pub) returns (bool ok) {
            assertFalse(ok, "random calldata must NEVER verify true");
        } catch {
            // Expected clean revert
        }
    }

    function testFuzz_StarkVerifier_TruncatedAndOversizedProof(uint16 deltaSeed) public {
        uint256 expectedLen = realVerifier.EXPECTED_PROOF_LEN();
        uint256 delta = bound(uint256(deltaSeed), 1, 2048);

        // Truncated proof (fast mcopy from cached memory copy)
        uint256 truncLen = delta % expectedLen;
        bytes memory src = realProof;
        bytes memory truncated = new bytes(truncLen);
        assembly ("memory-safe") {
            mcopy(add(truncated, 0x20), add(src, 0x20), truncLen)
        }
        vm.expectRevert(
            abi.encodeWithSelector(StarkVerifier.InvalidProofLength.selector, expectedLen, truncLen)
        );
        realVerifier.verifyProof(truncated, realPub);

        // Oversized proof with trailing bytes
        bytes memory oversized = new bytes(expectedLen + delta);
        assembly ("memory-safe") {
            mcopy(add(oversized, 0x20), add(src, 0x20), expectedLen)
        }
        vm.expectRevert(
            abi.encodeWithSelector(
                StarkVerifier.InvalidProofLength.selector, expectedLen, expectedLen + delta
            )
        );
        realVerifier.verifyProof(oversized, realPub);
    }

    function testFuzz_StarkVerifier_SingleByteMutationAlwaysRejected(
        uint256 offsetSeed,
        uint8 xorMask
    ) public view {
        vm.assume(xorMask != 0);
        bytes memory mutated = realProof;
        uint256 offset = offsetSeed % mutated.length;
        mutated[offset] = bytes1(uint8(mutated[offset]) ^ xorMask);

        try realVerifier.verifyProof(mutated, realPub) returns (bool ok) {
            assertFalse(ok, "single-byte mutated proof must NEVER verify true");
        } catch {
            // Expected clean revert
        }
    }

    // =========================================================================
    // 4. Concrete Audit Finding PoCs (S-01, S-02, S-03, S-04, S-05, S-06)
    // =========================================================================

    function test_AuditFix_S01_CorrectErrorSelectorInAssembly() public view {
        // Expected ABI selector of FieldElementOutOfRange(uint256) is 0xaf036cfb
        bytes4 expectedSel = bytes4(keccak256("FieldElementOutOfRange(uint256)"));
        assertEq(expectedSel, bytes4(0xaf036cfb));
        assertEq(KeccakMerkleVerifier.FieldElementOutOfRange.selector, expectedSel);
        assertEq(StarkVerifier.FieldElementOutOfRange.selector, expectedSel);

        // 1. KeccakMerkleVerifier.hashLeafBase emits exact selector 0xaf036cfb
        uint256[] memory badLeaf = new uint256[](1);
        badLeaf[0] = P;
        (bool ok1, bytes memory err1) = address(harness).staticcall(
            abi.encodeWithSelector(harness.hashLeafBase.selector, badLeaf, 32)
        );
        assertFalse(ok1, "hashLeafBase must revert on non-canonical limb");
        assertEq(bytes4(err1), expectedSel, "S-01 FIXED: KeccakMerkleVerifier must emit 0xaf036cfb");

        // 2. StarkVerifier._hashCalldataLimbsLeaf emits exact selector 0xaf036cfb
        // Header len for v0.2 default L1-P2P profile (Ext6, W=27, QCols=6, R=7, finalLen=8):
        // 64 + (27*2 + 6)*24 + 6*32 + 8*24 + 4 = 64 + 1440 + 192 + 192 + 4 = 1892 bytes
        uint256 firstQueryTraceOffset = 1892;
        bytes memory badProof = realProof;
        badProof[firstQueryTraceOffset] = 0x7f;
        badProof[firstQueryTraceOffset + 1] = 0x00;
        badProof[firstQueryTraceOffset + 2] = 0x00;
        badProof[firstQueryTraceOffset + 3] = 0x01;

        (bool ok2, bytes memory err2) = address(realVerifier).staticcall(
            abi.encodeWithSelector(StarkVerifier.verifyProof.selector, badProof, realPub)
        );
        assertFalse(ok2, "StarkVerifier must revert on non-canonical trace limb");
        assertEq(bytes4(err2), expectedSel, "S-01 FIXED: StarkVerifier must emit 0xaf036cfb");
    }

    function test_AuditFix_S03_MismatchedDepthAndNoCodeVerifierRejected() public {
        // StarkVerifier enforces depth 20 -> deploying StarkPool with depth 16 MUST revert!
        vm.expectRevert(abi.encodeWithSelector(StarkPool.IncompatibleVerifierDepth.selector, 16, 20));
        new StarkPool(IStarkVerifier(address(realVerifier)), 0.1 ether, 16);

        // EOA / undeployed verifier MUST revert with VerifierHasNoCode!
        vm.expectRevert(StarkPool.VerifierHasNoCode.selector);
        new StarkPool(IStarkVerifier(address(0xdead)), 0.1 ether, 20);
    }

    function test_AuditFix_S04_ReturndataBombEliminated() public {
        AuditStubVerifier stub = new AuditStubVerifier();
        stub.setMerkleTreeLevels(8);
        StarkPool pool = new StarkPool(stub, 0.1 ether, 8);
        address depositor = makeAddr("depositor");
        vm.deal(depositor, 2 ether);

        vm.startPrank(depositor);
        pool.deposit{ value: 0.1 ether }(_commitment(1));
        pool.deposit{ value: 0.1 ether }(_commitment(2));
        vm.stopPrank();
        bytes32 root = pool.getLastRoot();

        // 1. Baseline EOA withdrawal gas
        address payable honestRecipient = payable(makeAddr("honestRecipient"));
        bytes32 nf1 = _nullifier(1);
        bytes memory p1 = stub.makeProof(
            IStarkVerifier.PublicInputs(root, nf1, honestRecipient, address(0), 0, block.chainid, address(pool))
        );
        uint256 g0 = gasleft();
        pool.withdraw(p1, root, nf1, honestRecipient, payable(address(0)), 0);
        uint256 baselineGas = g0 - gasleft();

        // 2. 200KB returndata-bomb recipient MUST NOT trigger extract_returndata() memory expansion in StarkPool!
        ReturndataBombReceiver bombRecipient = new ReturndataBombReceiver(200_000);
        bytes32 nf2 = _nullifier(2);
        bytes memory p2 = stub.makeProof(
            IStarkVerifier.PublicInputs(
                root, nf2, address(bombRecipient), address(0), 0, block.chainid, address(pool)
            )
        );
        uint256 g1 = gasleft();
        pool.withdraw(p2, root, nf2, payable(address(bombRecipient)), payable(address(0)), 0);
        uint256 bombGas = g1 - gasleft();

        emit log_named_uint("S-04 fixed baseline withdraw gas", baselineGas);
        emit log_named_uint("S-04 fixed 200KB bomb withdraw gas", bombGas);

        // Recipient is gas-bounded to RECIPIENT_TRANSFER_GAS_LIMIT (100k gas, OPUS-01) with ZERO returndata copy!
        assertLt(bombGas, baselineGas + 120_000, "S-04/OPUS-01 FIXED: StarkPool bounds recipient gas & never copies returndata");

        // Verify 500KB bomb OOGs cleanly inside the 100k recipient cap under a 350k outer gas cap,
        // settles without reverting, spends nullifier, and credits pendingWithdrawals[hugeBomb]!
        vm.prank(depositor);
        pool.deposit{ value: 0.1 ether }(_commitment(3));
        bytes32 root3 = pool.getLastRoot();
        ReturndataBombReceiver hugeBomb = new ReturndataBombReceiver(500_000);
        bytes32 nf3 = _nullifier(3);
        bytes memory p3 = stub.makeProof(
            IStarkVerifier.PublicInputs(
                root3, nf3, address(hugeBomb), address(0), 0, block.chainid, address(pool)
            )
        );
        (bool ok,) = address(pool).call{ gas: 350_000 }(
            abi.encodeWithSelector(
                StarkPool.withdraw.selector,
                p3,
                root3,
                nf3,
                payable(address(hugeBomb)),
                payable(address(0)),
                0
            )
        );
        assertTrue(ok, "S-04/OPUS-01 FIXED: 500KB bomb settles cleanly under 350k gas via bounded pull-payment");
        assertTrue(pool.isSpent(nf3));
        assertEq(pool.pendingWithdrawals(address(hugeBomb)), 0.1 ether);
    }

    function test_AuditFix_S05_DomainShiftInSubgroupAndZeroPowConfigRejected() public {
        // domainShift == 1 lies inside trace subgroup H -> MUST revert!
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 33, 20, 32, 1);

        // Zero PoW bits -> MUST revert!
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 40, 0, 32, 3);

        // Weak security floor (< 200 Johnson query*blowup + 2*powBits, OPUS-07) -> MUST revert!
        vm.expectRevert(StarkVerifier.InvalidConfig.selector);
        new StarkVerifier(10, 5, 7, 31, 20, 32, 3);
    }

    function test_AuditFix_S06_TranscriptObserveBytesCalldataOutOfBoundsReverts() public {
        bytes memory tiny = hex"aabb";
        vm.expectRevert(
            abi.encodeWithSelector(KeccakTranscript.CalldataOutOfBounds.selector, 100, 32, 2)
        );
        harness.observeBytesCalldataAndHash(tiny, 100, 32);

        vm.expectRevert(
            abi.encodeWithSelector(KeccakTranscript.CalldataOutOfBounds.selector, 1, 2, 2)
        );
        harness.observeBytesCalldataAndHash(tiny, 1, 2);
    }

    // =========================================================================
    // 5. StarkPool & IncrementalMerkleTree Stress Suite
    // =========================================================================

    function test_StarkPool_105SequentialDepositsRingBufferRolloverAndZeroRoot() public {
        AuditStubVerifier stub = new AuditStubVerifier();
        stub.setMerkleTreeLevels(8);
        StarkPool pool = new StarkPool(stub, 0.1 ether, 8);
        address depositor = makeAddr("stressDepositor");
        vm.deal(depositor, 20 ether);

        bytes32[] memory roots = new bytes32[](106);
        roots[0] = pool.getLastRoot();
        assertTrue(pool.isKnownRoot(roots[0]));
        assertFalse(pool.isKnownRoot(bytes32(0)), "zero root must NEVER be known");

        vm.startPrank(depositor);
        for (uint32 i = 1; i <= 105; ++i) {
            pool.deposit{ value: 0.1 ether }(_commitment(1000 + i));
            roots[i] = pool.getLastRoot();
            assertEq(pool.nextIndex(), i);
            assertFalse(pool.isKnownRoot(bytes32(0)), "zero root must NEVER be known after deposit");
            assertTrue(pool.isKnownRoot(roots[i]));

            if (i == 99) {
                // Buffer has 100 entries: roots[0..99] all valid
                for (uint32 k = 0; k <= 99; ++k) {
                    assertTrue(pool.isKnownRoot(roots[k]), "roots[0..99] must all be valid at deposit 99");
                }
            } else if (i == 100) {
                // Deposit 100 overwrites slot 0 -> roots[0] MUST expire, roots[1..100] remain valid
                assertFalse(pool.isKnownRoot(roots[0]), "root #0 must expire at deposit 100");
                for (uint32 k = 1; k <= 100; ++k) {
                    assertTrue(pool.isKnownRoot(roots[k]), "roots[1..100] must remain valid at deposit 100");
                }
            }
        }
        vm.stopPrank();

        // After 105 deposits: roots[0..5] expired, roots[6..105] valid
        for (uint32 k = 0; k <= 5; ++k) {
            assertFalse(pool.isKnownRoot(roots[k]), "expired root must be rejected");
        }
        for (uint32 k = 6; k <= 105; ++k) {
            assertTrue(pool.isKnownRoot(roots[k]), "recent 100 roots must remain valid");
        }

        // Withdrawal against expired roots[0] and roots[5] MUST revert
        address payable bob = payable(makeAddr("bob"));
        bytes32 nfExpired = _nullifier(500);
        bytes memory pExpired = stub.makeProof(
            IStarkVerifier.PublicInputs(roots[5], nfExpired, bob, address(0), 0, block.chainid, address(pool))
        );
        vm.expectRevert(abi.encodeWithSelector(StarkPool.UnknownMerkleRoot.selector, roots[5]));
        pool.withdraw(pExpired, roots[5], nfExpired, bob, payable(address(0)), 0);

        // Withdrawal against oldest retained root roots[6] and latest roots[105] MUST succeed
        bytes32 nfOldest = _nullifier(501);
        bytes memory pOldest = stub.makeProof(
            IStarkVerifier.PublicInputs(roots[6], nfOldest, bob, address(0), 0, block.chainid, address(pool))
        );
        pool.withdraw(pOldest, roots[6], nfOldest, bob, payable(address(0)), 0);
        assertTrue(pool.isSpent(nfOldest));

        bytes32 nfLatest = _nullifier(502);
        bytes memory pLatest = stub.makeProof(
            IStarkVerifier.PublicInputs(roots[105], nfLatest, bob, address(0), 0, block.chainid, address(pool))
        );
        pool.withdraw(pLatest, roots[105], nfLatest, bob, payable(address(0)), 0);
        assertTrue(pool.isSpent(nfLatest));
        assertEq(bob.balance, 0.2 ether);
    }

    function test_StarkPool_TreeFullBoundaryDepth2AndDepth20() public {
        AuditStubVerifier stub = new AuditStubVerifier();
        address depositor = makeAddr("treeFiller");
        vm.deal(depositor, 10 ether);

        // 1. Depth-2 tree (capacity = 4 leaves)
        stub.setMerkleTreeLevels(2);
        StarkPool pool2 = new StarkPool(stub, 0.1 ether, 2);
        vm.startPrank(depositor);
        for (uint32 i = 0; i < 4; ++i) {
            pool2.deposit{ value: 0.1 ether }(_commitment(2000 + i));
        }
        assertEq(pool2.nextIndex(), 4);
        vm.expectRevert(IncrementalMerkleTree.MerkleTreeFull.selector);
        pool2.deposit{ value: 0.1 ether }(_commitment(2004));
        vm.stopPrank();

        // 2. Depth-20 tree boundary (2^20 = 1,048,576) via storage slot 131 (100 roots + 31 filledSubtrees -> currentRootIndex|nextIndex)
        stub.setMerkleTreeLevels(20);
        StarkPool pool20 = new StarkPool(stub, 0.1 ether, 20);
        uint32 lastIndex = uint32((uint256(1) << 20) - 1);
        // Slot 131 layout: bits [0..31] = currentRootIndex (0), bits [32..63] = nextIndex (lastIndex)
        vm.store(address(pool20), bytes32(uint256(131)), bytes32(uint256(lastIndex) << 32));
        assertEq(pool20.nextIndex(), lastIndex);

        // Final valid deposit at index 1,048,575 succeeds
        vm.prank(depositor);
        pool20.deposit{ value: 0.1 ether }(_commitment(3000));
        assertEq(pool20.nextIndex(), uint32(1 << 20));

        // 1,048,577th deposit MUST revert MerkleTreeFull
        vm.prank(depositor);
        vm.expectRevert(IncrementalMerkleTree.MerkleTreeFull.selector);
        pool20.deposit{ value: 0.1 ether }(_commitment(3001));
    }

    function test_StarkPool_ReentrancyRecipientAndRelayerBlocked() public {
        AuditStubVerifier stub = new AuditStubVerifier();
        stub.setMerkleTreeLevels(8);
        StarkPool pool = new StarkPool(stub, 0.1 ether, 8);
        address depositor = makeAddr("dep");
        vm.deal(depositor, 2 ether);

        vm.startPrank(depositor);
        pool.deposit{ value: 0.1 ether }(_commitment(10));
        pool.deposit{ value: 0.1 ether }(_commitment(11));
        pool.deposit{ value: 0.1 ether }(_commitment(12));
        vm.stopPrank();
        bytes32 root = pool.getLastRoot();

        // 1. Malicious recipient reentering withdraw()
        AuditReentrantReceiver evilRec = new AuditReentrantReceiver(pool);
        bytes32 nf1 = _nullifier(10);
        bytes32 nf2 = _nullifier(11);
        bytes memory p1 = stub.makeProof(
            IStarkVerifier.PublicInputs(root, nf1, address(evilRec), address(0), 0, block.chainid, address(pool))
        );
        bytes memory p2 = stub.makeProof(
            IStarkVerifier.PublicInputs(root, nf2, address(evilRec), address(0), 0, block.chainid, address(pool))
        );
        evilRec.armWithdraw(p2, root, nf2, payable(address(evilRec)), payable(address(0)), 0);
        pool.withdraw(p1, root, nf1, payable(address(evilRec)), payable(address(0)), 0);
        assertTrue(evilRec.entered());
        assertEq(evilRec.caughtSelector(), StarkPool.ReentrancyDetected.selector);
        assertTrue(pool.isSpent(nf1));
        assertFalse(pool.isSpent(nf2));

        // 2. Malicious relayer reentering deposit()
        AuditReentrantReceiver evilRel = new AuditReentrantReceiver(pool);
        vm.deal(address(evilRel), 1 ether);
        evilRel.armDeposit();
        address payable bob = payable(makeAddr("bobRec"));
        bytes32 nf3 = _nullifier(12);
        uint256 fee = 0.02 ether;
        bytes memory p3 = stub.makeProof(
            IStarkVerifier.PublicInputs(root, nf3, bob, address(evilRel), fee, block.chainid, address(pool))
        );
        pool.withdraw(p3, root, nf3, bob, payable(address(evilRel)), fee);
        assertTrue(evilRel.entered());
        assertEq(evilRel.caughtSelector(), StarkPool.ReentrancyDetected.selector);
        assertEq(bob.balance, 0.08 ether);
        assertEq(address(evilRel).balance, 1 ether + fee);
    }

    function test_StarkPool_ForceSendEthDoesNotBreakAccounting() public {
        AuditStubVerifier stub = new AuditStubVerifier();
        stub.setMerkleTreeLevels(8);
        StarkPool pool = new StarkPool(stub, 0.1 ether, 8);
        address depositor = makeAddr("dep");
        vm.deal(depositor, 10 ether);

        vm.startPrank(depositor);
        pool.deposit{ value: 0.1 ether }(_commitment(40));
        pool.deposit{ value: 0.1 ether }(_commitment(41));
        vm.stopPrank();

        // Direct ETH transfer via receive() MUST revert
        vm.prank(depositor);
        (bool ok, bytes memory err) = address(pool).call{ value: 0.5 ether }("");
        assertFalse(ok);
        assertEq(bytes4(err), StarkPool.DirectEthNotAccepted.selector);

        // Force-send 5 ETH via SELFDESTRUCT
        new EthForceSender{ value: 5 ether }(payable(address(pool)));
        assertEq(address(pool).balance, 5.2 ether);

        // Both deposits still withdraw cleanly without accounting breakage
        bytes32 root = pool.getLastRoot();
        address payable bob = payable(makeAddr("bob"));
        for (uint32 i = 40; i <= 41; ++i) {
            bytes32 nf = _nullifier(i);
            bytes memory p = stub.makeProof(
                IStarkVerifier.PublicInputs(root, nf, bob, address(0), 0, block.chainid, address(pool))
            );
            pool.withdraw(p, root, nf, bob, payable(address(0)), 0);
        }
        assertEq(bob.balance, 0.2 ether);
        assertEq(address(pool).balance, 5 ether);
    }

    function testFuzz_StarkPool_FeeAndCanonicalCommitmentBoundaries(
        uint256 fee,
        uint8 badLane,
        uint32 badVal
    ) public {
        AuditStubVerifier stub = new AuditStubVerifier();
        stub.setMerkleTreeLevels(4);
        uint256 denom = 0.1 ether;
        StarkPool pool = new StarkPool(stub, denom, 4);
        address depositor = makeAddr("feeDep");
        vm.deal(depositor, 2 ether);

        // 1. Non-canonical commitment in ANY of the 8 uint32 lanes MUST revert
        uint256 lane = uint256(badLane) % 8;
        uint256 badLimb = bound(uint256(badVal), P, type(uint32).max);
        bytes32 badComm = bytes32(badLimb << (224 - lane * 32));
        vm.prank(depositor);
        vm.expectRevert(abi.encodeWithSelector(StarkPool.NonCanonicalCommitment.selector, badComm));
        pool.deposit{ value: denom }(badComm);

        // 2. Deposit canonical commitment & verify duplicate from DIFFERENT user reverts
        bytes32 goodComm = _commitment(500);
        vm.prank(depositor);
        pool.deposit{ value: denom }(goodComm);

        address secondUser = makeAddr("secondUser");
        vm.deal(secondUser, 1 ether);
        vm.prank(secondUser);
        vm.expectRevert(
            abi.encodeWithSelector(StarkPool.CommitmentAlreadySubmitted.selector, goodComm)
        );
        pool.deposit{ value: denom }(goodComm);

        // 3. Fee edge cases
        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(500);
        address payable rec = payable(makeAddr("rec"));
        address payable rel = payable(makeAddr("rel"));

        if (fee > denom) {
            bytes memory p = stub.makeProof(
                IStarkVerifier.PublicInputs(root, nf, rec, rel, fee, block.chainid, address(pool))
            );
            vm.expectRevert(abi.encodeWithSelector(StarkPool.FeeExceedsDenomination.selector, fee, denom));
            pool.withdraw(p, root, nf, rec, rel, fee);
        } else if (fee > 0) {
            // fee > 0 with relayer == address(0) MUST revert
            bytes memory pZeroRel = stub.makeProof(
                IStarkVerifier.PublicInputs(root, nf, rec, address(0), fee, block.chainid, address(pool))
            );
            vm.expectRevert(StarkPool.ZeroRelayerWithNonZeroFee.selector);
            pool.withdraw(pZeroRel, root, nf, rec, payable(address(0)), fee);

            // fee > 0 with valid relayer succeeds and splits exactly
            bytes memory pValid = stub.makeProof(
                IStarkVerifier.PublicInputs(root, nf, rec, rel, fee, block.chainid, address(pool))
            );
            pool.withdraw(pValid, root, nf, rec, rel, fee);
            assertEq(rec.balance, denom - fee);
            assertEq(rel.balance, fee);
        } else {
            // fee == 0 with relayer == address(0) succeeds
            bytes memory pZeroFee = stub.makeProof(
                IStarkVerifier.PublicInputs(root, nf, rec, address(0), 0, block.chainid, address(pool))
            );
            pool.withdraw(pZeroFee, root, nf, rec, payable(address(0)), 0);
            assertEq(rec.balance, denom);
        }
    }

    function test_StarkPool_MaxFeeSkipsRevertingRecipientTransfer() public {
        AuditStubVerifier stub = new AuditStubVerifier();
        stub.setMerkleTreeLevels(4);
        StarkPool pool = new StarkPool(stub, 0.1 ether, 4);
        address depositor = makeAddr("dep");
        vm.deal(depositor, 1 ether);
        vm.prank(depositor);
        pool.deposit{ value: 0.1 ether }(_commitment(600));

        // When fee == DENOMINATION, recipientAmount == 0 so recipient is never called
        AlwaysRevertReceiver revertingRec = new AlwaysRevertReceiver();
        address payable rel = payable(makeAddr("rel"));
        bytes32 root = pool.getLastRoot();
        bytes32 nf = _nullifier(600);
        bytes memory p = stub.makeProof(
            IStarkVerifier.PublicInputs(
                root, nf, address(revertingRec), rel, 0.1 ether, block.chainid, address(pool)
            )
        );
        pool.withdraw(p, root, nf, payable(address(revertingRec)), rel, 0.1 ether);
        assertEq(rel.balance, 0.1 ether);
        assertTrue(pool.isSpent(nf));
    }

    function test_Poseidon2Plonky3ParityAndEip170Sizes() public view {
        // Official Plonky3 test_default_koalabear_poseidon2_width_16 vector
        uint32[16] memory inp = [
            uint32(894848333),
            1437655012,
            1200606629,
            1690012884,
            71131202,
            1749206695,
            1717947831,
            120589055,
            19776022,
            42382981,
            1831865506,
            724844064,
            171220207,
            1299207443,
            227047920,
            1783754913
        ];
        uint32[16] memory exp = [
            uint32(1934285469),
            604889435,
            133449501,
            1026180808,
            1830659359,
            176667110,
            1391183747,
            351743874,
            1238264085,
            1292768839,
            2023573270,
            1201586780,
            1360691759,
            1230682461,
            748270449,
            651545025
        ];
        uint32[16] memory got = Poseidon2KoalaBear16.permute(inp);
        for (uint256 i = 0; i < 16; ++i) {
            assertEq(got[i], exp[i], "Plonky3 Poseidon2 width-16 KAT mismatch");
        }

        // EIP-170 runtime bytecode size check (< 24,576 bytes)
        assertLt(address(realVerifier).code.length, 24_576, "StarkVerifier exceeds EIP-170");
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    function _commitment(uint32 seed) internal pure returns (bytes32) {
        uint32[8] memory d = [
            seed % uint32(P),
            (seed + 17) % uint32(P),
            (seed + 34) % uint32(P),
            (seed + 51) % uint32(P),
            (seed + 68) % uint32(P),
            (seed + 85) % uint32(P),
            (seed + 102) % uint32(P),
            (seed + 119) % uint32(P)
        ];
        return Poseidon2KoalaBear16.packDigest(d);
    }

    function _nullifier(uint32 seed) internal pure returns (bytes32) {
        uint32[8] memory d = [
            (seed + 5000) % uint32(P),
            (seed + 5001) % uint32(P),
            (seed + 5002) % uint32(P),
            (seed + 5003) % uint32(P),
            (seed + 5004) % uint32(P),
            (seed + 5005) % uint32(P),
            (seed + 5006) % uint32(P),
            (seed + 5007) % uint32(P)
        ];
        return Poseidon2KoalaBear16.packDigest(d);
    }
}
