// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { Script, console2 } from "forge-std/Script.sol";
import { IStarkVerifier } from "../src/interfaces/IStarkVerifier.sol";
import { IncrementalMerkleTree } from "../src/pool/IncrementalMerkleTree.sol";
import { StarkPool } from "../src/pool/StarkPool.sol";
import { KoalaBear } from "../src/verifier/KoalaBear.sol";
import { StarkVerifier } from "../src/verifier/StarkVerifier.sol";

/// @title Deploy
/// @notice Foundry deployment script for StarkVerifier and immutable StarkPool instances.
/// @dev Zero admin keys, zero owner roles, zero proxies. Every deployed contract is
///      fully immutable from its constructor onward.
///
///      Usage (local Anvil):
///        anvil
///        PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
///        forge script script/Deploy.s.sol:Deploy \
///          --rpc-url http://127.0.0.1:8545 \
///          --broadcast
///
///      Usage (Ethereum Sepolia — unaudited prototype testing ONLY):
///        PRIVATE_KEY=<sepolia-deployer-key> \
///        POOL_DENOMINATION=100000000000000000 \
///        forge script script/Deploy.s.sol:Deploy \
///          --rpc-url "$SEPOLIA_RPC_URL" \
///          --broadcast \
///          --verify \
///          --etherscan-api-key "$ETHERSCAN_API_KEY"
///
///      Optional environment overrides:
///        EXPECTED_CHAIN_ID       Optional expected block.chainid guard (default: 0 = disabled)
///        POOL_DENOMINATION       Fixed ETH pool denomination in wei (default: 1 ether)
///        MERKLE_TREE_LEVELS      Poseidon2 Merkle tree depth, 1..31 (default: 20)
///        EXISTING_VERIFIER       Reuse an already-deployed IStarkVerifier address (default: deploy new)
///        VERIFIER_LOG_TRACE_LEN  log2(trace height), >= 2 (default: 10 => 1024 rows)
///        VERIFIER_LOG_BLOWUP     log2(LDE blowup factor) (default: 5 => rate 1/32)
///        VERIFIER_FRI_ROUNDS     Number of FRI folding rounds (default: 7)
///        VERIFIER_FRI_QUERIES    Number of FRI query openings (default: 33)
///        VERIFIER_FRI_POW_BITS   PoW grinding bits before FRI queries (default: 20)
///        VERIFIER_DIGEST_BYTES   Keccak Merkle digest width in bytes, 1..32 (default: 32)
///        VERIFIER_DOMAIN_SHIFT   KoalaBear LDE coset shift (default: 3)
contract Deploy is Script {
    uint256 public constant DEFAULT_DENOMINATION = 1 ether;
    uint256 public constant DEFAULT_MERKLE_LEVELS = 20;

    // Default ZeroCurve v0.2 Mainnet/L1-P2P hardened StarkVerifier parameters over F_{p^6} (X^6 - X^3 + 1):
    // 2^10 = 1024 rows, blowup 32x (rate 1/32), 7 FRI rounds (finalPoly len=8), 33 queries + 20-bit PoW grinding,
    // 32-byte Keccak digests => 124,124 B proof (~124,524 B EIP-1559 RLP tx, strictly under Ethereum L1's
    // 131,072 B / 128 KiB DevP2P cap) with 101.87-bit strict proven BCIKS20 / 102.50-bit Johnson / 173.55-bit conj.
    uint256 public constant DEFAULT_LOG_TRACE_LEN = 10;
    uint256 public constant DEFAULT_LOG_BLOWUP = 5;
    uint256 public constant DEFAULT_FRI_ROUNDS = 7;
    uint256 public constant DEFAULT_FRI_QUERIES = 33;
    uint256 public constant DEFAULT_FRI_POW_BITS = 20;
    uint256 public constant DEFAULT_DIGEST_BYTES = 32;
    uint256 public constant DEFAULT_DOMAIN_SHIFT = KoalaBear.W;

    struct DeployConfig {
        uint256 denomination;
        uint32 merkleTreeLevels;
        address existingVerifier;
        uint256 logTraceLen;
        uint256 logBlowup;
        uint256 friNumRounds;
        uint256 friNumQueries;
        uint256 friPowBits;
        uint256 effectiveDigestBytes;
        uint256 domainShift;
    }

    error InvalidMerkleTreeLevels(uint256 levels);

    /// @notice Deploy an immutable StarkVerifier (unless EXISTING_VERIFIER is set) and StarkPool.
    function run() external returns (StarkVerifier verifier, StarkPool pool) {
        uint256 expectedChainId = vm.envOr("EXPECTED_CHAIN_ID", uint256(0));
        if (expectedChainId != 0) require(block.chainid == expectedChainId, "Chain ID mismatch");

        DeployConfig memory cfg = loadConfig();
        uint256 deployerKey = vm.envOr("PRIVATE_KEY", uint256(0));

        if (deployerKey != 0) {
            vm.startBroadcast(deployerKey);
        } else {
            vm.startBroadcast();
        }

        IStarkVerifier verifierInterface;
        if (cfg.existingVerifier != address(0)) {
            verifierInterface = IStarkVerifier(cfg.existingVerifier);
            verifier = StarkVerifier(cfg.existingVerifier);
        } else {
            verifier = new StarkVerifier(
                cfg.logTraceLen,
                cfg.logBlowup,
                cfg.friNumRounds,
                cfg.friNumQueries,
                cfg.friPowBits,
                cfg.effectiveDigestBytes,
                cfg.domainShift
            );
            verifierInterface = IStarkVerifier(address(verifier));
        }

        pool = new StarkPool(verifierInterface, cfg.denomination, cfg.merkleTreeLevels);

        vm.stopBroadcast();

        _logDeployment(cfg, address(verifier), address(pool));
    }

    /// @notice Deploy one shared immutable StarkVerifier and a standard multi-denomination suite
    ///         (0.1 ETH, 1 ETH, 10 ETH) with zero admin keys.
    /// @dev Invoke with `--sig "deployStandardSuite()"`.
    function deployStandardSuite()
        external
        returns (StarkVerifier verifier, StarkPool pool01, StarkPool pool1, StarkPool pool10)
    {
        uint256 expectedChainId = vm.envOr("EXPECTED_CHAIN_ID", uint256(0));
        if (expectedChainId != 0) require(block.chainid == expectedChainId, "Chain ID mismatch");

        DeployConfig memory cfg = loadConfig();
        uint256 deployerKey = vm.envOr("PRIVATE_KEY", uint256(0));

        if (deployerKey != 0) {
            vm.startBroadcast(deployerKey);
        } else {
            vm.startBroadcast();
        }

        IStarkVerifier verifierInterface;
        if (cfg.existingVerifier != address(0)) {
            verifierInterface = IStarkVerifier(cfg.existingVerifier);
            verifier = StarkVerifier(cfg.existingVerifier);
        } else {
            verifier = new StarkVerifier(
                cfg.logTraceLen,
                cfg.logBlowup,
                cfg.friNumRounds,
                cfg.friNumQueries,
                cfg.friPowBits,
                cfg.effectiveDigestBytes,
                cfg.domainShift
            );
            verifierInterface = IStarkVerifier(address(verifier));
        }

        pool01 = new StarkPool(verifierInterface, 0.1 ether, cfg.merkleTreeLevels);
        pool1 = new StarkPool(verifierInterface, 1 ether, cfg.merkleTreeLevels);
        pool10 = new StarkPool(verifierInterface, 10 ether, cfg.merkleTreeLevels);

        vm.stopBroadcast();

        console2.log("=== StarkPool Standard Suite Deployed (Immutable / Zero Admin Keys) ===");
        console2.log("Chain ID:        ", block.chainid);
        console2.log("StarkVerifier:   ", address(verifier));
        console2.log("StarkPool 0.1ETH:", address(pool01));
        console2.log("StarkPool 1 ETH: ", address(pool1));
        console2.log("StarkPool 10 ETH:", address(pool10));
        console2.log("Merkle Levels:   ", uint256(cfg.merkleTreeLevels));
    }

    /// @notice Deploy one shared immutable StarkVerifier (5/7/33/20 v0.2 Ext6 L1-P2P profile) and the full
    ///         5-denomination ZeroCurve suite (0.01 ETH, 0.1 ETH, 1 ETH, 10 ETH, 100 ETH) with zero admin keys.
    /// @dev Invoke with `--sig "deploySepoliaSuite()"`.
    function deploySepoliaSuite()
        external
        returns (
            StarkVerifier verifier,
            StarkPool pool001,
            StarkPool pool01,
            StarkPool pool1,
            StarkPool pool10,
            StarkPool pool100
        )
    {
        uint256 expectedChainId = vm.envOr("EXPECTED_CHAIN_ID", uint256(0));
        if (expectedChainId != 0) require(block.chainid == expectedChainId, "Chain ID mismatch");

        DeployConfig memory cfg = loadConfig();
        uint256 deployerKey = vm.envOr("PRIVATE_KEY", uint256(0));

        if (deployerKey != 0) {
            vm.startBroadcast(deployerKey);
        } else {
            vm.startBroadcast();
        }

        IStarkVerifier verifierInterface;
        if (cfg.existingVerifier != address(0)) {
            verifierInterface = IStarkVerifier(cfg.existingVerifier);
            verifier = StarkVerifier(cfg.existingVerifier);
        } else {
            verifier = new StarkVerifier(
                cfg.logTraceLen,
                cfg.logBlowup,
                cfg.friNumRounds,
                cfg.friNumQueries,
                cfg.friPowBits,
                cfg.effectiveDigestBytes,
                cfg.domainShift
            );
            verifierInterface = IStarkVerifier(address(verifier));
        }

        pool001 = new StarkPool(verifierInterface, 0.01 ether, cfg.merkleTreeLevels);
        pool01 = new StarkPool(verifierInterface, 0.1 ether, cfg.merkleTreeLevels);
        pool1 = new StarkPool(verifierInterface, 1 ether, cfg.merkleTreeLevels);
        pool10 = new StarkPool(verifierInterface, 10 ether, cfg.merkleTreeLevels);
        pool100 = new StarkPool(verifierInterface, 100 ether, cfg.merkleTreeLevels);

        vm.stopBroadcast();

        console2.log("=== ZeroCurve v0.2 Sepolia/Mainnet Suite Deployed (Immutable / Zero Admin Keys) ===");
        console2.log("Chain ID:         ", block.chainid);
        console2.log("Block Number:     ", block.number);
        console2.log("StarkVerifier:    ", address(verifier));
        console2.log("StarkPool 0.01ETH:", address(pool001));
        console2.log("StarkPool 0.1 ETH:", address(pool01));
        console2.log("StarkPool 1 ETH:  ", address(pool1));
        console2.log("StarkPool 10 ETH: ", address(pool10));
        console2.log("StarkPool 100 ETH:", address(pool100));
        console2.log("Merkle Levels:    ", uint256(cfg.merkleTreeLevels));
        console2.log("Initial Root:     ", vm.toString(IncrementalMerkleTree(address(pool001)).getLastRoot()));
    }

    /// @notice Read deployment parameters from environment variables with safe defaults.
    function loadConfig() public view returns (DeployConfig memory cfg) {
        uint256 levelsRaw = vm.envOr("MERKLE_TREE_LEVELS", DEFAULT_MERKLE_LEVELS);
        // Audit S-03 / C-08: StarkVerifier hardcodes a depth-20 Poseidon2Air circuit; forbid mismatched depths
        if (levelsRaw != DEFAULT_MERKLE_LEVELS) {
            revert InvalidMerkleTreeLevels(levelsRaw);
        }

        // casting to 'uint32' is safe because levelsRaw is validated in [1, 31] above
        // forge-lint: disable-next-line(unsafe-typecast)
        uint32 merkleLevels = uint32(levelsRaw);

        cfg = DeployConfig({
            denomination: vm.envOr("POOL_DENOMINATION", DEFAULT_DENOMINATION),
            merkleTreeLevels: merkleLevels,
            existingVerifier: vm.envOr("EXISTING_VERIFIER", address(0)),
            logTraceLen: vm.envOr("VERIFIER_LOG_TRACE_LEN", DEFAULT_LOG_TRACE_LEN),
            logBlowup: vm.envOr("VERIFIER_LOG_BLOWUP", DEFAULT_LOG_BLOWUP),
            friNumRounds: vm.envOr("VERIFIER_FRI_ROUNDS", DEFAULT_FRI_ROUNDS),
            friNumQueries: vm.envOr("VERIFIER_FRI_QUERIES", DEFAULT_FRI_QUERIES),
            friPowBits: vm.envOr("VERIFIER_FRI_POW_BITS", DEFAULT_FRI_POW_BITS),
            effectiveDigestBytes: vm.envOr("VERIFIER_DIGEST_BYTES", DEFAULT_DIGEST_BYTES),
            domainShift: vm.envOr("VERIFIER_DOMAIN_SHIFT", DEFAULT_DOMAIN_SHIFT)
        });
    }

    function _logDeployment(DeployConfig memory cfg, address verifierAddr, address poolAddr) private view {
        console2.log("=== StarkPool Deployment Complete (Immutable / Zero Admin Keys) ===");
        console2.log("Chain ID:        ", block.chainid);
        console2.log("StarkVerifier:   ", verifierAddr);
        console2.log("StarkPool:       ", poolAddr);
        console2.log("Denomination wei:", cfg.denomination);
        console2.log("Merkle Levels:   ", uint256(cfg.merkleTreeLevels));
        console2.log("Initial Root:    ", vm.toString(IncrementalMerkleTree(poolAddr).getLastRoot()));
        console2.log("logTraceLen:     ", cfg.logTraceLen);
        console2.log("logBlowup:       ", cfg.logBlowup);
        console2.log("friNumRounds:    ", cfg.friNumRounds);
        console2.log("friNumQueries:   ", cfg.friNumQueries);
        console2.log("friPowBits:      ", cfg.friPowBits);
        console2.log("digestBytes:     ", cfg.effectiveDigestBytes);
        console2.log("domainShift:     ", cfg.domainShift);
    }
}
