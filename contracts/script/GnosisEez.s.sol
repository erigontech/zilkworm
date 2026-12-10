// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {
    ExecutionEntry,
    L2ToL1Call,
    GnosisEezBatch,
    GnosisEezProofSystem,
    IEezRollupManager
} from "../src/eez/GnosisEezProofSystem.sol";

struct ExpectedRootPerRollup {
    uint64 rollupId;
    bytes32 root;
}

struct StaticExecutionEntry {
    ExpectedRootPerRollup[] expectedRoots;
    bytes32 proxyEntryHash;
    L2ToL1Call[] l2ToL1Calls;
    bytes32 rollingHash;
    uint64 destinationRollupId;
    bool success;
    bytes returnData;
}

struct RollupIdWithProofSystems {
    uint64 rollupId;
    uint64[] proofSystemIndexes;
}

struct ProofSystemBatchPerVerificationEntries {
    ExpectedRootPerRollup[] expectedRootPerRollup;
    ExecutionEntry[] entries;
    StaticExecutionEntry[] staticEntries;
    uint256 immediateEntryCount;
    uint256 immediateStaticEntryCount;
    address[] proofSystems;
    RollupIdWithProofSystems[] rollupIdsWithProofSystems;
    uint256[] blobIndices;
    bytes callData;
    bytes[] proofs;
    uint64 blockNumber;
    bool bindMsgSenderInPublicInput;
}

interface IEezRegistry {
    function postAndVerifyBatch(ProofSystemBatchPerVerificationEntries calldata batch) external;
    function rollups(uint64 rollupId) external view returns (address rollupContract, bytes32 root, uint256 etherBalance);
}

interface IEezRollupOwner {
    function addProofSystem(address proofSystem, bytes32 vkey) external;
    function setRoot(bytes32 newRoot) external;
}

/// @notice Gnosis rollup in EEZ, signed by PRIVATE_KEY from the env (forge_launch.sh).
contract GnosisEez is Script {
    /// Deploys both proof systems over the Multi's leg verifiers and keys and adds them to the manager.
    function legs(address manager) external {
        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        GnosisEezProofSystem z = new GnosisEezProofSystem(
            IZkProgramVerifier(vm.envAddress("ZISK_VERIFIER_ADAPTER")),
            vm.envBytes32("ZISK_VK"),
            vm.envBytes32("ZISK_ROOTC"),
            vm.envBytes32("ZISK_RECURSER_VK"),
            IEezRollupManager(manager),
            vm.addr(vm.envUint("PRIVATE_KEY"))
        );
        GnosisEezProofSystem a = new GnosisEezProofSystem(
            IZkProgramVerifier(vm.envAddress("AIRBENDER_VERIFIER_ADAPTER")),
            vm.envBytes32("AIRBENDER_VK"),
            vm.envBytes32("AIRBENDER_ROOTC"),
            bytes32(0),
            IEezRollupManager(manager),
            vm.addr(vm.envUint("PRIVATE_KEY"))
        );
        require(z.verifier().proofSystem() != a.verifier().proofSystem(), "same proof system twice");
        IEezRollupOwner(manager).addProofSystem(address(z), z.programVK());
        IEezRollupOwner(manager).addProofSystem(address(a), a.programVK());
        vm.stopBroadcast();
        console.log("ZISK_PS=%s", address(z));
        console.log("AIRBENDER_PS=%s", address(a));
    }

    /// Owner root reset, used when the next range does not start at the current root (anchor not proved).
    function anchor(address manager, bytes32 root) external {
        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        IEezRollupOwner(manager).setRoot(root);
        vm.stopBroadcast();
    }

    /// Block number, hash and state root at `off` in a GNV1 frame (the proof systems check the rest).
    function triple(bytes memory pv, uint256 off) internal pure returns (bytes32) {
        uint64 n;
        for (uint256 i; i < 8; ++i) n |= uint64(uint8(pv[off + i])) << uint64(8 * i);
        bytes32 h;
        bytes32 s;
        assembly {
            h := mload(add(add(pv, 40), off))
            s := mload(add(add(pv, 72), off))
        }
        return GnosisEezBatch.root(n, h, s);
    }

    /// Posts calldata/gnosis_eez_batch.json: {publicValues, zisk, ziskAggregate, airbender, airbenderAggregate}.
    function post(GnosisEezProofSystem z, GnosisEezProofSystem a) external {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/calldata/gnosis_eez_batch.json"));
        bytes memory pv = vm.parseJsonBytes(j, ".publicValues");
        ProofSystemBatchPerVerificationEntries memory b = build(
            z,
            a,
            pv,
            bytes.concat(pv, vm.parseJsonBool(j, ".ziskAggregate") ? bytes1(0x01) : bytes1(0x00), vm.parseJsonBytes(j, ".zisk")),
            bytes.concat(
                pv, vm.parseJsonBool(j, ".airbenderAggregate") ? bytes1(0x01) : bytes1(0x00), vm.parseJsonBytes(j, ".airbender")
            )
        );
        IEezRegistry registry = IEezRegistry(z.manager().EEZContract());
        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        registry.postAndVerifyBatch(b);
        vm.stopBroadcast();
        console.log("ROOT_AFTER=%s", vm.toString(b.entries[0].rollupUpdates[0].newRoot));
    }

    function build(GnosisEezProofSystem z, GnosisEezProofSystem a, bytes memory pv, bytes memory zp, bytes memory ap)
        public
        view
        returns (ProofSystemBatchPerVerificationEntries memory b)
    {
        require(z.manager() == a.manager() && z.poster() == a.poster(), "proof systems differ");
        require(pv.length == 256, "frame length");
        uint64 rid = z.manager().rollupId();
        b.entries = new ExecutionEntry[](1);
        b.entries[0] = GnosisEezBatch.entry(rid, triple(pv, 12), triple(pv, 84));
        b.immediateEntryCount = 1;
        bool zFirst = address(z) < address(a);
        b.proofSystems = new address[](2);
        b.proofs = new bytes[](2);
        (b.proofSystems[0], b.proofSystems[1]) = zFirst ? (address(z), address(a)) : (address(a), address(z));
        (b.proofs[0], b.proofs[1]) = zFirst ? (zp, ap) : (ap, zp);
        b.rollupIdsWithProofSystems = new RollupIdWithProofSystems[](1);
        b.rollupIdsWithProofSystems[0].rollupId = rid;
        b.rollupIdsWithProofSystems[0].proofSystemIndexes = new uint64[](2);
        b.rollupIdsWithProofSystems[0].proofSystemIndexes[1] = 1;
        b.bindMsgSenderInPublicInput = true;
    }
}
