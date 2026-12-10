// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSystem} from "./IProofSystem.sol";
import {IZkProgramVerifier} from "../IZkProgramVerifier.sol";
import {PublicValuesV1} from "../PublicValuesV1.sol";

// ABI copies of the EEZ batch structs (eez-core-protocol src/interfaces/IEEZ.sol).
struct RollupUpdate {
    uint64 rollupId;
    int192 etherDelta;
    bytes32 currentRoot;
    bytes32 newRoot;
}

struct L2ToL1Call {
    uint16 revertNextNCalls;
    bool isStatic;
    uint64 gas;
    address sourceAddress;
    uint64 sourceRollupId;
    address targetAddress;
    uint256 value;
    bytes data;
}

struct ExpectedL1ToL2Call {
    bytes32 expectedL1toL2Hash;
    L2ToL1Call[] l2ToL1Calls;
    bytes32 revertedOrStaticRollingHash;
    bool success;
    bytes returnData;
}

struct ExecutionEntry {
    RollupUpdate[] rollupUpdates;
    bytes32 proxyEntryHash;
    L2ToL1Call[] l2ToL1Calls;
    ExpectedL1ToL2Call[] expectedL1ToL2Calls;
    bytes32 rollingHash;
    uint64 destinationRollupId;
    bool success;
    bytes returnData;
}

interface IEezRollupManager {
    function EEZContract() external view returns (address);
    function rollupId() external view returns (uint64);
    function verificationKey(address proofSystem) external view returns (bytes32);
}

/// @title The one EEZ batch shape a Gnosis range settles as
/// @notice One immediate entry moves the rollup root from root(anchor) to root(terminal). No calls, no ether,
/// no static entries, no blobs, empty callData, no L1 block context; only `poster` can land it.
library GnosisEezBatch {
    /// @notice Rollup root of a Gnosis block.
    function root(uint64 number, bytes32 hash, bytes32 stateRoot) internal pure returns (bytes32) {
        return keccak256(abi.encode(number, hash, stateRoot));
    }

    function entry(uint64 rid, bytes32 oldRoot, bytes32 newRoot) internal pure returns (ExecutionEntry memory e) {
        e.rollupUpdates = new RollupUpdate[](1);
        e.rollupUpdates[0] = RollupUpdate(rid, 0, oldRoot, newRoot);
        // EEZBase rolling hash of an entry without calls
        e.rollingHash = keccak256(abi.encodePacked(keccak256(abi.encodePacked(bytes32(0), rid, oldRoot)), bytes32(0)));
        e.destinationRollupId = rid;
        e.success = true;
    }

    /// @notice The registry's publicInputsHash for this batch and one proof system's vkey.
    function publicInputsHash(uint64 rid, bytes32 vkey, bytes32 oldRoot, bytes32 newRoot, address poster)
        internal
        pure
        returns (bytes32)
    {
        bytes32[] memory entryHashes = new bytes32[](1);
        entryHashes[0] = keccak256(abi.encode(entry(rid, oldRoot, newRoot)));
        bytes32[] memory customDataHashes = new bytes32[](1);
        customDataHashes[0] = keccak256(abi.encode(rid, bytes("")));
        bytes32[] memory none = new bytes32[](0);
        bytes32 shared = keccak256(
            abi.encodePacked(
                abi.encode(entryHashes),
                abi.encode(none),
                abi.encode(none),
                keccak256(""),
                abi.encode(customDataHashes),
                poster
            )
        );
        return keccak256(abi.encodePacked(shared, keccak256(abi.encode(bytes32(0), rid, vkey))));
    }
}

/// @title EEZ proof system that accepts a Gnosis range proof for exactly one root update
/// @dev One deployment per leg. proof = 256-byte GNV1 frame || aggregate flag (0 or 1) || leg proof.
contract GnosisEezProofSystem is IProofSystem {
    uint64 public constant GNOSIS_CHAIN_ID = 100;

    IZkProgramVerifier public immutable verifier;
    bytes32 public immutable programVK;
    bytes32 public immutable rootC;
    bytes32 public immutable recurserVK;
    IEezRollupManager public immutable manager;
    /// @notice The only sender whose batches verify; the range prover trusts its poster for chain choice the same way.
    address public immutable poster;

    error ZeroArgument();
    error DuplicateKeys();

    constructor(
        IZkProgramVerifier verifier_,
        bytes32 programVK_,
        bytes32 rootC_,
        bytes32 recurserVK_,
        IEezRollupManager manager_,
        address poster_
    ) {
        if (
            address(verifier_) == address(0) || address(manager_) == address(0) || poster_ == address(0)
                || programVK_ == 0 || rootC_ == 0
        ) revert ZeroArgument();
        if (programVK_ == rootC_ || recurserVK_ == programVK_ || recurserVK_ == rootC_) revert DuplicateKeys();
        verifier = verifier_;
        programVK = programVK_;
        rootC = rootC_;
        recurserVK = recurserVK_;
        manager = manager_;
        poster = poster_;
    }

    /// @inheritdoc IProofSystem
    function verify(bytes calldata proof, bytes32 publicInputsHash) external view override returns (bool) {
        if (proof.length <= 257 || msg.sender != manager.EEZContract()) return false;
        bytes calldata frame = proof[:256];
        PublicValuesV1.Range memory r = PublicValuesV1.decode(frame);
        if (r.chainId != GNOSIS_CHAIN_ID || r.terminalNumber <= r.anchorNumber) return false;
        bytes32 expected = GnosisEezBatch.publicInputsHash(
            manager.rollupId(),
            manager.verificationKey(address(this)),
            GnosisEezBatch.root(r.anchorNumber, r.anchorHash, r.anchorStateRoot),
            GnosisEezBatch.root(r.terminalNumber, r.terminalHash, r.terminalStateRoot),
            poster
        );
        if (publicInputsHash != expected) return false;
        (bytes32 vk, bytes32 rc) = (programVK, rootC);
        if (proof[256] == 0x01) {
            if (recurserVK == 0) return false;
            (vk, rc) = (recurserVK, recurserVK);
        } else if (proof[256] != 0x00) {
            return false;
        }
        try verifier.verify(vk, rc, PublicValuesV1.toVerifierForm(frame), proof[257:]) {
            return true;
        } catch {
            return false;
        }
    }
}
