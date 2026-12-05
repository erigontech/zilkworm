// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "eez/test/Base.t.sol";
import {EEZ, ProofSystemBatchPerVerificationEntries} from "eez/src/EEZ.sol";
import {ExecutionEntry, StaticExecutionEntry} from "eez/src/interfaces/IEEZ.sol";
import {IProofSystem} from "eez/src/interfaces/IProofSystem.sol";
import {ZilkwormProofSystem} from "ours/ZilkwormProofSystem.sol";
import {MockZiskVerifier} from "ours/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "ours/IZkProgramVerifier.sol";

contract ZilkwormEEZTest is Base {
    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 constant WORD0 = "GNL3-MOCK-PROOF-V1";
    bytes32 constant PROGRAM_VK = keccak256("zilkworm-eez-guest");
    bytes32 constant ROOTC = keccak256("rootc");
    bytes32 constant ROLLUP_VK = keccak256("rollup-vk");

    ZilkwormProofSystem zps;

    function setUp() public {
        setUpBase();
        zps = new ZilkwormProofSystem(IZkProgramVerifier(address(new MockZiskVerifier())), PROGRAM_VK, ROOTC);
    }

    function _mockProof(bytes32 h) internal view returns (bytes memory) {
        uint256[24] memory p;
        p[0] = uint256(WORD0);
        p[1] = uint256(sha256(abi.encodePacked(PROGRAM_VK, zps.publicValues(h), ROOTC))) % R;
        return abi.encode(p);
    }

    /// @dev Mirrors EEZ._verifyProofSystemBatch for one rollup, one proof system, blockNumber 0, unbound.
    function _hash(ExecutionEntry[] memory entries, uint256 rid, bytes32 vk) internal pure returns (bytes32) {
        bytes32[] memory eh = new bytes32[](entries.length);
        for (uint256 i = 0; i < entries.length; i++) {
            eh[i] = keccak256(abi.encode(entries[i]));
        }
        bytes32[] memory none = new bytes32[](0);
        bytes32[] memory cd = new bytes32[](1);
        cd[0] = keccak256(abi.encode(uint64(rid), bytes("")));
        bytes32 shared =
            keccak256(abi.encodePacked(abi.encode(eh), abi.encode(none), abi.encode(none), keccak256(""), abi.encode(cd), address(0)));
        return keccak256(abi.encodePacked(shared, keccak256(abi.encode(bytes32(0), rid, vk))));
    }

    function _rollup(bytes32 root) internal returns (RollupHandle memory) {
        address[] memory psList = new address[](1);
        psList[0] = address(zps);
        bytes32[] memory vks = new bytes32[](1);
        vks[0] = ROLLUP_VK;
        return _makeRollupCustom(root, psList, vks, 1, defaultOwner);
    }

    function _batch(RollupHandle memory r, ExecutionEntry[] memory entries, bytes memory proof)
        internal
        view
        returns (ProofSystemBatchPerVerificationEntries memory)
    {
        address[] memory psList = new address[](1);
        psList[0] = address(zps);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = proof;
        return _raw(entries, _emptyStaticEntries(), psList, proofs, _rpsOne(r.id, 1), 1, 0);
    }

    function _entries(RollupHandle memory r, bytes32 a, bytes32 b) internal pure returns (ExecutionEntry[] memory e) {
        e = new ExecutionEntry[](1);
        e[0] = _immediateEntry(r.id, a, b);
    }

    function test_postsBatchWithMatchingHash() public {
        bytes32 a = keccak256("initial");
        bytes32 b = keccak256("new");
        RollupHandle memory r = _rollup(a);
        ExecutionEntry[] memory e = _entries(r, a, b);
        rollups.postAndVerifyBatch(_batch(r, e, _mockProof(_hash(e, r.id, ROLLUP_VK))));
        assertEq(_getRollupState(r.id), b);
    }

    function test_mismatchingHashRevertsInvalidProof() public {
        bytes32 a = keccak256("initial");
        RollupHandle memory r = _rollup(a);
        ExecutionEntry[] memory e = _entries(r, a, keccak256("new"));
        ProofSystemBatchPerVerificationEntries memory batch =
            _batch(r, e, _mockProof(_hash(e, r.id, ROLLUP_VK) ^ bytes32(uint256(1))));
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(batch);
        assertEq(_getRollupState(r.id), a);
    }

    function test_proofForOtherEntriesReverts() public {
        bytes32 a = keccak256("initial");
        RollupHandle memory r = _rollup(a);
        ExecutionEntry[] memory e = _entries(r, a, keccak256("new"));
        ExecutionEntry[] memory other = _entries(r, a, keccak256("other"));
        ProofSystemBatchPerVerificationEntries memory batch = _batch(r, e, _mockProof(_hash(other, r.id, ROLLUP_VK)));
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(batch);
    }

    function test_rollupVkeyIsBound() public {
        bytes32 a = keccak256("initial");
        RollupHandle memory r = _rollup(a);
        ExecutionEntry[] memory e = _entries(r, a, keccak256("new"));
        ProofSystemBatchPerVerificationEntries memory batch = _batch(r, e, _mockProof(_hash(e, r.id, bytes32(uint256(7)))));
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(batch);
    }

    function test_malformedProofRevertsInvalidProof() public {
        bytes32 a = keccak256("initial");
        RollupHandle memory r = _rollup(a);
        ExecutionEntry[] memory e = _entries(r, a, keccak256("new"));
        ProofSystemBatchPerVerificationEntries memory batch = _batch(r, e, hex"1234");
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(batch);
    }

    /// @dev Needs an EEZ-guest proof from GPU: sol-it/fixtures/eez_real_proof.json {proof, publicInputsHash, programVK, rootC}.
    function test_realProofAccepted() public {
        vm.skip(true, "needs GPU proof at sol-it/fixtures/eez_real_proof.json");
    }
}
