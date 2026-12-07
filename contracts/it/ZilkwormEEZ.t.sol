// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "eez/test/Base.t.sol";
import {EEZ, ProofSystemBatchPerVerificationEntries} from "eez/src/EEZ.sol";
import {ExecutionEntry, StaticExecutionEntry} from "eez/src/interfaces/IEEZ.sol";
import {IProofSystem} from "eez/src/interfaces/IProofSystem.sol";
import {ZilkwormProofSystem} from "ours/ZilkwormProofSystem.sol";
import {MockZiskVerifier} from "ours/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "ours/IZkProgramVerifier.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {ZiskVerifierAdapter} from "ours/ZiskVerifierAdapter.sol";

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

    function _batchFromFixture(string memory j, ZilkwormProofSystem rzps, bytes32 vkey)
        internal
        returns (ProofSystemBatchPerVerificationEntries memory b)
    {
        bytes memory cd = vm.parseJsonBytes(j, ".signerPostBatch");
        bytes32 anchor;
        assembly ("memory-safe") {
            anchor := mload(add(cd, add(32, add(4, mul(32, 27)))))
        }
        bytes memory body = new bytes(cd.length - 4);
        for (uint256 i = 0; i < body.length; i++) {
            body[i] = cd[i + 4];
        }
        b = abi.decode(body, (ProofSystemBatchPerVerificationEntries));
        address[] memory psList = new address[](1);
        psList[0] = address(rzps);
        bytes32[] memory vks = new bytes32[](1);
        vks[0] = vkey;
        RollupHandle memory r = _makeRollupCustom(anchor, psList, vks, 1, defaultOwner);
        assertEq(r.id, vm.parseJsonUint(j, ".rollupId"));
        b.proofSystems = psList;
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = vm.parseJsonBytes(j, ".proof");
        b.proofs = proofs;
    }

    function _real() internal returns (ZilkwormProofSystem rzps, string memory j) {
        return _real("it/fixtures/eez_resident_proof.json");
    }

    function _real(string memory path) internal returns (ZilkwormProofSystem rzps, string memory j) {
        j = vm.readFile(path);
        ZiskVerifier z = new ZiskVerifier();
        require(z.getRootCVadcopFinal() == vm.parseJsonBytes32(j, ".rootC"), "rootC");
        rzps = new ZilkwormProofSystem(
            IZkProgramVerifier(address(new ZiskVerifierAdapter(address(z)))),
            vm.parseJsonBytes32(j, ".programVK"),
            vm.parseJsonBytes32(j, ".rootC")
        );
    }

    /// @dev Real GPU proof of devnet window 211-216 (6 blocks, 2 txs) by the rollup guest program, real ZisK verifier.
    function test_realProofAccepted() public {
        (ZilkwormProofSystem rzps, string memory j) = _real();
        assertTrue(rzps.verify(vm.parseJsonBytes(j, ".proof"), vm.parseJsonBytes32(j, ".publicInputsHash")));
    }

    function test_realProofFlippedByteRejected() public {
        (ZilkwormProofSystem rzps, string memory j) = _real();
        bytes memory proof = vm.parseJsonBytes(j, ".proof");
        bytes32 h = vm.parseJsonBytes32(j, ".publicInputsHash");
        proof[3000] = bytes1(uint8(proof[3000]) ^ 1);
        assertFalse(rzps.verify(proof, h));
        proof = vm.parseJsonBytes(j, ".proof");
        assertFalse(rzps.verify(proof, h ^ bytes32(uint256(1) << 255)));
        assertFalse(rzps.verify(proof, h ^ bytes32(uint256(1))));
    }

    /// @dev The signer's settled batch for window 211-216, re-proved: only proof system and vkey differ.
    function test_realProofSettlesWindowBatch() public {
        (ZilkwormProofSystem rzps, string memory j) = _real();
        ProofSystemBatchPerVerificationEntries memory b =
            _batchFromFixture(j, rzps, vm.parseJsonBytes32(j, ".rollupVkey"));
        rollups.postAndVerifyBatch(b);
        bytes memory cd = vm.parseJsonBytes(j, ".signerPostBatch");
        bytes32 terminal;
        assembly ("memory-safe") {
            terminal := mload(add(cd, add(32, add(4, mul(32, 28)))))
        }
        assertEq(_getRollupState(1), terminal);
    }

    function test_realProofWrongRollupVkeyReverts() public {
        (ZilkwormProofSystem rzps, string memory j) = _real();
        ProofSystemBatchPerVerificationEntries memory b =
            _batchFromFixture(j, rzps, vm.parseJsonBytes32(j, ".rollupVkey") ^ bytes32(uint256(1)));
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(b);
    }

    function test_realProofFlippedByteRevertsOnChain() public {
        (ZilkwormProofSystem rzps, string memory j) = _real();
        ProofSystemBatchPerVerificationEntries memory b =
            _batchFromFixture(j, rzps, vm.parseJsonBytes32(j, ".rollupVkey"));
        b.proofs[0][3000] = bytes1(uint8(b.proofs[0][3000]) ^ 1);
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(b);
    }

    /// @dev Window 211-216 proved by the prove server's resident ZisK prover (program job), not a one-shot run.
    function test_residentProofAccepted() public {
        (ZilkwormProofSystem rzps, string memory j) = _real("it/fixtures/eez_resident_proof.json");
        assertTrue(rzps.verify(vm.parseJsonBytes(j, ".proof"), vm.parseJsonBytes32(j, ".publicInputsHash")));
    }

    function test_residentProofSettlesWindowBatch() public {
        (ZilkwormProofSystem rzps, string memory j) = _real("it/fixtures/eez_resident_proof.json");
        rollups.postAndVerifyBatch(_batchFromFixture(j, rzps, vm.parseJsonBytes32(j, ".rollupVkey")));
    }

    function test_residentProofFlippedByteRevertsOnChain() public {
        (ZilkwormProofSystem rzps, string memory j) = _real("it/fixtures/eez_resident_proof.json");
        ProofSystemBatchPerVerificationEntries memory b =
            _batchFromFixture(j, rzps, vm.parseJsonBytes32(j, ".rollupVkey"));
        b.proofs[0][3000] = bytes1(uint8(b.proofs[0][3000]) ^ 1);
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(b);
    }
}
