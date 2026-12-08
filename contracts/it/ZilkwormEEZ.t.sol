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
import {AirbenderVerifierAdapter} from "ours/AirbenderVerifierAdapter.sol";
import {AirbenderNullRegistry} from "ours/AirbenderNullRegistry.sol";
import {RollupIdWithProofSystems} from "eez/src/interfaces/IEEZ.sol";
import {Rollup} from "eez/src/rollupContract/Rollup.sol";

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
        j = vm.readFile("it/fixtures/eez_resident_proof.json");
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

    // ---- 2 of 2: ZisK and Airbender proof systems, threshold 2, real proofs of window 211-216 ----

    string constant TWO = "it/airbender/eez_two_of_two.json";
    bytes32 constant AIRBENDER_PROGRAM = 0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a;

    /// The Airbender L1 wrap verifier (solc 0.8.38 artifact from FOUNDRY_PROFILE=airbender) behind its adapter.
    function _airbenderPs(bytes32 programKey) internal returns (ZilkwormProofSystem) {
        string memory manifest = vm.readFile("it/airbender/setup.json");
        bytes memory init = vm.parseJsonBytes(manifest, ".contract.initcode");
        address setup;
        assembly ("memory-safe") {
            setup := create(0, add(init, 32), mload(init))
        }
        require(setup != address(0), "setup deployment failed");
        address wrap = deployCode(
            "it/airbender/GkrWhirVerifier.json",
            abi.encode(address(new AirbenderNullRegistry()), setup, setup.codehash, uint32(vm.parseJsonUint(manifest, ".final_pc")))
        );
        return new ZilkwormProofSystem(IZkProgramVerifier(address(new AirbenderVerifierAdapter(wrap))), programKey, wrap.codehash);
    }

    ZilkwormProofSystem zk2;
    ZilkwormProofSystem ab2;

    function _window() internal returns (ProofSystemBatchPerVerificationEntries memory b, bytes32 anchor) {
        bytes memory cd = vm.parseJsonBytes(vm.readFile("it/fixtures/eez_resident_proof.json"), ".signerPostBatch");
        assembly ("memory-safe") {
            anchor := mload(add(cd, add(32, add(4, mul(32, 27)))))
        }
        bytes memory body = new bytes(cd.length - 4);
        for (uint256 i = 0; i < body.length; i++) {
            body[i] = cd[i + 4];
        }
        b = abi.decode(body, (ProofSystemBatchPerVerificationEntries));
    }

    function _register(bytes32 anchor, address[] memory registered, uint256 threshold) internal returns (uint256) {
        bytes32 vkey = vm.parseJsonBytes32(vm.readFile(TWO), ".rollupVkey");
        bytes32[] memory vks = new bytes32[](registered.length);
        for (uint256 i = 0; i < vks.length; i++) {
            vks[i] = vkey;
        }
        return _makeRollupCustom(anchor, registered, vks, threshold, defaultOwner).id;
    }

    /// EEZ wants the batch's proof systems strictly ascending, as the composer sorts them.
    function _ascending(address[] memory ps, bytes[] memory proofs) internal pure {
        for (uint256 i = 1; i < ps.length; i++) {
            for (uint256 k = i; k > 0 && ps[k] < ps[k - 1]; k--) {
                (ps[k], ps[k - 1]) = (ps[k - 1], ps[k]);
                (proofs[k], proofs[k - 1]) = (proofs[k - 1], proofs[k]);
            }
        }
    }

    /// The window's settled batch re-targeted at proof systems `ps` with `proofs` aligned to `ps`.
    function _batch2(address[] memory ps, bytes[] memory proofs, uint256 threshold, address[] memory registered)
        internal
        returns (ProofSystemBatchPerVerificationEntries memory b)
    {
        bytes32 anchor;
        (b, anchor) = _window();
        uint256 id = _register(anchor, registered, threshold);
        assertEq(id, 1);
        _ascending(ps, proofs);
        b.proofSystems = ps;
        b.proofs = proofs;
        b.rollupIdsWithProofSystems = _rpsOne(id, ps.length);
    }

    function _pair(address a, address c) internal pure returns (address[] memory v) {
        v = new address[](2);
        v[0] = a;
        v[1] = c;
    }

    function _proofs(string memory zKey, string memory aKey) internal returns (bytes[] memory v) {
        string memory t = vm.readFile(TWO);
        v = new bytes[](2);
        v[0] = vm.parseJsonBytes(t, zKey);
        v[1] = vm.parseJsonBytes(t, aKey);
    }

    function _two() internal {
        (zk2,) = _real();
        ab2 = _airbenderPs(AIRBENDER_PROGRAM);
        assertEq(
            vm.parseJsonBytes32(vm.readFile(TWO), ".a.publicInputsHash"),
            vm.parseJsonBytes32(vm.readFile("it/fixtures/eez_resident_proof.json"), ".publicInputsHash")
        );
    }

    function _terminal() internal returns (bytes32 terminal) {
        bytes memory cd = vm.parseJsonBytes(vm.readFile("it/fixtures/eez_resident_proof.json"), ".signerPostBatch");
        assembly ("memory-safe") {
            terminal := mload(add(cd, add(32, add(4, mul(32, 28)))))
        }
    }

    function test_twoOfTwoSettlesWindowBatch() public {
        _two();
        ProofSystemBatchPerVerificationEntries memory b = _batch2(
            _pair(address(zk2), address(ab2)), _proofs(".a.ziskProof", ".a.airbenderProof"), 2, _pair(address(zk2), address(ab2))
        );
        uint256 g = gasleft();
        rollups.postAndVerifyBatch(b);
        emit log_named_uint("postAndVerifyBatch 2 of 2 gas (execution)", g - gasleft());
        assertEq(_getRollupState(1), _terminal());
    }

    function test_twoOfTwoOneProofReverts() public {
        _two();
        address[] memory one = new address[](1);
        one[0] = address(ab2);
        bytes[] memory p = new bytes[](1);
        p[0] = vm.parseJsonBytes(vm.readFile(TWO), ".a.airbenderProof");
        ProofSystemBatchPerVerificationEntries memory b = _batch2(one, p, 2, _pair(address(zk2), address(ab2)));
        vm.expectRevert(abi.encodeWithSelector(Rollup.ThresholdNotMet.selector, 1, 2));
        rollups.postAndVerifyBatch(b);
    }

    function test_twoOfTwoAirbenderProofOfOtherBatchReverts() public {
        _two();
        ProofSystemBatchPerVerificationEntries memory b = _batch2(
            _pair(address(zk2), address(ab2)), _proofs(".a.ziskProof", ".b.airbenderProof"), 2, _pair(address(zk2), address(ab2))
        );
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(b);
    }

    function test_twoOfTwoZiskProofOfOtherBatchReverts() public {
        _two();
        ProofSystemBatchPerVerificationEntries memory b = _batch2(
            _pair(address(zk2), address(ab2)), _proofs(".b.ziskProof", ".a.airbenderProof"), 2, _pair(address(zk2), address(ab2))
        );
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(b);
    }

    function test_twoOfTwoOtherProgramKeyReverts() public {
        _two();
        ZilkwormProofSystem other = _airbenderPs(AIRBENDER_PROGRAM ^ bytes32(uint256(1)));
        ProofSystemBatchPerVerificationEntries memory b = _batch2(
            _pair(address(zk2), address(other)), _proofs(".a.ziskProof", ".a.airbenderProof"), 2, _pair(address(zk2), address(other))
        );
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(b);
    }

    function test_twoOfTwoSwappedProofsRevert() public {
        _two();
        ProofSystemBatchPerVerificationEntries memory b = _batch2(
            _pair(address(zk2), address(ab2)), _proofs(".a.ziskProof", ".a.airbenderProof"), 2, _pair(address(zk2), address(ab2))
        );
        (b.proofs[0], b.proofs[1]) = (b.proofs[1], b.proofs[0]);
        vm.expectRevert(EEZ.InvalidProof.selector);
        rollups.postAndVerifyBatch(b);
    }
}
