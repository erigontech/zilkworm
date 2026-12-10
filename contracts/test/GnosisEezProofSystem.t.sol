// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {PublicValuesV1} from "../src/PublicValuesV1.sol";
import {GnosisEezProofSystem, GnosisEezBatch, IEezRollupManager} from "../src/eez/GnosisEezProofSystem.sol";

contract FakeManager is IEezRollupManager {
    address public EEZContract;
    uint64 public rollupId;
    mapping(address => bytes32) public verificationKey;

    function set(address registry, uint64 rid, address ps, bytes32 vkey) external {
        EEZContract = registry;
        rollupId = rid;
        verificationKey[ps] = vkey;
    }
}

/// Accepts proof == keccak(vk, rc, form).
contract FakeLeg is IZkProgramVerifier {
    function verify(bytes32 vk, bytes32 rc, bytes calldata form, bytes calldata proof) external pure override {
        require(form.length == 512 && keccak256(proof) == keccak256(abi.encode(vk, rc, form)), "rejected");
    }

    function proofSystem() external pure override returns (bytes32) {
        return "fake";
    }
}

contract GnosisEezProofSystemTest is Test {
    bytes32 constant VK = keccak256("program");
    bytes32 constant RC = keccak256("rootC");
    bytes32 constant RV = keccak256("recurser");
    bytes32 constant MVK = keccak256("manager vkey");
    address constant REGISTRY = address(0xEE2);
    uint64 constant RID = 2;
    address constant POSTER = address(0xB0B);

    FakeManager m;
    FakeLeg leg;
    GnosisEezProofSystem ps;

    function setUp() public {
        m = new FakeManager();
        leg = new FakeLeg();
        ps = new GnosisEezProofSystem(leg, VK, RC, RV, m, POSTER);
        m.set(REGISTRY, RID, address(ps), MVK);
    }

    function _le64(uint64 v) internal pure returns (bytes8 o) {
        uint256 r;
        for (uint256 i; i < 8; ++i) r |= ((uint256(v) >> (8 * i)) & 0xff) << (8 * (7 - i));
        o = bytes8(uint64(r));
    }

    function _frame(uint64 chain, uint64 a, uint64 t) internal pure returns (bytes memory f) {
        f = abi.encodePacked(
            bytes4(0x31564E47),
            _le64(chain),
            _le64(a),
            keccak256(abi.encode("ah", a)),
            keccak256(abi.encode("as", a)),
            _le64(t),
            keccak256(abi.encode("ah", t)),
            keccak256(abi.encode("as", t))
        );
        f = bytes.concat(f, new bytes(256 - f.length));
    }

    function _form(bytes memory f) internal view returns (bytes memory) {
        return this.formOf(f);
    }

    function formOf(bytes calldata f) external pure returns (bytes memory) {
        return PublicValuesV1.toVerifierForm(f);
    }

    function _proof(bytes memory f, bool agg) internal view returns (bytes memory) {
        (bytes32 vk, bytes32 rc) = agg ? (RV, RV) : (VK, RC);
        return bytes.concat(f, agg ? bytes1(0x01) : bytes1(0x00), abi.encode(vk, rc, _form(f)));
    }

    function _p(uint64 rid, bytes32 vkey, uint64 a, uint64 t) internal pure returns (bytes32) {
        return _p(rid, vkey, a, t, POSTER);
    }

    function _p(uint64 rid, bytes32 vkey, uint64 a, uint64 t, address poster) internal pure returns (bytes32) {
        return GnosisEezBatch.publicInputsHash(
            rid,
            vkey,
            GnosisEezBatch.root(a, keccak256(abi.encode("ah", a)), keccak256(abi.encode("as", a))),
            GnosisEezBatch.root(t, keccak256(abi.encode("ah", t)), keccak256(abi.encode("as", t))),
            poster
        );
    }

    function _verify(bytes memory proof, bytes32 p) internal returns (bool) {
        vm.prank(REGISTRY);
        return ps.verify(proof, p);
    }

    function test_canonicalBatchAccepted() public {
        assertTrue(_verify(_proof(_frame(100, 10, 20), false), _p(RID, MVK, 10, 20)));
        assertTrue(_verify(_proof(_frame(100, 10, 20), true), _p(RID, MVK, 10, 20)));
    }

    function test_otherCallerRejected() public view {
        assertFalse(ps.verify(_proof(_frame(100, 10, 20), false), _p(RID, MVK, 10, 20)));
    }

    function test_otherBatchRejected() public {
        bytes memory proof = _proof(_frame(100, 10, 20), false);
        assertFalse(_verify(proof, _p(RID + 1, MVK, 10, 20)));
        assertFalse(_verify(proof, _p(RID, keccak256("other vkey"), 10, 20)));
        assertFalse(_verify(proof, _p(RID, MVK, 20, 30)));
        assertFalse(_verify(proof, _p(RID, MVK, 10, 21)));
        assertFalse(_verify(proof, bytes32(0)));
        assertFalse(_verify(proof, _p(RID, MVK, 10, 20, address(0))));
        assertFalse(_verify(proof, _p(RID, MVK, 10, 20, address(0xBAD))));
    }

    function test_otherRollupOrVkeyRejected() public {
        bytes memory proof = _proof(_frame(100, 10, 20), false);
        bytes32 p = _p(RID, MVK, 10, 20);
        m.set(REGISTRY, RID + 1, address(ps), MVK);
        assertFalse(_verify(proof, p));
        m.set(REGISTRY, RID, address(ps), keccak256("rotated"));
        assertFalse(_verify(proof, p));
    }

    function test_badFrameRejected() public {
        assertFalse(_verify(_proof(_frame(1, 10, 20), false), _p(RID, MVK, 10, 20)));
        assertFalse(_verify(_proof(_frame(100, 20, 20), false), _p(RID, MVK, 20, 20)));
    }

    function test_badLegProofRejected() public {
        bytes memory f = _frame(100, 10, 20);
        bytes32 p = _p(RID, MVK, 10, 20);
        bytes memory proof = _proof(f, false);
        proof[proof.length - 1] ^= 0x01;
        assertFalse(_verify(proof, p));
        proof = _proof(f, false);
        proof[256] = 0x02;
        assertFalse(_verify(proof, p));
        proof = _proof(f, true);
        proof[256] = 0x00;
        assertFalse(_verify(proof, p));
        assertFalse(_verify(f, p));
    }

    function test_constructorRefusesEqualKeys() public {
        vm.expectRevert(GnosisEezProofSystem.DuplicateKeys.selector);
        new GnosisEezProofSystem(leg, VK, RC, VK, m, POSTER);
        vm.expectRevert(GnosisEezProofSystem.ZeroArgument.selector);
        new GnosisEezProofSystem(leg, VK, RC, RV, m, address(0));
    }

    function test_aggregateNeedsRecurserKey() public {
        GnosisEezProofSystem noAgg = new GnosisEezProofSystem(leg, VK, RC, 0, m, POSTER);
        m.set(REGISTRY, RID, address(noAgg), MVK);
        vm.prank(REGISTRY);
        assertFalse(noAgg.verify(_proof(_frame(100, 10, 20), true), _p(RID, MVK, 10, 20)));
    }
}
