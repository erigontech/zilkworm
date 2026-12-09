// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {AirbenderBatchAdapter} from "../src/AirbenderBatchAdapter.sol";

/// Returns a fixed (publicInput, auxInput) for any calldata, or reverts.
contract FakeWrapVerifier {
    bytes32 public pi;
    bytes32 public aux;
    bool public reject;

    function set(bytes32 pi_, bytes32 aux_, bool reject_) external {
        (pi, aux, reject) = (pi_, aux_, reject_);
    }

    fallback(bytes calldata) external returns (bytes memory) {
        require(!reject, "rejected");
        return abi.encode(pi, aux);
    }
}

contract AirbenderBatchAdapterTest is Test {
    bytes32 constant KEY = keccak256("aggregated key");
    FakeWrapVerifier wrap;
    AirbenderBatchAdapter adapter;
    bytes range;
    bytes mid;

    function setUp() public {
        wrap = new FakeWrapVerifier();
        adapter = new AirbenderBatchAdapter(address(wrap));
        range = _frame(100, 10, 20);
        mid = _triple(15);
    }

    function _triple(uint64 n) internal pure returns (bytes memory t) {
        t = new bytes(72);
        for (uint256 i = 0; i < 8; i++) t[i] = bytes1(uint8(n >> (8 * i)));
        for (uint256 i = 8; i < 40; i++) t[i] = bytes1(uint8(n));
        for (uint256 i = 40; i < 72; i++) t[i] = bytes1(~uint8(n));
    }

    function _frame(uint64 chain, uint64 anchor, uint64 terminal) internal pure returns (bytes memory f) {
        f = new bytes(256);
        bytes4 schema = 0x31564e47;
        for (uint256 i = 0; i < 4; i++) f[i] = schema[i];
        for (uint256 i = 0; i < 8; i++) f[4 + i] = bytes1(uint8(chain >> (8 * i)));
        _put(f, 12, _triple(anchor));
        _put(f, 84, _triple(terminal));
    }

    function _put(bytes memory f, uint256 at, bytes memory t) internal pure {
        for (uint256 i = 0; i < t.length; i++) f[at + i] = t[i];
    }

    function _form(bytes memory s) internal pure returns (bytes memory f) {
        f = new bytes(512);
        for (uint256 i = 0; i < 256; i++) f[(i / 4) * 8 + (i % 4)] = s[i];
    }

    /// keccak256(keccak256(batch 1) || keccak256(batch 2)) for batches split at `m`.
    function _digest(bytes memory r, bytes memory m, bool swapped) internal pure returns (bytes32) {
        bytes memory a = bytes.concat(r);
        bytes memory b = bytes.concat(r);
        _put(a, 84, m);
        _put(b, 12, m);
        return swapped ? keccak256(abi.encodePacked(keccak256(b), keccak256(a)))
                       : keccak256(abi.encodePacked(keccak256(a), keccak256(b)));
    }

    function _proof(bytes memory m) internal pure returns (bytes memory) {
        return bytes.concat(m, hex"c0de");
    }

    function test_contiguousBatchesVerify() public {
        wrap.set(_digest(range, mid, false), KEY, false);
        adapter.verify(KEY, address(wrap).codehash, _form(range), _proof(mid));
        assertEq(adapter.statementOf(_form(range), mid), _digest(range, mid, false));
    }

    function test_batchesAreTheRangeSplitAtMid() public view {
        bytes32 d1 = keccak256(_frame(100, 10, 15));
        bytes32 d2 = keccak256(_frame(100, 15, 20));
        assertEq(adapter.statementOf(_form(range), mid), keccak256(abi.encodePacked(d1, d2)));
    }

    function test_nonContiguousBatchesRejected() public {
        // The proof aggregates 10..15 and 16..20: no single mid gives both.
        bytes32 d1 = keccak256(_frame(100, 10, 15));
        bytes32 d2 = keccak256(_frame(100, 16, 20));
        wrap.set(keccak256(abi.encodePacked(d1, d2)), KEY, false);
        vm.expectRevert(AirbenderBatchAdapter.PublicValuesMismatch.selector);
        adapter.verify(KEY, address(wrap).codehash, _form(range), _proof(mid));
        vm.expectRevert(AirbenderBatchAdapter.PublicValuesMismatch.selector);
        adapter.verify(KEY, address(wrap).codehash, _form(range), _proof(_triple(16)));
    }

    function test_swappedBatchesRejected() public {
        wrap.set(_digest(range, mid, true), KEY, false);
        vm.expectRevert(AirbenderBatchAdapter.PublicValuesMismatch.selector);
        adapter.verify(KEY, address(wrap).codehash, _form(range), _proof(mid));
    }

    function test_otherProgramKeyRejected() public {
        wrap.set(_digest(range, mid, false), keccak256("single-batch key"), false);
        vm.expectRevert(AirbenderBatchAdapter.ProgramMismatch.selector);
        adapter.verify(KEY, address(wrap).codehash, _form(range), _proof(mid));
    }

    function test_otherMidRejected() public {
        wrap.set(_digest(range, mid, false), KEY, false);
        vm.expectRevert(AirbenderBatchAdapter.PublicValuesMismatch.selector);
        adapter.verify(KEY, address(wrap).codehash, _form(range), _proof(_triple(14)));
    }

    function test_rejectedWrapProofRejected() public {
        wrap.set(_digest(range, mid, false), KEY, true);
        vm.expectRevert(AirbenderBatchAdapter.ProofRejected.selector);
        adapter.verify(KEY, address(wrap).codehash, _form(range), _proof(mid));
    }

    function test_badInputsRejected() public {
        wrap.set(_digest(range, mid, false), KEY, false);
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderBatchAdapter.WrapVerifierMismatch.selector);
        adapter.verify(KEY, bytes32(0), _form(range), _proof(mid));
        vm.expectRevert(AirbenderBatchAdapter.BadProofLength.selector);
        adapter.verify(KEY, root, _form(range), mid);
        vm.expectRevert(AirbenderBatchAdapter.BadPublicValuesLength.selector);
        adapter.verify(KEY, root, range, _proof(mid));
        bytes memory f = _form(range);
        f[4] = 0x01;
        vm.expectRevert(AirbenderBatchAdapter.NonZeroPadding.selector);
        adapter.verify(KEY, root, f, _proof(mid));
    }

    function test_noVerifierCodeRejected() public {
        vm.expectRevert(AirbenderBatchAdapter.NoVerifierCode.selector);
        new AirbenderBatchAdapter(address(0xbeef));
    }

    function testFuzz_statementMatchesReference(uint64 a, uint64 m, uint64 t) public view {
        bytes memory r = _frame(100, a, t);
        bytes memory x = _triple(m);
        assertEq(adapter.statementOf(_form(r), x), _digest(r, x, false));
    }
}
