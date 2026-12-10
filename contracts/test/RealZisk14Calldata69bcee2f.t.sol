// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";

/// @notice Calldata exported on the GPU box by cargo-zisk-dev 1.4.0-alpha (blake3, pilfflonk).
/// Fold: Gnosis 49612127..49612128, guest ELF 69bcee2f. Block proof a: upstream recurser/l2 example guest.
contract RealZisk14Calldata69bcee2fTest is Test {
    string constant FOLD = "test/fixtures/zisk14_gnosis_fold_49612127_49612128.export.json";
    string constant BLOCK_PROOF_A = "test/fixtures/zisk14_example_block_proof_a.export.json";
    uint64 constant GNOSIS = 100;

    event RangeVerified(
        uint64 indexed anchorNumber,
        uint64 indexed terminalNumber,
        bytes32 anchorHash,
        bytes32 terminalHash,
        bytes32 terminalStateRoot,
        bool isAggregate,
        bytes32 proofSystem
    );

    ZiskVerifier zisk;
    ZiskVerifierAdapter adapter;

    struct Export {
        bytes32 programVK;
        bytes32 rootC;
        bytes form;
        bytes proof;
    }

    function setUp() public {
        zisk = new ZiskVerifier();
        adapter = new ZiskVerifierAdapter(address(zisk));
    }

    function _load(string memory f) internal view returns (Export memory e) {
        string memory j = vm.readFile(f);
        e.programVK = vm.parseJsonBytes32(j, ".programVK");
        e.rootC = vm.parseJsonBytes32(j, ".rootCVadcopFinal");
        e.form = vm.parseJsonBytes(j, ".publicValues");
        e.proof = vm.parseJsonBytes(j, ".proofBytes");
    }

    /// 512-byte verifier form -> 256-byte stream (low u32 of each u64 slot).
    function _stream(bytes memory form) internal pure returns (bytes memory s) {
        s = new bytes(256);
        for (uint256 i = 0; i < 64; i++) {
            for (uint256 k = 0; k < 4; k++) {
                s[4 * i + k] = form[8 * i + k];
            }
        }
    }

    function _le64(bytes memory b, uint256 off) internal pure returns (uint64 v) {
        for (uint256 i = 0; i < 8; i++) {
            v |= uint64(uint8(b[off + i])) << uint64(8 * i);
        }
    }

    function _b32(bytes memory b, uint256 off) internal pure returns (bytes32 v) {
        assembly {
            v := mload(add(add(b, 32), off))
        }
    }

    function _range(bytes32 recurserVK, bytes memory stream) internal returns (GnosisRangeVerifier) {
        return new GnosisRangeVerifier(
            GNOSIS,
            keccak256("program vk"),
            keccak256("rootC"),
            recurserVK,
            IZkProgramVerifier(address(adapter)),
            address(this),
            _le64(stream, 12),
            _b32(stream, 20),
            _b32(stream, 52)
        );
    }

    function test_foldExportShape() public view {
        Export memory e = _load(FOLD);
        assertEq(e.programVK, e.rootC);
        assertEq(e.form.length, 512);
        assertEq(e.proof.length, 32 * adapter.proofWords());
        bytes memory s = _stream(e.form);
        assertEq(_le64(s, 4), GNOSIS);
        assertEq(_le64(s, 12), 49612126);
        assertEq(_le64(s, 84), 49612128);
    }

    function test_realFoldSettlesThroughRangeVerifier() public {
        Export memory e = _load(FOLD);
        bytes memory s = _stream(e.form);
        GnosisRangeVerifier g = _range(e.programVK, s);
        vm.expectEmit(true, true, false, true, address(g));
        emit RangeVerified(49612126, 49612128, _b32(s, 20), _b32(s, 92), _b32(s, 124), true, adapter.proofSystem());
        uint256 gas = gasleft();
        g.submitRange(s, e.proof, true);
        emit log_named_uint("gas submitRange real fold", gas - gasleft());
        assertEq(g.terminalNumber(), 49612128);
        assertEq(g.terminalStateRoot(), _b32(s, 124));
    }

    function test_realFoldFlippedProofByteReverts() public {
        Export memory e = _load(FOLD);
        bytes memory s = _stream(e.form);
        GnosisRangeVerifier g = _range(e.programVK, s);
        e.proof[1000] = bytes1(uint8(e.proof[1000]) ^ 1);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(s, e.proof, true);
    }

    function test_realFoldFlippedPublicsByteReverts() public {
        Export memory e = _load(FOLD);
        bytes memory s = _stream(e.form);
        GnosisRangeVerifier g = _range(e.programVK, s);
        s[100] = bytes1(uint8(s[100]) ^ 1);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(s, e.proof, true);
    }

    function test_realFoldAsBlockProofReverts() public {
        Export memory e = _load(FOLD);
        bytes memory s = _stream(e.form);
        GnosisRangeVerifier g = _range(e.programVK, s);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(s, e.proof, false);
    }

    function test_exampleBlockProofThroughAdapter() public view {
        Export memory e = _load(BLOCK_PROOF_A);
        assertEq(e.rootC, zisk.getRootCVadcopFinal());
        adapter.verify(e.programVK, e.rootC, e.form, e.proof);
    }

    function test_exampleBlockProofFlippedProofByteReverts() public {
        Export memory e = _load(BLOCK_PROOF_A);
        e.proof[1000] = bytes1(uint8(e.proof[1000]) ^ 1);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(e.programVK, e.rootC, e.form, e.proof);
    }
}
