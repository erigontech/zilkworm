// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";

/// @notice Real fold of two 5-block proofs by the live prove server (cargo-zisk 1.4.0-alpha, blake3, pilfflonk).
/// Gnosis 49672270..49672279, guest program ebe6c54c, recurser VK 0x93999d55 (replaced keys file keys-ebe6c54c.json).
contract GuestProgramEbe6c54cFoldTest is Test {
    string constant FOLD = "test/fixtures/zisk14_gnosis_fold_49672270_49672279.export.json";
    bytes32 constant PROGRAM_VK = 0x61ea941f0861fe8e59c4e03e7d894bc34eb88d67d4df263078d5464b2f223e88;
    bytes32 constant ROOT_C = 0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d;
    bytes32 constant RECURSER_VK = 0x93999d559c475be5716f223603c933fca15c5c29d06461ac8c88c6ec76676bec;
    uint64 constant GNOSIS = 100;

    ZiskVerifier zisk;
    ZiskVerifierAdapter adapter;
    bytes s;
    bytes proof;

    function setUp() public {
        zisk = new ZiskVerifier();
        adapter = new ZiskVerifierAdapter(address(zisk));
        string memory j = vm.readFile(FOLD);
        assertEq(vm.parseJsonBytes32(j, ".programVK"), RECURSER_VK);
        bytes memory form = vm.parseJsonBytes(j, ".publicValues");
        proof = vm.parseJsonBytes(j, ".proofBytes");
        s = new bytes(256);
        for (uint256 i = 0; i < 64; i++) {
            for (uint256 k = 0; k < 4; k++) {
                s[4 * i + k] = form[8 * i + k];
            }
        }
    }

    function _le64(uint256 off) internal view returns (uint64 v) {
        for (uint256 i = 0; i < 8; i++) {
            v |= uint64(uint8(s[off + i])) << uint64(8 * i);
        }
    }

    function _b32(uint256 off) internal view returns (bytes32 v) {
        bytes memory b = s;
        assembly {
            v := mload(add(add(b, 32), off))
        }
    }

    function _range() internal returns (GnosisRangeVerifier) {
        return new GnosisRangeVerifier(
            GNOSIS, PROGRAM_VK, ROOT_C, RECURSER_VK, IZkProgramVerifier(address(adapter)), address(this),
            _le64(12), _b32(20), _b32(52)
        );
    }

    function test_foldSettlesWithLiveKeys() public {
        assertEq(_le64(4), GNOSIS);
        assertEq(_le64(12), 49672269);
        assertEq(_le64(84), 49672279);
        GnosisRangeVerifier g = _range();
        uint256 gas = gasleft();
        g.submitRange(s, proof, true);
        emit log_named_uint("gas submitRange live fold", gas - gasleft());
        assertEq(g.terminalNumber(), 49672279);
        assertEq(g.terminalStateRoot(), _b32(124));
    }

    function test_foldAsBlockProofReverts() public {
        GnosisRangeVerifier g = _range();
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(s, proof, false);
    }

    function test_foldFlippedProofByteReverts() public {
        GnosisRangeVerifier g = _range();
        proof[1000] = bytes1(uint8(proof[1000]) ^ 1);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(s, proof, true);
    }
}
