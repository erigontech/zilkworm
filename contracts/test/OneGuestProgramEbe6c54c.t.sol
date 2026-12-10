// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {PublicValuesV1} from "../src/PublicValuesV1.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";
import {ZilkwormProofSystem} from "../src/ZilkwormProofSystem.sol";

/// @notice One rollup guest program ELF, one program VK: a Gnosis block proof and an EEZ batch proof,
/// both proved on the GPU, each accepted by its own contract and rejected by the other.
contract OneGuestProgramEbe6c54cTest is Test {
    string constant F = "test/fixtures/one_guest_program_proofs.json";
    uint64 constant GNOSIS = 100;

    ZiskVerifierAdapter adapter;
    GnosisRangeVerifier range;
    ZilkwormProofSystem zps;
    bytes32 vk;
    bytes32 rootC;
    bytes stream;
    bytes gnosisProof;
    bytes32 p;
    bytes eezProof;

    function setUp() public {
        string memory j = vm.readFile(F);
        vk = vm.parseJsonBytes32(j, ".programVK");
        rootC = vm.parseJsonBytes32(j, ".rootC");
        stream = vm.parseJsonBytes(j, ".stream");
        gnosisProof = vm.parseJsonBytes(j, ".proofBytes");
        p = vm.parseJsonBytes32(j, ".eezPublicInputsHash");
        eezProof = vm.parseJsonBytes(j, ".eezProof");
        ZiskVerifier z = new ZiskVerifier();
        require(z.getRootCVadcopFinal() == rootC, "rootC");
        adapter = new ZiskVerifierAdapter(address(z));
        range = new GnosisRangeVerifier(
            GNOSIS,
            vk,
            rootC,
            keccak256("recurser vk"),
            IZkProgramVerifier(address(adapter)),
            address(this),
            _le64(stream, 12),
            _b32(stream, 20),
            _b32(stream, 52)
        );
        zps = new ZilkwormProofSystem(IZkProgramVerifier(address(adapter)), vk, rootC);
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

    function _eezStream(bytes32 h) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes4(0x31565a45), new bytes(152), h, new bytes(68));
    }

    function test_gnosisBlockProofSettlesThroughRangeVerifier() public {
        assertEq(_le64(stream, 4), GNOSIS);
        range.submitRange(stream, gnosisProof, false);
        assertEq(range.terminalNumber(), _le64(stream, 84));
        assertEq(range.terminalHash(), _b32(stream, 92));
        assertEq(range.terminalStateRoot(), _b32(stream, 124));
    }

    function test_eezBatchProofVerifiesThroughProofSystem() public view {
        assertTrue(zps.verify(eezProof, p));
    }

    function test_eezProofRejectedByRangeVerifier() public {
        vm.expectRevert(PublicValuesV1.BadSchema.selector);
        range.submitRange(_eezStream(p), eezProof, false);
        vm.expectRevert();
        range.submitRange(stream, eezProof, false);
    }

    function test_gnosisProofRejectedByProofSystem() public view {
        assertFalse(zps.verify(gnosisProof, p));
        assertFalse(zps.verify(gnosisProof, _b32(stream, 92)));
        assertFalse(zps.verify(gnosisProof, _b32(stream, 20)));
        assertFalse(zps.verify(gnosisProof, bytes32(0)));
    }

    function test_verifierFormsMatchTheProver() public view {
        string memory j = vm.readFile(F);
        assertEq(keccak256(zps.publicValues(p)), keccak256(_form(_eezStream(p))));
        assertEq(keccak256(vm.parseJsonBytes(j, ".publicValues")), keccak256(_form(stream)));
    }

    function _form(bytes memory s) internal pure returns (bytes memory f) {
        f = new bytes(512);
        for (uint256 k = 0; k < 64; k++) {
            for (uint256 i = 0; i < 4; i++) {
                f[8 * k + i] = s[4 * k + i];
            }
        }
    }
}
