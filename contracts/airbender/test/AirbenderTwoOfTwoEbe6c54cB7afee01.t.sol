// SPDX-License-Identifier: Apache-2.0
pragma solidity =0.8.38;

import {Test, console2} from "forge-std/Test.sol";
import {GkrWhirVerifier} from "../src/GkrWhirVerifier.sol";
import {AirbenderNullRegistry} from "../../src/AirbenderNullRegistry.sol";
import {AirbenderVerifierAdapter} from "../../src/AirbenderVerifierAdapter.sol";
import {ZiskVerifierAdapter} from "../../src/ZiskVerifierAdapter.sol";
import {GnosisRangeVerifierMulti} from "../../src/GnosisRangeVerifierMulti.sol";
import {IZkProgramVerifier} from "../../src/IZkProgramVerifier.sol";

/// Real proofs of Gnosis 49672610..49672619: the live loop's ZisK fold and an Airbender L1 wrap of the
/// same 256-byte public values (rollup guest program b7afee01, zksync-airbender 7c1e269, GPU).
/// ZiskVerifier does not compile under this profile: it comes from the default build (`forge build` first).
contract AirbenderTwoOfTwoEbe6c54cB7afee01Test is Test {
    string constant FIXTURE = "airbender/test/fixtures/two_of_two_49672610_49672619.json";
    bytes32 constant ZISK_PROGRAM_VK = 0x61ea941f0861fe8e59c4e03e7d894bc34eb88d67d4df263078d5464b2f223e88;
    bytes32 constant ZISK_ROOT_C = 0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d;
    bytes32 constant ZISK_RECURSER_VK = 0x93999d559c475be5716f223603c933fca15c5c29d06461ac8c88c6ec76676bec;
    /// Recursion chain hash (x18..x25) of every L1 wrap of the Airbender rollup guest program b7afee01.
    bytes32 constant AIRBENDER_PROGRAM = 0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a;
    uint64 constant GNOSIS = 100;

    GkrWhirVerifier wrap;
    AirbenderVerifierAdapter airbender;
    ZiskVerifierAdapter zisk;
    bytes pv;
    bytes ziskProof;
    bytes abProof;
    bytes pvOther;
    bytes abProofOther;

    function setUp() public {
        string memory manifest = vm.readFile("airbender/setup.json");
        bytes memory init = vm.parseJsonBytes(manifest, ".contract.initcode");
        address setup;
        assembly ("memory-safe") {
            setup := create(0, add(init, 32), mload(init))
        }
        require(setup != address(0), "setup deployment failed");
        uint32 finalPc = uint32(vm.parseJsonUint(manifest, ".final_pc"));
        wrap = new GkrWhirVerifier(address(new AirbenderNullRegistry()), setup, setup.codehash, finalPc);
        airbender = new AirbenderVerifierAdapter(address(wrap));
        zisk = new ZiskVerifierAdapter(deployCode("out/ZiskVerifier.sol/ZiskVerifier.json"));
        string memory j = vm.readFile(FIXTURE);
        pv = vm.parseJsonBytes(j, ".publicValues");
        ziskProof = vm.parseJsonBytes(j, ".ziskProof");
        abProof = vm.parseJsonBytes(j, ".airbenderProof");
        pvOther = vm.parseJsonBytes(j, ".other.publicValues");
        abProofOther = vm.parseJsonBytes(j, ".other.airbenderProof");
        assertEq(vm.parseJsonBytes32(j, ".airbenderAuxInput"), AIRBENDER_PROGRAM);
        assertEq(vm.parseJsonBytes32(j, ".ziskRecurserVK"), ZISK_RECURSER_VK);
    }

    /// The 512-byte verifier form: u32 slot k at bytes 8k..8k+3.
    function _form(bytes memory s) internal pure returns (bytes memory f) {
        f = new bytes(512);
        for (uint256 i = 0; i < 256; i++) {
            f[(i / 4) * 8 + (i % 4)] = s[i];
        }
    }

    function _le64(bytes memory s, uint256 off) internal pure returns (uint64 v) {
        for (uint256 i = 0; i < 8; i++) {
            v |= uint64(uint8(s[off + i])) << uint64(8 * i);
        }
    }

    function _b32(bytes memory s, uint256 off) internal pure returns (bytes32 v) {
        assembly {
            v := mload(add(add(s, 32), off))
        }
    }

    function _multi() internal returns (GnosisRangeVerifierMulti) {
        GnosisRangeVerifierMulti.Leg[] memory legs = new GnosisRangeVerifierMulti.Leg[](2);
        legs[0] = GnosisRangeVerifierMulti.Leg(zisk, ZISK_PROGRAM_VK, ZISK_ROOT_C, ZISK_RECURSER_VK);
        legs[1] = GnosisRangeVerifierMulti.Leg(airbender, AIRBENDER_PROGRAM, address(wrap).codehash, 0);
        return new GnosisRangeVerifierMulti(
            GNOSIS, legs, 2, address(this), _le64(pv, 12), _b32(pv, 20), _b32(pv, 52)
        );
    }

    function _proofs(bytes memory z, bytes memory a) internal pure returns (bytes[] memory p) {
        p = new bytes[](2);
        p[0] = z;
        p[1] = a;
    }

    function test_realWrapProofVerifies() public {
        bytes memory proof = abProof;
        uint256 g = gasleft();
        (bool ok, bytes memory ret) = address(wrap).call(proof);
        g -= gasleft();
        assertTrue(ok, "real wrap proof rejected");
        assertEq(ret, abi.encode(keccak256(pv), AIRBENDER_PROGRAM));
        console2.log("calldata bytes", proof.length);
        console2.log("verify gas (execution, no intrinsic)", g);
    }

    function test_realProofThroughAdapter() public view {
        bytes memory f = _form(pv);
        bytes memory proof = abProof;
        bytes32 root = address(wrap).codehash;
        uint256 g = gasleft();
        airbender.verify(AIRBENDER_PROGRAM, root, f, proof);
        console2.log("adapter verify gas", g - gasleft());
    }

    function test_tamperedRealProofRejected() public {
        bytes memory bad = abProof;
        bad[bad.length / 3] ^= 0x01;
        bytes memory f = _form(pv);
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.ProofRejected.selector);
        airbender.verify(AIRBENDER_PROGRAM, root, f, bad);
    }

    function test_twoOfTwoAcceptsBothRealLegs() public {
        GnosisRangeVerifierMulti m = _multi();
        bytes memory s = pv;
        bytes[] memory p = _proofs(ziskProof, abProof);
        uint256 g = gasleft();
        m.submitRange(s, p, 1);
        console2.log("submitRange 2 of 2 gas (execution)", g - gasleft());
        assertEq(m.terminalNumber(), 49672619);
        assertEq(m.terminalHash(), _b32(pv, 92));
        assertEq(m.terminalStateRoot(), _b32(pv, 124));
    }

    function test_ziskLegMissingRejected() public {
        GnosisRangeVerifierMulti m = _multi();
        vm.expectRevert(GnosisRangeVerifierMulti.BelowThreshold.selector);
        m.submitRange(pv, _proofs("", abProof), 0);
    }

    function test_airbenderLegMissingRejected() public {
        GnosisRangeVerifierMulti m = _multi();
        vm.expectRevert(GnosisRangeVerifierMulti.BelowThreshold.selector);
        m.submitRange(pv, _proofs(ziskProof, ""), 1);
    }

    function test_airbenderLegOfOtherRangeRejected() public {
        GnosisRangeVerifierMulti m = _multi();
        vm.expectRevert(AirbenderVerifierAdapter.PublicValuesMismatch.selector);
        m.submitRange(pv, _proofs(ziskProof, abProofOther), 1);
    }

    function test_ziskLegOfOtherRangeRejected() public {
        GnosisRangeVerifierMulti m = _multi();
        assertEq(_le64(pvOther, 84), 49672614);
        vm.expectRevert(bytes4(keccak256("InvalidProof()")));
        m.submitRange(pvOther, _proofs(ziskProof, abProofOther), 1);
    }

    function test_otherRangeAirbenderLegAloneVerifies() public view {
        airbender.verify(AIRBENDER_PROGRAM, address(wrap).codehash, _form(pvOther), abProofOther);
    }
}
