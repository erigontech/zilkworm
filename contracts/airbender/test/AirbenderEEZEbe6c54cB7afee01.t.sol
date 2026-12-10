// SPDX-License-Identifier: Apache-2.0
pragma solidity =0.8.38;

import {Test, console2} from "forge-std/Test.sol";
import {GkrWhirVerifier} from "../src/GkrWhirVerifier.sol";
import {AirbenderNullRegistry} from "../../src/AirbenderNullRegistry.sol";
import {AirbenderVerifierAdapter} from "../../src/AirbenderVerifierAdapter.sol";
import {ZiskVerifierAdapter} from "../../src/ZiskVerifierAdapter.sol";
import {GnosisRangeVerifierMulti} from "../../src/GnosisRangeVerifierMulti.sol";
import {PublicValuesV1} from "../../src/PublicValuesV1.sol";
import {ZilkwormProofSystem} from "../../src/ZilkwormProofSystem.sol";
import {IZkProgramVerifier} from "../../src/IZkProgramVerifier.sol";

/// EEZ batches proved by both legs: devnet windows 211-216 and 217-222, each a ZisK proof and an Airbender
/// L1 wrap of the same EEZ statement. ZiskVerifier comes from the default build (`forge build` first).
contract AirbenderEEZEbe6c54cB7afee01Test is Test {
    string constant EEZ = "airbender/test/fixtures/eez_two_of_two.json";
    string constant GNOSIS = "airbender/test/fixtures/two_of_two_49672610_49672619.json";
    bytes32 constant ZISK_PROGRAM_VK = 0x61ea941f0861fe8e59c4e03e7d894bc34eb88d67d4df263078d5464b2f223e88;
    bytes32 constant ZISK_ROOT_C = 0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d;
    bytes32 constant ZISK_RECURSER_VK = 0x93999d559c475be5716f223603c933fca15c5c29d06461ac8c88c6ec76676bec;
    bytes32 constant AIRBENDER_PROGRAM = 0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a;

    GkrWhirVerifier wrap;
    AirbenderVerifierAdapter airbender;
    ZiskVerifierAdapter zisk;
    ZilkwormProofSystem abPs;
    ZilkwormProofSystem zPs;

    bytes32 pA;
    bytes32 pB;
    bytes zA;
    bytes zB;
    bytes abA;
    bytes abB;
    bytes gnosisPv;
    bytes gnosisZisk;
    bytes gnosisAb;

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
        abPs = new ZilkwormProofSystem(airbender, AIRBENDER_PROGRAM, address(wrap).codehash);
        zPs = new ZilkwormProofSystem(zisk, ZISK_PROGRAM_VK, ZISK_ROOT_C);

        string memory j = vm.readFile(EEZ);
        assertEq(vm.parseJsonBytes32(j, ".airbenderProgramKey"), AIRBENDER_PROGRAM);
        assertEq(vm.parseJsonBytes32(j, ".ziskProgramVK"), ZISK_PROGRAM_VK);
        pA = vm.parseJsonBytes32(j, ".a.publicInputsHash");
        pB = vm.parseJsonBytes32(j, ".b.publicInputsHash");
        zA = vm.parseJsonBytes(j, ".a.ziskProof");
        zB = vm.parseJsonBytes(j, ".b.ziskProof");
        abA = vm.parseJsonBytes(j, ".a.airbenderProof");
        abB = vm.parseJsonBytes(j, ".b.airbenderProof");
        string memory g = vm.readFile(GNOSIS);
        gnosisPv = vm.parseJsonBytes(g, ".publicValues");
        gnosisZisk = vm.parseJsonBytes(g, ".ziskProof");
        gnosisAb = vm.parseJsonBytes(g, ".airbenderProof");
    }

    /// The 256-byte stream of a 512-byte verifier form.
    function _stream(bytes memory f) internal pure returns (bytes memory s) {
        s = new bytes(256);
        for (uint256 i = 0; i < 256; i++) {
            s[i] = f[(i / 4) * 8 + (i % 4)];
        }
    }

    function _form(bytes memory s) internal pure returns (bytes memory f) {
        f = new bytes(512);
        for (uint256 i = 0; i < 256; i++) {
            f[(i / 4) * 8 + (i % 4)] = s[i];
        }
    }

    function test_bothLegsVerifyEachBatch() public view {
        bytes memory a = abA;
        bytes memory z = zA;
        bytes32 p = pA;
        uint256 g = gasleft();
        assertTrue(abPs.verify(a, p));
        console2.log("airbender proof system verify gas", g - gasleft());
        g = gasleft();
        assertTrue(zPs.verify(z, p));
        console2.log("zisk proof system verify gas", g - gasleft());
        assertTrue(abPs.verify(abB, pB));
        assertTrue(zPs.verify(zB, pB));
    }

    function test_airbenderCommitsKeccakOfTheEezFrame() public {
        (bool ok, bytes memory ret) = address(wrap).call(abA);
        assertTrue(ok);
        assertEq(ret, abi.encode(keccak256(_stream(abPs.publicValues(pA))), AIRBENDER_PROGRAM));
    }

    function test_wrongHashRejected() public view {
        assertFalse(abPs.verify(abA, pA ^ bytes32(uint256(1))));
        assertFalse(abPs.verify(abA, pB));
        assertFalse(abPs.verify(abB, pA));
        assertFalse(zPs.verify(zA, pB));
    }

    function test_wrongProgramKeyRejected() public {
        ZilkwormProofSystem other = new ZilkwormProofSystem(airbender, AIRBENDER_PROGRAM ^ bytes32(uint256(1)), address(wrap).codehash);
        assertFalse(other.verify(abA, pA));
        ZilkwormProofSystem zkKey = new ZilkwormProofSystem(airbender, ZISK_PROGRAM_VK, address(wrap).codehash);
        assertFalse(zkKey.verify(abA, pA));
        ZilkwormProofSystem otherWrap = new ZilkwormProofSystem(airbender, AIRBENDER_PROGRAM, ZISK_ROOT_C);
        assertFalse(otherWrap.verify(abA, pA));
    }

    function test_tamperedProofRejected() public view {
        bytes memory bad = abA;
        bad[bad.length / 3] ^= 0x01;
        assertFalse(abPs.verify(bad, pA));
        assertFalse(abPs.verify(zA, pA));
        assertFalse(zPs.verify(abA, pA));
    }

    /// A Gnosis range proof never verifies as an EEZ batch: no hash rebuilds a Gnosis frame.
    function test_gnosisRangeProofIsNotAnEezBatch() public view {
        bytes32 slot39;
        bytes memory pv = gnosisPv;
        assembly ("memory-safe") {
            slot39 := mload(add(pv, add(32, 156)))
        }
        assertFalse(abPs.verify(gnosisAb, slot39));
        assertFalse(abPs.verify(gnosisAb, keccak256(gnosisPv)));
        assertFalse(abPs.verify(gnosisAb, pA));
        assertFalse(zPs.verify(gnosisZisk, slot39));
        assertFalse(zPs.verify(gnosisZisk, pA));
    }

    /// An EEZ batch proof is never a Gnosis range: the settlement contract refuses its frame.
    function test_eezBatchProofIsNotAGnosisRange() public {
        GnosisRangeVerifierMulti.Leg[] memory legs = new GnosisRangeVerifierMulti.Leg[](2);
        legs[0] = GnosisRangeVerifierMulti.Leg(zisk, ZISK_PROGRAM_VK, ZISK_ROOT_C, ZISK_RECURSER_VK);
        legs[1] = GnosisRangeVerifierMulti.Leg(airbender, AIRBENDER_PROGRAM, address(wrap).codehash, 0);
        GnosisRangeVerifierMulti m = new GnosisRangeVerifierMulti(100, legs, 2, address(this), 1, bytes32(uint256(1)), bytes32(uint256(2)));
        bytes[] memory p = new bytes[](2);
        p[0] = zA;
        p[1] = abA;
        bytes memory eezFrame = _stream(abPs.publicValues(pA));
        vm.expectRevert(PublicValuesV1.BadSchema.selector);
        m.submitRange(eezFrame, p, 0);
        bytes memory gForm = _form(gnosisPv);
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.PublicValuesMismatch.selector);
        airbender.verify(AIRBENDER_PROGRAM, root, gForm, abA);
    }
}
