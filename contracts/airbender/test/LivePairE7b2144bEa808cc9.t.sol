// SPDX-License-Identifier: Apache-2.0
pragma solidity =0.8.38;

import {Test, console2} from "forge-std/Test.sol";
import {GkrWhirVerifier} from "../src/GkrWhirVerifier.sol";
import {AirbenderNullRegistry} from "../../src/AirbenderNullRegistry.sol";
import {AirbenderVerifierAdapter} from "../../src/AirbenderVerifierAdapter.sol";
import {ZiskVerifierAdapter} from "../../src/ZiskVerifierAdapter.sol";
import {GnosisRangeVerifierMulti} from "../../src/GnosisRangeVerifierMulti.sol";

/// The live pair of Gnosis 49715211..49715220 as settled on Sepolia: the ZisK fold of guest program e7b2144b and
/// the Airbender joined range proof of guest program ea808cc9, submitted to the real verifiers under the pinned keys.
/// ZiskVerifier does not compile under this profile: it comes from the default build (`forge build` first).
contract LivePairE7b2144bEa808cc9Test is Test {
    string constant FIXTURE = "airbender/test/fixtures/live_pair_49715211_49715220.json";
    string constant KEYS = "../docker/z6m/keys-e7b2144b.json";
    uint64 constant GNOSIS = 100;

    GkrWhirVerifier wrap;
    AirbenderVerifierAdapter airbender;
    ZiskVerifierAdapter zisk;
    bytes32 programVK;
    bytes32 rootC;
    bytes32 recurserVK;
    bytes32 joinedKey;
    bytes pv;
    bytes ziskProof;
    bytes abProof;
    uint256 mask;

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

        string memory k = vm.readFile(KEYS);
        programVK = vm.parseJsonBytes32(k, ".programVK");
        rootC = vm.parseJsonBytes32(k, ".rootC");
        recurserVK = vm.parseJsonBytes32(k, ".recurserVK");
        joinedKey = vm.parseJsonBytes32(k, ".airbender.joinedProgramVK");

        string memory j = vm.readFile(FIXTURE);
        assertEq(vm.parseJsonBytes32(j, ".ziskGuestElfSha256"), vm.parseJsonBytes32(k, ".guestElfSha256"));
        assertEq(vm.parseJsonBytes32(j, ".airbenderGuestBinSha256"), vm.parseJsonBytes32(k, ".airbender.guestBinSha256"));
        pv = vm.parseJsonBytes(j, ".publicValues");
        ziskProof = vm.parseJsonBytes(j, ".ziskProof");
        abProof = vm.parseJsonBytes(j, ".airbenderProof");
        mask = vm.parseJsonUint(j, ".aggregateMask");
        assertEq(mask, 1);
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
        legs[0] = GnosisRangeVerifierMulti.Leg(zisk, programVK, rootC, recurserVK);
        legs[1] = GnosisRangeVerifierMulti.Leg(airbender, joinedKey, address(wrap).codehash, 0);
        return new GnosisRangeVerifierMulti(GNOSIS, legs, 2, address(this), _le64(pv, 12), _b32(pv, 20), _b32(pv, 52));
    }

    function _proofs(bytes memory z, bytes memory a) internal pure returns (bytes[] memory p) {
        p = new bytes[](2);
        p[0] = z;
        p[1] = a;
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[i] ^= 0x01;
    }

    function test_wrapReportsTheJoinedKey() public {
        (bool ok, bytes memory ret) = address(wrap).call(abProof);
        assertTrue(ok);
        assertEq(ret, abi.encode(keccak256(pv), joinedKey));
    }

    function test_livePairAccepted() public {
        GnosisRangeVerifierMulti m = _multi();
        uint256 g = gasleft();
        m.submitRange(pv, _proofs(ziskProof, abProof), mask);
        console2.log("submitRange 2 of 2 gas (execution)", g - gasleft());
        assertEq(m.terminalNumber(), 49715220);
        assertEq(m.terminalHash(), _b32(pv, 92));
        assertEq(m.terminalStateRoot(), _b32(pv, 124));
    }

    function test_ziskProofByteFlipRejected() public {
        GnosisRangeVerifierMulti m = _multi();
        vm.expectRevert(bytes4(keccak256("InvalidProof()")));
        m.submitRange(pv, _proofs(_flip(ziskProof, ziskProof.length / 3), abProof), mask);
    }

    function test_airbenderProofByteFlipRejected() public {
        GnosisRangeVerifierMulti m = _multi();
        vm.expectRevert(AirbenderVerifierAdapter.ProofRejected.selector);
        m.submitRange(pv, _proofs(ziskProof, _flip(abProof, abProof.length / 3)), mask);
    }

    function test_publicValuesByteFlipRejected() public {
        GnosisRangeVerifierMulti m = _multi();
        vm.expectRevert(bytes4(keccak256("InvalidProof()")));
        m.submitRange(_flip(pv, 92), _proofs(ziskProof, abProof), mask);
    }

    function test_airbenderLegAloneRejectsFlippedPublicValues() public {
        bytes memory s = _flip(pv, 92);
        bytes memory f = new bytes(512);
        for (uint256 i = 0; i < 256; i++) {
            f[(i / 4) * 8 + (i % 4)] = s[i];
        }
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.PublicValuesMismatch.selector);
        airbender.verify(joinedKey, root, f, abProof);
    }
}
