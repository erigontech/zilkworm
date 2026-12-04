// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";

/// Upstream pilfflonk fixture of the family selected by ZiskVerifierAdapter.FAMILY.
contract UpstreamPilfflonkProofTest is Test {
    bytes32 constant ROOT_C_BLAKE3 = 0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d;
    bytes32 constant ROOT_C_POSEIDON1 = bytes32(
        abi.encodePacked(
            uint64(16807801129105003610), uint64(1480129380269065486), uint64(6842518844123700219), uint64(2605612804213468774)
        )
    );

    ZiskVerifier verifier;
    ZiskVerifierAdapter adapter;
    bool haveFixture;
    bytes32 programVK;
    bytes32 rootC;
    bytes publicValues;
    bytes proof;

    function _varint(bytes memory d, uint256 p) internal pure returns (uint256 v, uint256 q) {
        uint8 b = uint8(d[p]);
        if (b < 251) return (b, p + 1);
        uint256 n = b == 251 ? 2 : b == 252 ? 4 : 8;
        for (uint256 i = 0; i < n; i++) {
            v |= uint256(uint8(d[p + 1 + i])) << (8 * i);
        }
        q = p + 1 + n;
    }

    function _slice(bytes memory d, uint256 p, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = d[p + i];
        }
    }

    function _vecU64(bytes memory d, uint256 p) internal pure returns (uint64[] memory v, uint256 q) {
        uint256 n;
        (n, q) = _varint(d, p);
        v = new uint64[](n);
        for (uint256 i = 0; i < n; i++) {
            uint256 x;
            (x, q) = _varint(d, q);
            v[i] = uint64(x);
        }
    }

    function _be(uint64[] memory v) internal pure returns (bytes32) {
        require(v.length == 4, "limbs");
        return bytes32(abi.encodePacked(v[0], v[1], v[2], v[3]));
    }

    function _fixture() internal view returns (string memory) {
        return adapter.FAMILY() == ZiskVerifierAdapter.Family.Blake3
            ? "lib/zisk-contracts/test/blake3_pilfflonk.bin"
            : "lib/zisk-contracts/test/poseidon1_pilfflonk.bin";
    }

    function _familyRootC() internal view returns (bytes32) {
        return adapter.FAMILY() == ZiskVerifierAdapter.Family.Blake3 ? ROOT_C_BLAKE3 : ROOT_C_POSEIDON1;
    }

    /// File: "ZISKPLNK" + bincode Proof { Pilfflonk body, program_vk, random_seed }.
    function setUp() public {
        verifier = new ZiskVerifier();
        adapter = new ZiskVerifierAdapter(address(verifier));
        haveFixture = vm.exists(_fixture());
        if (!haveFixture) return;
        bytes memory d = vm.readFileBinary(_fixture());
        require(bytes8(_slice(d, 0, 8)) == "ZISKPLNK", "magic");
        (uint256 variant, uint256 p) = _varint(d, 8);
        require(variant == 2, "not pilfflonk");
        uint256 n;
        (n, p) = _varint(d, p);
        proof = _slice(d, p, n);
        p += n;
        (n, p) = _varint(d, p);
        p += n;
        (n, p) = _varint(d, p);
        require(n == 256, "u32 publics");
        p += n;
        uint64[] memory full;
        (full, p) = _vecU64(d, p);
        require(full.length == 68, "publics count");
        uint64[] memory rc;
        (rc, p) = _vecU64(d, p);
        uint64[] memory vk;
        (vk, p) = _vecU64(d, p);
        (, p) = _varint(d, p);
        (n, p) = _varint(d, p);
        p += n == 1 ? 32 : 0;
        require(p == d.length, "trailing bytes");

        programVK = _be(vk);
        rootC = _be(rc);
        require(programVK == bytes32(abi.encodePacked(full[0], full[1], full[2], full[3])), "vk not committed");
        bytes memory pv = new bytes(512);
        for (uint256 i = 0; i < 64; i++) {
            uint64 x = full[4 + i];
            for (uint256 j = 0; j < 8; j++) {
                pv[8 * i + j] = bytes1(uint8(x >> (8 * j)));
            }
        }
        publicValues = pv;
    }

    /// Upstream ships a fixture for blake3 only.
    function _needFixture() internal {
        if (haveFixture) return;
        require(adapter.FAMILY() == ZiskVerifierAdapter.Family.Poseidon1, "blake3 fixture missing");
        vm.skip(true);
    }

    function test_familyMatchesRemapping() public view {
        assertEq(verifier.getRootCVadcopFinal(), _familyRootC());
        assertEq(verifier.VERSION(), string.concat(adapter.ZISK_VERSION(), "-alpha"));
    }

    function test_fixtureShape() public {
        _needFixture();
        assertEq(rootC, verifier.getRootCVadcopFinal());
        assertEq(publicValues.length, 512);
        assertEq(proof.length, 32 * adapter.proofWords());
    }

    function test_upstreamDirect() public {
        _needFixture();
        (bytes memory pv, bytes memory pr) = (publicValues, proof);
        uint256 g = gasleft();
        verifier.verifySnarkProof(programVK, rootC, pv, pr);
        emit log_named_uint("gas verifySnarkProof direct", g - gasleft());
    }

    function test_upstreamViaAdapter() public {
        _needFixture();
        (bytes memory pv, bytes memory pr) = (publicValues, proof);
        uint256 g = gasleft();
        adapter.verify(programVK, rootC, pv, pr);
        emit log_named_uint("gas adapter.verify", g - gasleft());
    }

    function test_flippedPublicValuesByteReverts() public {
        _needFixture();
        bytes memory pv = publicValues;
        pv[0] = bytes1(uint8(pv[0]) ^ 1);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK, rootC, pv, proof);
    }

    function test_wrongProgramVKReverts() public {
        _needFixture();
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK ^ bytes32(uint256(1)), rootC, publicValues, proof);
    }

    function test_wrongRootCReverts() public {
        _needFixture();
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK, rootC ^ bytes32(uint256(1)), publicValues, proof);
    }

    function test_flippedProofWordReverts() public {
        _needFixture();
        bytes memory q = proof;
        q[5 * 32 + 31] = bytes1(uint8(q[5 * 32 + 31]) ^ 1);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK, rootC, publicValues, q);
    }

    function test_wrongLengthRejectedByAdapter() public {
        _needFixture();
        vm.expectRevert(ZiskVerifierAdapter.BadProofLength.selector);
        adapter.verify(programVK, rootC, publicValues, bytes.concat(proof, bytes32(0)));
        vm.expectRevert(ZiskVerifierAdapter.BadProofLength.selector);
        adapter.verify(programVK, rootC, publicValues, _slice(proof, 0, proof.length - 32));
    }

    function test_proofSystemTag() public view {
        bytes32 tag = adapter.FAMILY() == ZiskVerifierAdapter.Family.Blake3
            ? bytes32("zisk-pilfflonk-blake3-v1.4.0")
            : bytes32("zisk-pilfflonk-poseidon1-v1.4.0");
        assertEq(adapter.proofSystem(), tag);
    }
}
