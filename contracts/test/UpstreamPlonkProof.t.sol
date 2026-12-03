// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";

contract UpstreamPlonkProofTest is Test {
    string constant BIN = "lib/zisk-contracts/test/plonk_proof.bin";
    bytes32 constant ROOT_C = 0x6b2490fba336fb00f0c8719a961de309a8db6f43a9bfb7575ca5f014d609b265;

    ZiskVerifier verifier;
    ZiskVerifierAdapter adapter;
    bytes32 programVK;
    bytes32 rootC;
    bytes publicValues;
    bytes proof;

    bytes d;
    uint256 p;

    function _varint() internal returns (uint256 v) {
        uint8 b = uint8(d[p++]);
        if (b < 251) return b;
        uint256 n = b == 251 ? 2 : b == 252 ? 4 : 8;
        for (uint256 i = 0; i < n; i++) {
            v |= uint256(uint8(d[p + i])) << (8 * i);
        }
        p += n;
    }

    function _bytes() internal returns (bytes memory out) {
        uint256 n = _varint();
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = d[p + i];
        }
        p += n;
    }

    function _skipStrings(uint256 n) internal {
        for (uint256 i = 0; i < n; i++) {
            p += _varint();
        }
    }

    function _vecU64() internal returns (uint64[] memory v) {
        v = new uint64[](_varint());
        for (uint256 i = 0; i < v.length; i++) {
            v[i] = uint64(_varint());
        }
    }

    function _be(uint64[] memory v) internal pure returns (bytes32) {
        require(v.length == 4, "limbs");
        return bytes32(abi.encodePacked(v[0], v[1], v[2], v[3]));
    }

    function setUp() public {
        d = vm.readFileBinary(BIN);
        require(d.length == 2950, "bin size");
        require(_varint() == 1, "variant");
        proof = abi.encode(abi.decode(_bytes(), (uint256[24])));
        _vecU64();
        _skipStrings(2);
        _varint();
        _varint();
        _skipStrings(2);
        _skipStrings(8 * 3 + 3 * 2 + 1);
        _bytes();
        uint64[] memory full = _vecU64();
        require(full.length == 68, "publics count");
        uint64[] memory rc = _vecU64();
        uint64[] memory vk = _vecU64();
        _varint();
        require(p == d.length, "trailing bytes");

        programVK = _be(vk);
        rootC = _be(rc);
        bytes memory pv = new bytes(512);
        for (uint256 i = 0; i < 64; i++) {
            uint64 x = full[4 + i];
            for (uint256 j = 0; j < 8; j++) {
                pv[8 * i + j] = bytes1(uint8(x >> (8 * j)));
            }
        }
        publicValues = pv;

        verifier = new ZiskVerifier();
        adapter = new ZiskVerifierAdapter(address(verifier));
        require(rootC == verifier.getRootCVadcopFinal(), "rootC mismatch");
    }

    function test_rootCConstant() public view {
        assertEq(verifier.getRootCVadcopFinal(), ROOT_C);
        assertEq(rootC, ROOT_C);
        assertEq(publicValues.length, 512);
        assertEq(proof.length, 768);
    }

    function test_upstreamDirect() public {
        uint256 g = gasleft();
        verifier.verifySnarkProof(programVK, rootC, publicValues, proof);
        emit log_named_uint("gas verifySnarkProof direct", g - gasleft());
    }

    function test_upstreamViaAdapter() public {
        uint256 g = gasleft();
        adapter.verify(programVK, rootC, publicValues, proof);
        emit log_named_uint("gas adapter.verify", g - gasleft());
        assertEq(adapter.proofSystem(), bytes32("zisk-plonk-v1.3.2-alpha"));
    }

    function test_flippedPublicValuesByteReverts() public {
        bytes memory pv = publicValues;
        pv[0] = bytes1(uint8(pv[0]) ^ 1);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK, rootC, pv, proof);
    }

    function test_wrongProgramVKReverts() public {
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK ^ bytes32(uint256(1)), rootC, publicValues, proof);
    }

    function test_wrongRootCReverts() public {
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK, rootC ^ bytes32(uint256(1)), publicValues, proof);
    }

    function test_flippedProofWordHitsInputCheck() public {
        uint256[24] memory w = abi.decode(proof, (uint256[24]));
        w[5] ^= 1;
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK, rootC, publicValues, abi.encode(w));
    }

    function test_swappedG1PointsReachPairingAndFail() public {
        uint256[24] memory w = abi.decode(proof, (uint256[24]));
        (w[0], w[1], w[2], w[3]) = (w[2], w[3], w[0], w[1]);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        adapter.verify(programVK, rootC, publicValues, abi.encode(w));
    }
}
