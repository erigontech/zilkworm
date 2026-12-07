// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZilkwormProofSystem} from "../src/ZilkwormProofSystem.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {PublicValuesV1} from "../src/PublicValuesV1.sol";
import {IProofSystem} from "../src/eez/IProofSystem.sol";

contract Form {
    function form(bytes calldata s) external pure returns (bytes memory) {
        return PublicValuesV1.toVerifierForm(s);
    }
}

contract ZilkwormProofSystemTest is Test {
    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 constant WORD0 = "GNL3-MOCK-PROOF-V1";
    bytes32 constant VK = keccak256("zilkworm-eez-guest");
    bytes32 constant ROOTC = keccak256("rootc");

    MockZiskVerifier mock;
    ZilkwormProofSystem ps;

    function setUp() public {
        mock = new MockZiskVerifier();
        ps = new ZilkwormProofSystem(IZkProgramVerifier(address(mock)), VK, ROOTC);
    }

    function _proof(bytes32 h) internal view returns (bytes memory) {
        uint256 d = uint256(sha256(abi.encodePacked(VK, ps.publicValues(h), ROOTC))) % R;
        uint256[24] memory p;
        p[0] = uint256(WORD0);
        p[1] = d;
        return abi.encode(p);
    }

    function test_acceptsMatching() public view {
        bytes32 h = keccak256("batch");
        assertTrue(ps.verify(_proof(h), h));
    }

    function test_wrongHash() public view {
        assertFalse(ps.verify(_proof(keccak256("a")), keccak256("b")));
    }

    function test_tamperedProof() public view {
        bytes32 h = keccak256("batch");
        bytes memory p = _proof(h);
        p[40] = bytes1(uint8(p[40]) ^ 1);
        assertFalse(ps.verify(p, h));
        p = _proof(h);
        p[767] = 0x01;
        assertFalse(ps.verify(p, h));
    }

    function test_wrongLength() public view {
        bytes32 h = keccak256("batch");
        bytes memory p = _proof(h);
        assertFalse(ps.verify(abi.encodePacked(p, bytes1(0)), h));
        assertFalse(ps.verify(new bytes(0), h));
        assertFalse(ps.verify(new bytes(767), h));
    }

    function test_wrongPinnedKeys() public {
        bytes32 h = keccak256("batch");
        ZilkwormProofSystem other = new ZilkwormProofSystem(IZkProgramVerifier(address(mock)), ~VK, ROOTC);
        assertFalse(other.verify(_proof(h), h));
    }

    function test_immutables() public view {
        assertEq(address(ps.verifier()), address(mock));
        assertEq(ps.programVK(), VK);
        assertEq(ps.rootC(), ROOTC);
    }

    function test_layoutKnownVector() public view {
        bytes32 h = 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
        bytes memory pv = ps.publicValues(h);
        assertEq(pv.length, 512);
        assertEq(ps.SCHEMA(), 0x455A5631);
        assertEq(bytes8(abi.encodePacked(pv[0], pv[1], pv[2], pv[3], pv[4], pv[5], pv[6], pv[7])), bytes8(0x31565a4500000000));
        assertEq(uint8(pv[312]), 0);
        assertEq(uint8(pv[315]), 3);
        assertEq(uint8(pv[320]), 4);
        assertEq(uint8(pv[323]), 7);
        assertEq(uint8(pv[368]), 28);
        assertEq(uint8(pv[371]), 31);
        for (uint256 i = 0; i < 512; i++) {
            if (i < 4 || (i >= 312 && i < 376 && i % 8 < 4)) continue;
            assertEq(uint8(pv[i]), 0);
        }
    }

    /// Same vector as eez_prover's MockProducer.MatchesSolidityForm.
    function test_mockDigestVector() public view {
        bytes32 h = 0x99ab5c82dd445290f2d91fe5fed3694cc74a1f9d91e0c85406d658b30ae1df8c;
        uint256 d = uint256(sha256(abi.encodePacked(VK, ps.publicValues(h), ROOTC))) % R;
        assertEq(d, 0x0ac862d2856f245e4735b776b0f0838d341b6206db761ee4953ce3d6084d9f46);
    }

    /// EEZ stream: schema in slot 0, hash at bytes 156..187.
    function _eezStream(bytes32 h) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes4(0x31565a45), new bytes(152), h, new bytes(68));
    }

    function testFuzz_layoutMatchesStreamForm(bytes32 h) public {
        Form f = new Form();
        assertEq(f.form(_eezStream(h)), ps.publicValues(h));
    }

    /// A Gnosis range stream (schema 0x474E5631) is never the frame of any hash.
    function testFuzz_gnosisFrameNeverMatches(bytes32 h, bytes32 a, bytes32 t) public {
        Form f = new Form();
        bytes memory g = abi.encodePacked(bytes4(0x31564e47), uint64(0x6400000000000000), new bytes(8), a, new bytes(64), t);
        g = abi.encodePacked(g, new bytes(256 - g.length));
        assertTrue(keccak256(f.form(g)) != keccak256(ps.publicValues(h)));
    }

    function testFuzz_otherHashRejected(bytes32 a, bytes32 b) public view {
        vm.assume(a != b);
        assertFalse(ps.verify(_proof(a), b));
    }
}
