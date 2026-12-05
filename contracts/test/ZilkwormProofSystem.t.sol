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
        assertEq(bytes8(abi.encodePacked(pv[0], pv[1], pv[2], pv[3], bytes4(0))), bytes8(0x0001020300000000));
        assertEq(uint8(pv[8]), 4);
        assertEq(uint8(pv[11]), 7);
        assertEq(uint8(pv[12]), 0);
        assertEq(uint8(pv[56]), 28);
        assertEq(uint8(pv[59]), 31);
        for (uint256 i = 60; i < 512; i++) {
            assertEq(uint8(pv[i]), 0);
        }
    }

    function testFuzz_layoutMatchesStreamForm(bytes32 h) public {
        Form f = new Form();
        assertEq(f.form(abi.encodePacked(h, new bytes(224))), ps.publicValues(h));
    }

    function testFuzz_otherHashRejected(bytes32 a, bytes32 b) public view {
        vm.assume(a != b);
        assertFalse(ps.verify(_proof(a), b));
    }
}
