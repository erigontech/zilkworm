// SPDX-License-Identifier: Apache-2.0
pragma solidity =0.8.38;

import {Test, console2} from "forge-std/Test.sol";
import {GkrWhirVerifier} from "../src/GkrWhirVerifier.sol";
import {AirbenderNullRegistry} from "../../src/AirbenderNullRegistry.sol";
import {AirbenderVerifierAdapter} from "../../src/AirbenderVerifierAdapter.sol";

/// Real range proof joined in-proof from two 5-block batch proofs (GPU), through the plain adapter.
contract AirbenderJoinedRangeB7afee01Test is Test {
    string constant FIXTURE = "airbender/test/fixtures/joined_range.json";
    /// Aggregated recursion chain hash of the rollup guest program b7afee01 with the frame join.
    bytes32 constant JOINED = 0x940cc9d174efb2811346c8d98f6b9131a57fdd8a365ee2e03a7a44fb652679df;
    /// Aggregated key without the join (keccak of both batch digests).
    bytes32 constant UNJOINED = 0xda50dcc5179a301c3d93a1604f6fb99c06d7857a31297208941101111da9d231;
    bytes32 constant SINGLE = 0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a;

    GkrWhirVerifier wrap;
    AirbenderVerifierAdapter adapter;
    bytes pv;
    bytes proof;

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
        adapter = new AirbenderVerifierAdapter(address(wrap));
        string memory j = vm.readFile(FIXTURE);
        pv = vm.parseJsonBytes(j, ".publicValues");
        proof = vm.parseJsonBytes(j, ".proof");
        assertEq(vm.parseJsonBytes32(j, ".auxInput"), JOINED);
    }

    function _form(bytes memory s) internal pure returns (bytes memory f) {
        f = new bytes(512);
        for (uint256 i = 0; i < 256; i++) {
            f[(i / 4) * 8 + (i % 4)] = s[i];
        }
    }

    function test_realJoinedProofVerifies() public view {
        bytes32 root = address(wrap).codehash;
        uint256 g = gasleft();
        adapter.verify(JOINED, root, _form(pv), proof);
        console2.log("adapter verify gas", g - gasleft());
    }

    function test_wrapReportsTheRangeStatement() public {
        (bool ok, bytes memory ret) = address(wrap).call(proof);
        assertTrue(ok);
        assertEq(ret, abi.encode(keccak256(pv), JOINED));
    }

    function test_otherKeysRejected() public {
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.ProgramMismatch.selector);
        adapter.verify(UNJOINED, root, _form(pv), proof);
        vm.expectRevert(AirbenderVerifierAdapter.ProgramMismatch.selector);
        adapter.verify(SINGLE, root, _form(pv), proof);
    }

    function test_otherRangeRejected() public {
        bytes memory f = _form(pv);
        f[8 * 21] ^= 0x01;
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.PublicValuesMismatch.selector);
        adapter.verify(JOINED, root, f, proof);
    }

    function test_batchStatementsRejected() public {
        string memory j = vm.readFile(FIXTURE);
        bytes32 root = address(wrap).codehash;
        for (uint256 i = 0; i < 2; i++) {
            bytes memory b = vm.parseJsonBytes(j, string.concat(".batchPublicValues[", vm.toString(i), "]"));
            vm.expectRevert(AirbenderVerifierAdapter.PublicValuesMismatch.selector);
            adapter.verify(JOINED, root, _form(b), proof);
        }
    }

    function test_tamperedWrapRejected() public {
        bytes memory bad = bytes.concat(proof);
        bad[bad.length / 3] ^= 0x01;
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.ProofRejected.selector);
        adapter.verify(JOINED, root, _form(pv), bad);
    }
}
