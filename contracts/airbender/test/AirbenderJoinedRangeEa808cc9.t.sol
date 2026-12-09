// SPDX-License-Identifier: Apache-2.0
pragma solidity =0.8.38;

import {Test, console2} from "forge-std/Test.sol";
import {GkrWhirVerifier} from "../src/GkrWhirVerifier.sol";
import {AirbenderNullRegistry} from "../../src/AirbenderNullRegistry.sol";
import {AirbenderVerifierAdapter} from "../../src/AirbenderVerifierAdapter.sol";

/// Live range proof of guest program ea808cc9, joined in-proof from two 5-block batch proofs (GPU), through the plain adapter.
contract AirbenderJoinedRangeEa808cc9Test is Test {
    string constant FIXTURE = "airbender/test/fixtures/joined_range_ea808cc9.json";
    /// Aggregated recursion chain hash of the rollup guest program ea808cc9 with the frame join.
    bytes32 constant JOINED = 0x060bc8877e95d9bbc53b4a9de7a5336307b05e5a3174f57346321a413d8cd454;
    /// Joined key of the replaced guest program b7afee01.
    bytes32 constant UNJOINED = 0x940cc9d174efb2811346c8d98f6b9131a57fdd8a365ee2e03a7a44fb652679df;
    bytes32 constant SINGLE = 0x0b6ee826bec5a4d6d6bf47fbbbb52389f9a4c7943f99bc5e73d46751100b6708;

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
