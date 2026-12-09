// SPDX-License-Identifier: Apache-2.0
pragma solidity =0.8.38;

import {Test, console2} from "forge-std/Test.sol";
import {GkrWhirVerifier} from "../src/GkrWhirVerifier.sol";
import {AirbenderNullRegistry} from "../../src/AirbenderNullRegistry.sol";
import {AirbenderBatchAdapter} from "../../src/AirbenderBatchAdapter.sol";
import {AirbenderVerifierAdapter} from "../../src/AirbenderVerifierAdapter.sol";

/// Real aggregated proofs of Gnosis 49701021..49701030 (two 5-block batches, GPU), through the batch adapter.
contract AirbenderBatchesTest is Test {
    string constant FIXTURE = "airbender/test/fixtures/batches_49701021_49701030.json";
    /// Aggregated recursion chain hash of the rollup guest program b7afee01.
    bytes32 constant AGGREGATED = 0xda50dcc5179a301c3d93a1604f6fb99c06d7857a31297208941101111da9d231;
    bytes32 constant SINGLE = 0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a;

    GkrWhirVerifier wrap;
    AirbenderBatchAdapter adapter;
    bytes pv;
    bytes proof;
    bytes other;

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
        adapter = new AirbenderBatchAdapter(address(wrap));
        string memory j = vm.readFile(FIXTURE);
        pv = vm.parseJsonBytes(j, ".publicValues");
        proof = vm.parseJsonBytes(j, ".proof");
        other = vm.parseJsonBytes(j, ".otherProof");
        assertEq(vm.parseJsonBytes32(j, ".auxInput"), AGGREGATED);
    }

    function _form(bytes memory s) internal pure returns (bytes memory f) {
        f = new bytes(512);
        for (uint256 i = 0; i < 256; i++) {
            f[(i / 4) * 8 + (i % 4)] = s[i];
        }
    }

    function _wrapPart(bytes memory p) internal pure returns (bytes memory w) {
        w = new bytes(p.length - 72);
        for (uint256 i = 0; i < w.length; i++) w[i] = p[72 + i];
    }

    function test_realAggregatedProofVerifies() public view {
        bytes memory f = _form(pv);
        bytes32 root = address(wrap).codehash;
        uint256 g = gasleft();
        adapter.verify(AGGREGATED, root, f, proof);
        console2.log("batch adapter verify gas", g - gasleft());
        adapter.verify(AGGREGATED, root, f, other);
    }

    function test_wrapReportsTheBatchDigest() public {
        (bool ok, bytes memory ret) = address(wrap).call(_wrapPart(proof));
        assertTrue(ok);
        bytes memory mid = new bytes(72);
        for (uint256 i = 0; i < 72; i++) mid[i] = proof[i];
        assertEq(ret, abi.encode(adapter.statementOf(_form(pv), mid), AGGREGATED));
    }

    function test_otherMidRejected() public {
        bytes memory bad = bytes.concat(proof);
        bad[0] ^= 0x01;
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderBatchAdapter.PublicValuesMismatch.selector);
        adapter.verify(AGGREGATED, root, _form(pv), bad);
    }

    function test_singleRangeKeyRejected() public {
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderBatchAdapter.ProgramMismatch.selector);
        adapter.verify(SINGLE, root, _form(pv), proof);
    }

    function test_otherRangeRejected() public {
        bytes memory f = _form(pv);
        f[8 * 21] ^= 0x01;
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderBatchAdapter.PublicValuesMismatch.selector);
        adapter.verify(AGGREGATED, root, f, proof);
    }

    function test_tamperedWrapRejected() public {
        bytes memory bad = bytes.concat(proof);
        bad[72 + bad.length / 3] ^= 0x01;
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderBatchAdapter.ProofRejected.selector);
        adapter.verify(AGGREGATED, root, _form(pv), bad);
    }

    function test_singleAdapterRejectsAggregatedProof() public {
        AirbenderVerifierAdapter single = new AirbenderVerifierAdapter(address(wrap));
        bytes32 root = address(wrap).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.ProgramMismatch.selector);
        single.verify(SINGLE, root, _form(pv), _wrapPart(proof));
    }
}
