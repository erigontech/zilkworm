// SPDX-License-Identifier: Apache-2.0
pragma solidity =0.8.38;

import {Test, console2} from "forge-std/Test.sol";
import {GkrWhirVerifier} from "../src/GkrWhirVerifier.sol";
import {AirbenderNullRegistry} from "../../src/AirbenderNullRegistry.sol";
import {AirbenderVerifierAdapter} from "../../src/AirbenderVerifierAdapter.sol";

/// Upstream's own wrap proof through the vendored verifier and the adapter.
contract AirbenderWrapTest is Test {
    uint256 constant EIP170 = 24_576;

    GkrWhirVerifier verifier;
    AirbenderVerifierAdapter adapter;
    address setup;
    bytes32 publicInput;
    bytes32 auxInput;

    function setUp() public {
        string memory manifest = vm.readFile("airbender/setup.json");
        bytes memory init = vm.parseJsonBytes(manifest, ".contract.initcode");
        address s;
        assembly ("memory-safe") {
            s := create(0, add(init, 32), mload(init))
        }
        require(s != address(0), "setup deployment failed");
        setup = s;
        assertEq(setup.codehash, vm.parseJsonBytes32(manifest, ".contract.runtime_hash"));
        uint32 finalPc = uint32(vm.parseJsonUint(manifest, ".final_pc"));
        verifier = new GkrWhirVerifier(address(new AirbenderNullRegistry()), setup, setup.codehash, finalPc);
        adapter = new AirbenderVerifierAdapter(address(verifier));
        bytes memory mark =
            vm.parseBytes(string.concat("0x", vm.readFile("airbender/test/fixtures/verified_mark.hex")));
        (publicInput, auxInput) = abi.decode(mark, (bytes32, bytes32));
    }

    function _proof() internal view returns (bytes memory) {
        return vm.parseBytes(string.concat("0x", vm.readFile("airbender/test/fixtures/single_tx_calldata.hex")));
    }

    function test_upstreamProofVerifies() public {
        bytes memory calldata_ = _proof();
        uint256 g = gasleft();
        (bool ok, bytes memory ret) = address(verifier).call(calldata_);
        g -= gasleft();
        assertTrue(ok, "upstream proof rejected");
        assertEq(ret, abi.encode(publicInput, auxInput));
        console2.log("calldata bytes", calldata_.length);
        console2.log("verify gas (execution, no intrinsic)", g);
    }

    function test_upstreamProofVerifiesUnderStaticcall() public view {
        bytes memory calldata_ = _proof();
        uint256 g = gasleft();
        (bool ok, bytes memory ret) = address(verifier).staticcall(calldata_);
        g -= gasleft();
        console2.log("staticcall verify gas", g);
        assertTrue(ok, "staticcall rejected");
        assertEq(ret, abi.encode(publicInput, auxInput));
    }

    function test_tamperedProofRejected() public {
        bytes memory bad = _proof();
        bad[bad.length / 2] ^= 0x01;
        (bool ok,) = address(verifier).call(bad);
        assertFalse(ok);
        bad = _proof();
        bad[100] ^= 0x01;
        (ok,) = address(verifier).call(bad);
        assertFalse(ok);
    }

    function test_adapterBindsProgramThenStatement() public {
        bytes memory calldata_ = _proof();
        bytes memory form = new bytes(512);
        bytes32 root = address(verifier).codehash;
        vm.expectRevert(AirbenderVerifierAdapter.PublicValuesMismatch.selector);
        adapter.verify(auxInput, root, form, calldata_);
        vm.expectRevert(AirbenderVerifierAdapter.ProgramMismatch.selector);
        adapter.verify(bytes32(uint256(auxInput) ^ 1), root, form, calldata_);
        vm.expectRevert(AirbenderVerifierAdapter.WrapVerifierMismatch.selector);
        adapter.verify(auxInput, bytes32(0), form, calldata_);
        bytes memory bad = _proof();
        bad[bad.length / 2] ^= 0x01;
        vm.expectRevert(AirbenderVerifierAdapter.ProofRejected.selector);
        adapter.verify(auxInput, root, form, bad);
    }

    function test_adapterGas() public view {
        bytes memory calldata_ = _proof();
        bytes memory form = new bytes(512);
        bytes32 root = address(verifier).codehash;
        uint256 g = gasleft();
        try adapter.verify(auxInput, root, form, calldata_) {} catch {}
        g -= gasleft();
        console2.log("adapter verify gas up to the statement check", g);
    }

    function test_sizes() public view {
        console2.log("verifier runtime bytes", address(verifier).code.length);
        console2.log("setup data runtime bytes", setup.code.length);
        console2.log("adapter runtime bytes", address(adapter).code.length);
        assertLe(address(verifier).code.length, EIP170);
        assertLe(setup.code.length, EIP170);
        assertLe(address(adapter).code.length, EIP170);
    }
}
