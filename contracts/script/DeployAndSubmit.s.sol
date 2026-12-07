// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";

/// @notice Local deployment and submission. Env: VERIFIER (optional), POSTER, PROGRAM_VK, ROOT_C,
/// RECURSER_VK, CHAIN_ID (default 10200 Chiado; 100 Gnosis), VECTOR_FILE (submitVectorBlockProof only), and either ANCHOR_JSON (file with number, hash, stateRoot) or
/// ANCHOR_NUMBER, ANCHOR_HASH, ANCHOR_STATE_ROOT.
contract DeployAndSubmit is Script {
    string constant VECTORS = "../rollup/vectors/public_values_v1.json";

    function run() external {
        address verifier = vm.envOr("VERIFIER", address(0));
        uint64 anchorNumber;
        bytes32 anchorHash;
        bytes32 anchorRoot;
        if (vm.envExists("ANCHOR_JSON")) {
            string memory a = vm.readFile(vm.envString("ANCHOR_JSON"));
            anchorNumber = uint64(vm.parseJsonUint(a, ".number"));
            anchorHash = vm.parseJsonBytes32(a, ".hash");
            anchorRoot = vm.parseJsonBytes32(a, ".stateRoot");
        } else {
            anchorNumber = uint64(vm.envUint("ANCHOR_NUMBER"));
            anchorHash = vm.envBytes32("ANCHOR_HASH");
            anchorRoot = vm.envBytes32("ANCHOR_STATE_ROOT");
        }
        vm.startBroadcast();
        if (verifier == address(0)) {
            require(block.chainid == 31337, "mock verifier only on chain 31337");
            verifier = address(new MockZiskVerifier());
        }
        GnosisRangeVerifier g = new GnosisRangeVerifier(
            uint64(vm.envOr("CHAIN_ID", uint256(10200))),
            vm.envBytes32("PROGRAM_VK"),
            vm.envBytes32("ROOT_C"),
            vm.envBytes32("RECURSER_VK"),
            IZkProgramVerifier(verifier),
            vm.envAddress("POSTER"),
            anchorNumber,
            anchorHash,
            anchorRoot
        );
        vm.stopBroadcast();
        console.log("VERIFIER=%s", verifier);
        console.log("RANGE_VERIFIER=%s", address(g));
    }

    /// @notice Submits RANGE_VERIFIER <- CALLDATA_JSON {publicValues, proofBytes or proof[N], isAggregate}.
    function submitJson() external {
        string memory j = vm.readFile(vm.envString("CALLDATA_JSON"));
        bytes memory proof = vm.keyExistsJson(j, ".proofBytes")
            ? vm.parseJsonBytes(j, ".proofBytes")
            : _words(vm.parseJsonBytes32Array(j, ".proof"));
        _submit(vm.parseJsonBytes(j, ".publicValues"), proof, vm.parseJsonBool(j, ".isAggregate"));
    }

    /// @notice Submits block proof VECTOR_BLOCK_PROOF (index) of the shared vector file with its mock proof.
    function submitVectorBlockProof() external {
        string memory j = vm.readFile(vm.envOr("VECTOR_FILE", VECTORS));
        string memory b = string.concat(".block_proofs[", vm.toString(vm.envUint("VECTOR_BLOCK_PROOF")), "].");
        _submit(
            vm.parseJsonBytes(j, string.concat(b, "stream_hex")),
            _words(vm.parseJsonBytes32Array(j, string.concat(b, "mock_proof_words.program_pair"))),
            false
        );
    }

    /// @notice abi.encode(bytes32[N]) of any length: 24 mock, 69 poseidon1, 211 blake3.
    function _words(bytes32[] memory w) internal pure returns (bytes memory p) {
        require(w.length > 0, "empty proof");
        for (uint256 i = 0; i < w.length; i++) {
            p = bytes.concat(p, w[i]);
        }
    }

    function _submit(bytes memory publicValues, bytes memory proof, bool isAggregate) internal {
        require(proof.length % 32 == 0, "proof is not whole words");
        GnosisRangeVerifier g = GnosisRangeVerifier(vm.envAddress("RANGE_VERIFIER"));
        vm.startBroadcast();
        g.submitRange(publicValues, proof, isAggregate);
        vm.stopBroadcast();
        console.log("terminalNumber=%s", uint256(g.terminalNumber()));
    }
}
