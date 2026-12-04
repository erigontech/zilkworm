// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";

/// @notice Local deployment and submission. Env: VERIFIER (optional), POSTER, LEAF_VK, LEAF_ROOTC,
/// RECURSER_VK, CHAIN_ID (default 10200 Chiado; 100 Gnosis), VECTOR_FILE (submitVectorLeaf only), and either ANCHOR_JSON (file with number, hash, stateRoot) or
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
            vm.envBytes32("LEAF_VK"),
            vm.envBytes32("LEAF_ROOTC"),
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

    /// @notice Submits RANGE_VERIFIER <- CALLDATA_JSON {publicValues, proof[24], isAggregate}.
    function submitJson() external {
        string memory j = vm.readFile(vm.envString("CALLDATA_JSON"));
        _submit(
            vm.parseJsonBytes(j, ".publicValues"),
            _words(vm.parseJsonUintArray(j, ".proof")),
            vm.parseJsonBool(j, ".isAggregate")
        );
    }

    /// @notice Submits leaf VECTOR_LEAF (index) of the shared vector file with its mock proof.
    function submitVectorLeaf() external {
        string memory j = vm.readFile(vm.envOr("VECTOR_FILE", VECTORS));
        string memory b = string.concat(".leaves[", vm.toString(vm.envUint("VECTOR_LEAF")), "].");
        _submit(
            vm.parseJsonBytes(j, string.concat(b, "stream_hex")),
            _words(vm.parseJsonUintArray(j, string.concat(b, "mock_proof_words.leaf_pair"))),
            false
        );
    }

    function _words(uint256[] memory w) internal pure returns (uint256[24] memory p) {
        require(w.length == 24, "proof must have 24 words");
        for (uint256 i = 0; i < 24; i++) {
            p[i] = w[i];
        }
    }

    function _submit(bytes memory publicValues, uint256[24] memory proof, bool isAggregate) internal {
        GnosisRangeVerifier g = GnosisRangeVerifier(vm.envAddress("RANGE_VERIFIER"));
        vm.startBroadcast();
        g.submitRange(publicValues, abi.encode(proof), isAggregate);
        vm.stopBroadcast();
        console.log("terminalNumber=%s", uint256(g.terminalNumber()));
    }
}
