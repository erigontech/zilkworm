// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {ZilkwormProofSystem} from "../src/ZilkwormProofSystem.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";

/// @notice Local deploy. Env: PROGRAM_VK, ROOTC, VERIFIER (optional; mock on chain 31337 when unset).
contract DeployZilkwormProofSystem is Script {
    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function run() external {
        address verifier = vm.envOr("VERIFIER", address(0));
        bytes32 vk = vm.envBytes32("PROGRAM_VK");
        bytes32 rootC = vm.envBytes32("ROOTC");
        vm.startBroadcast();
        if (verifier == address(0)) {
            require(block.chainid == 31337, "mock verifier only on chain 31337");
            verifier = address(new MockZiskVerifier());
        }
        ZilkwormProofSystem ps = new ZilkwormProofSystem(IZkProgramVerifier(verifier), vk, rootC);
        vm.stopBroadcast();
        console.log("VERIFIER=%s", verifier);
        console.log("ZILKWORM_PROOF_SYSTEM=%s", address(ps));

        if (verifier.code.length != 0 && block.chainid == 31337) {
            bytes32 h = keccak256("anvil-smoke");
            uint256[24] memory p;
            p[0] = uint256(bytes32("GNL3-MOCK-PROOF-V1"));
            p[1] = uint256(sha256(abi.encodePacked(vk, ps.publicValues(h), rootC))) % R;
            require(ps.verify(abi.encode(p), h), "smoke: verify rejected");
            require(!ps.verify(abi.encode(p), bytes32(uint256(h) ^ 1)), "smoke: wrong hash accepted");
            console.log("SMOKE=ok");
        }
    }
}
