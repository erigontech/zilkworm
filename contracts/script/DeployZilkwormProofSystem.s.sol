// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {ZilkwormProofSystem} from "../src/ZilkwormProofSystem.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";
import {AirbenderNullRegistry} from "../src/AirbenderNullRegistry.sol";
import {AirbenderVerifierAdapter} from "../src/AirbenderVerifierAdapter.sol";

/// @notice Local deploy. Env: PROGRAM_VK, ROOTC, VERIFIER (optional; unset deploys the mock), REAL_ZISK=1 (deploy the ZisK verifier and adapter instead), ALLOW_MOCK=1 (mock off chain 31337).
/// AIRBENDER=1: the Airbender L1 wrap verifier stack and adapter instead (FOUNDRY_PROFILE=airbender forge build --skip test --skip script first); ROOTC is its code hash, required with VERIFIER. PRIVATE_KEY: broadcast key from the env.
contract DeployZilkwormProofSystem is Script {
    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function run() external {
        address verifier = vm.envOr("VERIFIER", address(0));
        bytes32 vk = vm.envBytes32("PROGRAM_VK");
        bool airbender = vm.envOr("AIRBENDER", uint256(0)) == 1;
        bytes32 rootC = airbender ? vm.envOr("ROOTC", bytes32(0)) : vm.envBytes32("ROOTC");
        require(!airbender || verifier == address(0) || rootC != bytes32(0), "ROOTC is the wrap verifier code hash");
        uint256 pk = vm.envOr("PRIVATE_KEY", uint256(0));
        if (pk != 0) vm.startBroadcast(pk);
        else vm.startBroadcast();
        bool deployedMock;
        if (verifier == address(0) && airbender) {
            string memory manifest = vm.readFile("airbender/setup.json");
            bytes memory init = vm.parseJsonBytes(manifest, ".contract.initcode");
            address setup;
            assembly ("memory-safe") {
                setup := create(0, add(init, 32), mload(init))
            }
            require(setup != address(0), "setup deployment failed");
            address wrap = deployCode(
                "out-airbender/GkrWhirVerifier.sol/GkrWhirVerifier.json",
                abi.encode(address(new AirbenderNullRegistry()), setup, setup.codehash, uint32(vm.parseJsonUint(manifest, ".final_pc")))
            );
            rootC = wrap.codehash;
            verifier = address(new AirbenderVerifierAdapter(wrap));
            console.log("AIRBENDER_WRAP_VERIFIER=%s", wrap);
            console.log("ROOTC=%s", vm.toString(rootC));
        } else if (verifier == address(0) && vm.envOr("REAL_ZISK", uint256(0)) == 1) {
            ZiskVerifier z = new ZiskVerifier();
            require(z.getRootCVadcopFinal() == rootC, "ROOTC differs from the verifier");
            verifier = address(new ZiskVerifierAdapter(address(z)));
        } else if (verifier == address(0)) {
            require(block.chainid == 31337 || vm.envOr("ALLOW_MOCK", uint256(0)) == 1, "mock verifier needs ALLOW_MOCK=1");
            verifier = address(new MockZiskVerifier());
            deployedMock = true;
        }
        ZilkwormProofSystem ps = new ZilkwormProofSystem(IZkProgramVerifier(verifier), vk, rootC);
        vm.stopBroadcast();
        console.log("VERIFIER=%s", verifier);
        console.log("ZILKWORM_PROOF_SYSTEM=%s", address(ps));

        if (deployedMock && block.chainid == 31337) {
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
