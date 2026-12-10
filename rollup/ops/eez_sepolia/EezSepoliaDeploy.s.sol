// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Zilkworm Authors
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {EEZ} from "eez-core-protocol/src/EEZ.sol";
import {Rollup} from "eez-core-protocol/src/rollupContract/Rollup.sol";
import {deployRollup} from "eez-core-protocol/deployment/RollupDeployment.sol";

/// @notice EEZ registry and rollup manager for a 2 of 2 Zilkworm rollup, signed by PRIVATE_KEY from the env.
/// Copied into the pinned EEZ contracts/script directory by deploy.sh. No ECDSA proof system is deployed.
contract EezSepoliaDeploy is Script {
    function registry(address recovery) external {
        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        EEZ eez = new EEZ(recovery);
        vm.stopBroadcast();
        console.log("EEZ=%s", address(eez));
    }

    /// Manager starts empty at threshold 2, so nothing settles before both systems are added.
    function rollup(address eez, bytes32 initialBlockHash, address zisk, address airbender, bytes32 vkey) external {
        address owner = vm.addr(vm.envUint("PRIVATE_KEY"));
        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        Rollup r = deployRollup(eez, owner, 2, new address[](0), new bytes32[](0));
        uint64 rollupId = EEZ(eez).registerRollup(address(r), initialBlockHash);
        r.addProofSystem(zisk, vkey);
        r.addProofSystem(airbender, vkey);
        r.setThreshold(2);
        vm.stopBroadcast();
        console.log("ROLLUP_CONTRACT=%s", address(r));
        console.log("L2_ROLLUP_ID=%s", rollupId);
    }

    /// Gnosis rollup manager at threshold 2; its two proof systems are added by contracts/script/GnosisEez.s.sol.
    function gnosisRollup(address eez, bytes32 initialRoot) external {
        address owner = vm.addr(vm.envUint("PRIVATE_KEY"));
        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        Rollup r = deployRollup(eez, owner, 2, new address[](0), new bytes32[](0));
        uint64 rollupId = EEZ(eez).registerRollup(address(r), initialRoot);
        vm.stopBroadcast();
        console.log("ROLLUP_CONTRACT=%s", address(r));
        console.log("ROLLUP_ID=%s", rollupId);
    }
}
