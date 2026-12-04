// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";

/// @notice Local anvil deploy; env per deploy_zisk_verifier.sh.
contract DeployZiskVerifier is Script {
    uint256 public constant LOCAL_CHAIN_ID = 31337;
    string public constant KIND_MOCK = "mock";

    error NotLocalChain(uint256 chainId);
    error RootCMismatch(bytes32 keysJson, bytes32 verifier);
    error VersionMismatch(string expected, string verifier);

    struct Config {
        bool mock;
        uint64 chainId;
        bytes32 leafProgramVK;
        bytes32 leafRootC;
        bytes32 recurserVK;
        address poster;
        uint64 anchorNumber;
        bytes32 anchorHash;
        bytes32 anchorStateRoot;
        string ziskVersion; // "v1.4.0-alpha"; empty skips the check
    }

    struct Deployment {
        address ziskVerifier;
        address verifier;
        address rangeVerifier;
    }

    function run() external {
        Config memory c = configFromEnv();
        vm.startBroadcast();
        Deployment memory d = deploy(c);
        vm.stopBroadcast();
        console.log("VERIFIER=%s", d.verifier);
        console.log("RANGE_VERIFIER=%s", d.rangeVerifier);
        string memory out = vm.envOr("DEPLOY_OUT", string("deployments/zisk_verifier.json"));
        vm.createDir("deployments", true);
        vm.writeJson(toJson(c, d), out);
        console.log("DEPLOYMENT_JSON=%s", out);
    }

    function configFromEnv() public view returns (Config memory c) {
        string memory kind = vm.envOr("VERIFIER_KIND", string("zisk"));
        c.mock = keccak256(bytes(kind)) == keccak256("mock");
        require(c.mock || keccak256(bytes(kind)) == keccak256("zisk"), "VERIFIER_KIND must be zisk or mock");
        c.chainId = uint64(vm.envOr("CHAIN_ID", uint256(10200)));
        string memory k = vm.readFile(vm.envString("KEYS_JSON"));
        c.leafProgramVK = vm.parseJsonBytes32(k, ".leafProgramVK");
        c.leafRootC = vm.parseJsonBytes32(k, ".leafRootC");
        c.recurserVK = vm.parseJsonBytes32(k, ".recurserVK");
        c.poster = vm.envAddress("POSTER");
        c.anchorNumber = uint64(vm.envUint("ANCHOR_NUMBER"));
        c.anchorHash = vm.envBytes32("ANCHOR_HASH");
        c.anchorStateRoot = vm.envBytes32("ANCHOR_STATE_ROOT");
        c.ziskVersion = vm.envOr("ZISK_VERSION_TAG", string(""));
    }

    function deploy(Config memory c) public returns (Deployment memory d) {
        if (block.chainid != LOCAL_CHAIN_ID) revert NotLocalChain(block.chainid);
        if (c.mock) {
            d.verifier = address(new MockZiskVerifier());
        } else {
            ZiskVerifier z = new ZiskVerifier();
            if (z.getRootCVadcopFinal() != c.leafRootC) revert RootCMismatch(c.leafRootC, z.getRootCVadcopFinal());
            if (bytes(c.ziskVersion).length != 0 && keccak256(bytes(z.VERSION())) != keccak256(bytes(c.ziskVersion))) {
                revert VersionMismatch(c.ziskVersion, z.VERSION());
            }
            d.ziskVerifier = address(z);
            d.verifier = address(new ZiskVerifierAdapter(address(z)));
        }
        d.rangeVerifier = address(
            new GnosisRangeVerifier(
                c.chainId,
                c.leafProgramVK,
                c.leafRootC,
                c.recurserVK,
                IZkProgramVerifier(d.verifier),
                c.poster,
                c.anchorNumber,
                c.anchorHash,
                c.anchorStateRoot
            )
        );
    }

    /// @notice The adapter's proofSystem() tag as a string, e.g. zisk-pilfflonk-blake3-v1.4.0.
    function kind(address verifier) public view returns (string memory) {
        bytes32 t = IZkProgramVerifier(verifier).proofSystem();
        uint256 n;
        while (n < 32 && t[n] != 0) n++;
        bytes memory out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = t[i];
        }
        return string(out);
    }

    function toJson(Config memory c, Deployment memory d) public returns (string memory) {
        string memory o = "deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeUint(o, "sourceChainId", c.chainId);
        vm.serializeString(o, "verifierKind", c.mock ? KIND_MOCK : kind(d.verifier));
        vm.serializeAddress(o, "verifier", d.verifier);
        vm.serializeAddress(o, "ziskVerifier", d.ziskVerifier);
        vm.serializeAddress(o, "rangeVerifier", d.rangeVerifier);
        vm.serializeAddress(o, "poster", c.poster);
        vm.serializeBytes32(o, "leafProgramVK", c.leafProgramVK);
        vm.serializeBytes32(o, "leafRootC", c.leafRootC);
        vm.serializeBytes32(o, "recurserVK", c.recurserVK);
        string memory a = "anchor";
        vm.serializeUint(a, "number", c.anchorNumber);
        vm.serializeBytes32(a, "hash", c.anchorHash);
        a = vm.serializeBytes32(a, "stateRoot", c.anchorStateRoot);
        return vm.serializeString(o, "anchor", a);
    }
}
