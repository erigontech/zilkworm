// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {DeployZiskVerifier} from "../script/DeployZiskVerifier.s.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";
import {UpstreamPilfflonkFixture} from "./UpstreamPilfflonkFixture.sol";

contract DeployZiskVerifierTest is UpstreamPilfflonkFixture {
    string constant VERSION = "v1.4.0-alpha";
    bytes32 constant KIND = "zisk-pilfflonk-blake3-v1.4.0";

    string constant VECTORS = "../rollup/vectors/public_values_v1.json";

    DeployZiskVerifier s;
    string vec;

    function setUp() public {
        _loadUpstreamFixture();
        s = new DeployZiskVerifier();
        vec = vm.readFile(VECTORS);
    }

    function _vectorConfig() internal view returns (DeployZiskVerifier.Config memory c) {
        c.chainId = uint64(vm.parseJsonUint(vec, ".constants.chain_id"));
        c.leafProgramVK = vm.parseJsonBytes32(vec, ".constants.example_keys.leaf_program_vk");
        c.leafRootC = vm.parseJsonBytes32(vec, ".constants.example_keys.root_c_vadcop_final");
        c.recurserVK = vm.parseJsonBytes32(vec, ".constants.example_keys.recurser_vk");
        c.poster = address(this);
        c.anchorNumber = uint64(vm.parseJsonUint(vec, ".leaves[0].fields.anchor_number"));
        c.anchorHash = vm.parseJsonBytes32(vec, ".leaves[0].fields.anchor_hash");
        c.anchorStateRoot = vm.parseJsonBytes32(vec, ".leaves[0].fields.anchor_state_root");
    }

    function test_deploysRealVerifier() public {
        DeployZiskVerifier.Config memory c = _vectorConfig();
        DeployZiskVerifier.Deployment memory d = s.deploy(c);
        assertEq(ZiskVerifier(d.ziskVerifier).VERSION(), VERSION);
        assertEq(ZiskVerifier(d.ziskVerifier).getRootCVadcopFinal(), ROOT_C);
        assertEq(address(ZiskVerifierAdapter(d.verifier).zisk()), d.ziskVerifier);
        assertEq(IZkProgramVerifier(d.verifier).proofSystem(), KIND);
        GnosisRangeVerifier g = GnosisRangeVerifier(d.rangeVerifier);
        assertEq(address(g.verifier()), d.verifier);
        assertEq(g.proofSystem(), KIND);
        assertEq(g.leafProgramVK(), c.leafProgramVK);
        assertEq(g.leafRootC(), c.leafRootC);
        assertEq(g.recurserVK(), c.recurserVK);
        assertEq(g.terminalNumber(), c.anchorNumber);
    }

    function test_upstreamFixtureAcceptedThroughDeployedAdapter() public {
        DeployZiskVerifier.Config memory c = _vectorConfig();
        c.leafProgramVK = programVK;
        DeployZiskVerifier.Deployment memory d = s.deploy(c);
        IZkProgramVerifier(d.verifier).verify(programVK, rootC, publicValues, proof);
    }

    function test_garbageProofSubmitReverts() public {
        DeployZiskVerifier.Deployment memory d = s.deploy(_vectorConfig());
        bytes memory stream = vm.parseJsonBytes(vec, ".leaves[0].stream_hex");
        bytes32[211] memory words;
        for (uint256 i = 0; i < 211; i++) {
            words[i] = bytes32(uint256(keccak256(abi.encode(i))) % 1000003);
        }
        bytes memory garbage = abi.encode(words);
        GnosisRangeVerifier g = GnosisRangeVerifier(d.rangeVerifier);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(stream, garbage, false);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(stream, garbage, true);
    }

    function test_refusesNonLocalChain() public {
        DeployZiskVerifier.Config memory c = _vectorConfig();
        vm.chainId(10200);
        vm.expectRevert(abi.encodeWithSelector(DeployZiskVerifier.NotLocalChain.selector, uint256(10200)));
        s.deploy(c);
        c.mock = true;
        vm.chainId(100);
        vm.expectRevert(abi.encodeWithSelector(DeployZiskVerifier.NotLocalChain.selector, uint256(100)));
        s.deploy(c);
    }

    function test_refusesRootCMismatch() public {
        DeployZiskVerifier.Config memory c = _vectorConfig();
        c.leafRootC = bytes32(uint256(c.leafRootC) ^ 1);
        vm.expectRevert(abi.encodeWithSelector(DeployZiskVerifier.RootCMismatch.selector, c.leafRootC, ROOT_C));
        s.deploy(c);
    }

    function test_refusesVersionMismatch() public {
        DeployZiskVerifier.Config memory c = _vectorConfig();
        c.ziskVersion = "v1.3.2-alpha";
        vm.expectRevert(abi.encodeWithSelector(DeployZiskVerifier.VersionMismatch.selector, c.ziskVersion, VERSION));
        s.deploy(c);
        c.ziskVersion = VERSION;
        s.deploy(c);
    }

    function test_mockKind() public {
        DeployZiskVerifier.Config memory c = _vectorConfig();
        c.mock = true;
        DeployZiskVerifier.Deployment memory d = s.deploy(c);
        assertEq(d.ziskVerifier, address(0));
        assertEq(GnosisRangeVerifier(d.rangeVerifier).proofSystem(), bytes32("mock"));
    }

    function test_runFromEnvWritesDeploymentJson() public {
        DeployZiskVerifier.Config memory c = _vectorConfig();
        string memory keys = "deployments/test_keys.json";
        string memory out = "deployments/test_deployment.json";
        vm.createDir("deployments", true);
        vm.writeFile(
            keys,
            string.concat(
                '{"zisk":"1.4.0-alpha","hash":"blake3","snark":"pilfflonk","leafElfSha256":"0x00","leafProgramVK":"',
                vm.toString(c.leafProgramVK),
                '","leafRootC":"',
                vm.toString(c.leafRootC),
                '","recurserVK":"',
                vm.toString(c.recurserVK),
                '"}'
            )
        );
        vm.setEnv("KEYS_JSON", keys);
        vm.setEnv("DEPLOY_OUT", out);
        vm.setEnv("VERIFIER_KIND", "zisk");
        vm.setEnv("CHAIN_ID", vm.toString(uint256(c.chainId)));
        vm.setEnv("POSTER", vm.toString(c.poster));
        vm.setEnv("ANCHOR_NUMBER", vm.toString(uint256(c.anchorNumber)));
        vm.setEnv("ANCHOR_HASH", vm.toString(c.anchorHash));
        vm.setEnv("ANCHOR_STATE_ROOT", vm.toString(c.anchorStateRoot));
        vm.setEnv("ZISK_VERSION_TAG", VERSION);
        s.run();
        string memory j = vm.readFile(out);
        assertEq(vm.parseJsonString(j, ".verifierKind"), "zisk-pilfflonk-blake3-v1.4.0");
        assertEq(vm.parseJsonUint(j, ".chainId"), 31337);
        assertEq(vm.parseJsonUint(j, ".sourceChainId"), c.chainId);
        assertEq(vm.parseJsonUint(j, ".anchor.number"), c.anchorNumber);
        assertEq(vm.parseJsonBytes32(j, ".leafProgramVK"), c.leafProgramVK);
        GnosisRangeVerifier g = GnosisRangeVerifier(vm.parseJsonAddress(j, ".rangeVerifier"));
        assertEq(address(g.verifier()), vm.parseJsonAddress(j, ".verifier"));
        assertEq(g.recurserVK(), c.recurserVK);
        vm.removeFile(keys);
        vm.removeFile(out);
    }
}
