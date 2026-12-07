// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZiskVerifier} from "zisk/ZiskVerifier.sol";
import {GnosisRangeVerifier} from "../src/GnosisRangeVerifier.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {PublicValuesV1} from "../src/PublicValuesV1.sol";
import {ZiskVerifierAdapter} from "../src/ZiskVerifierAdapter.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";

contract PVHarness {
    function decode(bytes calldata s) external pure returns (PublicValuesV1.Range memory) {
        return PublicValuesV1.decode(s);
    }

    function form(bytes calldata s) external pure returns (bytes memory) {
        return PublicValuesV1.toVerifierForm(s);
    }
}

abstract contract VectorBase is Test {
    uint256 constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 constant WORD0 = "GNL3-MOCK-PROOF-V1";

    string internal constant CHIADO_VECTORS = "../rollup/vectors/public_values_v1.json";
    string internal constant GNOSIS_VECTORS = "../rollup/vectors/public_values_v1_gnosis.json";

    string internal vectorFile = CHIADO_VECTORS;
    uint64 internal ruleChainId = 10200;
    string internal json;
    bytes32 internal programVK;
    bytes32 internal rootC;
    bytes32 internal recurserVK;
    address internal constant POSTER = address(0xB0B);

    function _loadVectors() internal {
        json = vm.readFile(vectorFile);
        assertEq(uint64(vm.parseJsonUint(json, ".constants.chain_id")), ruleChainId);
        programVK = vm.parseJsonBytes32(json, ".constants.example_keys.program_vk");
        rootC = vm.parseJsonBytes32(json, ".constants.example_keys.root_c_vadcop_final");
        recurserVK = vm.parseJsonBytes32(json, ".constants.example_keys.recurser_vk");
        assertEq(vm.parseJsonBytes32(json, ".constants.mock_proof_word0"), WORD0);
    }

    function _count(string memory arr) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, string.concat(arr, "[", vm.toString(n), "]"))) n++;
    }

    function _blockProofPath(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".block_proofs[", vm.toString(i), "].", f);
    }

    function _foldPath(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".folds[", vm.toString(i), "].expected.", f);
    }

    function _stream(string memory path) internal view returns (bytes memory) {
        return vm.parseJsonBytes(json, path);
    }

    function _digest(bytes32 vk, bytes32 rc, bytes memory verifierForm) internal pure returns (bytes32) {
        return bytes32(uint256(sha256(abi.encodePacked(vk, verifierForm, rc))) % R);
    }

    function _words(bytes32 digest) internal pure returns (uint256[24] memory p) {
        p[0] = uint256(WORD0);
        p[1] = uint256(digest);
    }

    function _proof(bytes32 digest) internal pure returns (bytes memory) {
        return abi.encode(_words(digest));
    }

    function _blockProof(uint256 i) internal view returns (bytes memory) {
        return _proof(vm.parseJsonBytes32(json, _blockProofPath(i, "mock_digest.program_pair")));
    }

    function _foldProof(uint256 i) internal view returns (bytes memory) {
        return _proof(vm.parseJsonBytes32(json, _foldPath(i, "mock_digest.aggregate_pair")));
    }

    function _deploy(IZkProgramVerifier v) internal returns (GnosisRangeVerifier) {
        return new GnosisRangeVerifier(
            ruleChainId,
            programVK,
            rootC,
            recurserVK,
            v,
            POSTER,
            uint64(vm.parseJsonUint(json, ".block_proofs[0].fields.anchor_number")),
            vm.parseJsonBytes32(json, ".block_proofs[0].fields.anchor_hash"),
            vm.parseJsonBytes32(json, ".block_proofs[0].fields.anchor_state_root")
        );
    }
}

contract PublicValuesV1Test is VectorBase {
    PVHarness h;

    function setUp() public {
        _loadVectors();
        h = new PVHarness();
    }

    function _checkFields(bytes memory stream, string memory base) internal view {
        PublicValuesV1.Range memory r = h.decode(stream);
        assertEq(r.schema, uint32(vm.parseJsonUint(json, string.concat(base, "schema"))));
        assertEq(r.chainId, uint64(vm.parseJsonUint(json, string.concat(base, "chain_id"))));
        assertEq(r.anchorNumber, uint64(vm.parseJsonUint(json, string.concat(base, "anchor_number"))));
        assertEq(r.anchorHash, vm.parseJsonBytes32(json, string.concat(base, "anchor_hash")));
        assertEq(r.anchorStateRoot, vm.parseJsonBytes32(json, string.concat(base, "anchor_state_root")));
        assertEq(r.terminalNumber, uint64(vm.parseJsonUint(json, string.concat(base, "terminal_number"))));
        assertEq(r.terminalHash, vm.parseJsonBytes32(json, string.concat(base, "terminal_hash")));
        assertEq(r.terminalStateRoot, vm.parseJsonBytes32(json, string.concat(base, "terminal_state_root")));
    }

    function test_blockProofs() public view {
        uint256 n = _count(".block_proofs");
        assertEq(n, 10);
        for (uint256 i = 0; i < n; i++) {
            string memory name = vm.parseJsonString(json, _blockProofPath(i, "name"));
            bytes memory stream = _stream(_blockProofPath(i, "stream_hex"));
            bytes memory vf = _stream(_blockProofPath(i, "verifier_hex"));
            _checkFields(stream, string.concat(_blockProofPath(i, "fields"), "."));
            assertEq(h.form(stream), vf, name);
            bytes32 dl = vm.parseJsonBytes32(json, _blockProofPath(i, "mock_digest.program_pair"));
            bytes32 da = vm.parseJsonBytes32(json, _blockProofPath(i, "mock_digest.aggregate_pair"));
            assertEq(_digest(programVK, rootC, vf), dl, name);
            assertEq(_digest(recurserVK, recurserVK, vf), da, name);
            uint256[] memory wl = vm.parseJsonUintArray(json, _blockProofPath(i, "mock_proof_words.program_pair"));
            uint256[] memory wa = vm.parseJsonUintArray(json, _blockProofPath(i, "mock_proof_words.aggregate_pair"));
            uint256[24] memory pl = _words(dl);
            uint256[24] memory pa = _words(da);
            for (uint256 k = 0; k < 24; k++) {
                assertEq(wl[k], pl[k]);
                assertEq(wa[k], pa[k]);
            }
        }
    }

    function test_folds() public view {
        uint256 n = _count(".folds");
        assertEq(n, 9);
        for (uint256 i = 0; i < n; i++) {
            string memory name = vm.parseJsonString(json, string.concat(".folds[", vm.toString(i), "].name"));
            bytes memory stream = _stream(_foldPath(i, "stream_hex"));
            bytes memory vf = _stream(_foldPath(i, "verifier_hex"));
            PublicValuesV1.Range memory r = h.decode(stream);
            assertEq(r.schema, PublicValuesV1.SCHEMA);
            assertEq(h.form(stream), vf, name);
            bytes32 d = vm.parseJsonBytes32(json, _foldPath(i, "mock_digest.aggregate_pair"));
            assertEq(_digest(recurserVK, recurserVK, vf), d, name);
            uint256[] memory w = vm.parseJsonUintArray(json, _foldPath(i, "mock_proof_words.aggregate_pair"));
            uint256[24] memory p = _words(d);
            for (uint256 k = 0; k < 24; k++) {
                assertEq(w[k], p[k]);
            }
        }
    }

    function testFuzz_decodeNeverPanics(bytes calldata s) public view {
        try h.decode(s) {}
        catch (bytes memory err) {
            assertEq(err.length, 4);
            bytes4 sel = bytes4(err);
            assertTrue(
                sel == PublicValuesV1.BadLength.selector || sel == PublicValuesV1.BadSchema.selector
                    || sel == PublicValuesV1.NonZeroPadding.selector
            );
        }
    }

    function testFuzz_decodeValidPrefix(bytes32[8] calldata w) public view {
        bytes memory s = abi.encodePacked(w);
        s[0] = 0x31;
        s[1] = 0x56;
        s[2] = 0x4E;
        s[3] = 0x47;
        try h.decode(s) {}
        catch (bytes memory err) {
            assertEq(err.length, 4);
            assertEq(bytes4(err), PublicValuesV1.NonZeroPadding.selector);
        }
    }

    function _validStream() internal view returns (bytes memory) {
        return _stream(_blockProofPath(0, "stream_hex"));
    }

    function test_everyPaddingByteRejected() public view {
        bytes memory base = _validStream();
        for (uint256 i = 156; i < 256; i++) {
            bytes memory s = bytes.concat(base);
            s[i] = 0x01;
            try h.decode(s) {
                revert("accepted");
            } catch (bytes memory err) {
                assertEq(bytes4(err), PublicValuesV1.NonZeroPadding.selector);
            }
        }
    }

    function testFuzz_paddingIff(bytes32[8] calldata w, bool zeroPad) public view {
        bytes memory s = abi.encodePacked(w);
        s[0] = 0x31;
        s[1] = 0x56;
        s[2] = 0x4E;
        s[3] = 0x47;
        bool nonzero;
        for (uint256 i = 156; i < 256; i++) {
            if (zeroPad) s[i] = 0;
            if (s[i] != 0) nonzero = true;
        }
        try h.decode(s) {
            assertFalse(nonzero);
        } catch (bytes memory err) {
            assertTrue(nonzero);
            assertEq(bytes4(err), PublicValuesV1.NonZeroPadding.selector);
        }
    }

    function _enc32(uint32 v) internal pure returns (bytes4) {
        return bytes4(
            uint32((uint32(v & 0xFF) << 24) | (uint32((v >> 8) & 0xFF) << 16) | (uint32((v >> 16) & 0xFF) << 8) | (v >> 24))
        );
    }

    function _enc64(uint64 v) internal pure returns (bytes8 o) {
        bytes memory b = new bytes(8);
        for (uint256 i = 0; i < 8; i++) {
            b[i] = bytes1(uint8(v >> (8 * i)));
        }
        o = bytes8(b);
    }

    function testFuzz_roundTrip(
        uint64 chain,
        uint64 an,
        bytes32 ah,
        bytes32 asr,
        uint64 tn,
        bytes32 th,
        bytes32 tsr
    ) public view {
        bytes memory s = abi.encodePacked(
            _enc32(PublicValuesV1.SCHEMA), _enc64(chain), _enc64(an), ah, asr, _enc64(tn), th, tsr, new bytes(100)
        );
        assertEq(s.length, 256);
        PublicValuesV1.Range memory r = h.decode(s);
        assertEq(r.schema, PublicValuesV1.SCHEMA);
        assertEq(r.chainId, chain);
        assertEq(r.anchorNumber, an);
        assertEq(r.anchorHash, ah);
        assertEq(r.anchorStateRoot, asr);
        assertEq(r.terminalNumber, tn);
        assertEq(r.terminalHash, th);
        assertEq(r.terminalStateRoot, tsr);
    }

    function _refForm(bytes memory s) internal pure returns (bytes memory o) {
        o = new bytes(512);
        for (uint256 k = 0; k < 64; k++) {
            for (uint256 j = 0; j < 4; j++) {
                o[8 * k + j] = s[4 * k + j];
            }
        }
    }

    function testFuzz_formMatchesReference(bytes32[8] calldata w) public view {
        bytes memory s = abi.encodePacked(w);
        assertEq(h.form(s), _refForm(s));
    }

    function test_formRejectsWrongLength() public {
        vm.expectRevert(PublicValuesV1.BadLength.selector);
        h.form(new bytes(255));
    }
}

contract GnosisRangeVerifierTest is VectorBase {
    event RangeVerified(
        uint64 indexed anchorNumber,
        uint64 indexed terminalNumber,
        bytes32 anchorHash,
        bytes32 terminalHash,
        bytes32 terminalStateRoot,
        bool isAggregate,
        bytes32 proofSystem
    );

    MockZiskVerifier mock;
    GnosisRangeVerifier g;

    function setUp() public {
        _loadVectors();
        mock = new MockZiskVerifier();
        g = _deploy(mock);
    }

    function _submitBlockProof(GnosisRangeVerifier t, uint256 i) internal {
        vm.prank(POSTER);
        t.submitRange(_stream(_blockProofPath(i, "stream_hex")), _blockProof(i), false);
    }

    function _expectBlockProofEvent(uint256 i) internal {
        string memory b = string.concat(".block_proofs[", vm.toString(i), "].fields.");
        vm.expectEmit(true, true, false, true, address(g));
        emit RangeVerified(
            uint64(vm.parseJsonUint(json, string.concat(b, "anchor_number"))),
            uint64(vm.parseJsonUint(json, string.concat(b, "terminal_number"))),
            vm.parseJsonBytes32(json, string.concat(b, "anchor_hash")),
            vm.parseJsonBytes32(json, string.concat(b, "terminal_hash")),
            vm.parseJsonBytes32(json, string.concat(b, "terminal_state_root")),
            false,
            "mock"
        );
    }

    function test_blockProofSequence() public {
        assertEq(g.proofSystem(), bytes32("mock"));
        _expectBlockProofEvent(0);
        _submitBlockProof(g, 0);
        assertEq(g.terminalNumber(), 17000001);
        assertEq(g.terminalHash(), vm.parseJsonBytes32(json, ".block_proofs[0].fields.terminal_hash"));
        _expectBlockProofEvent(1);
        _submitBlockProof(g, 1);
        assertEq(g.terminalNumber(), 17000002);
        assertEq(g.terminalStateRoot(), vm.parseJsonBytes32(json, ".block_proofs[1].fields.terminal_state_root"));
    }

    function test_gasBlockProofSubmit() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        bytes memory p = _blockProof(0);
        vm.prank(POSTER);
        uint256 before = gasleft();
        g.submitRange(s, p, false);
        emit log_named_uint("submitRange mock block proof gas", before - gasleft());
    }

    function test_aggregatePath() public {
        vm.expectEmit(true, true, false, false, address(g));
        emit RangeVerified(17000000, 17000002, 0, 0, 0, true, "mock");
        vm.prank(POSTER);
        g.submitRange(_stream(_foldPath(0, "stream_hex")), _foldProof(0), true);
        assertEq(g.terminalNumber(), 17000002);
        _submitBlockProof(g, 2);
        assertEq(g.terminalNumber(), 17000003);
        assertEq(g.terminalHash(), vm.parseJsonBytes32(json, ".block_proofs[2].fields.terminal_hash"));
    }

    function test_replayReverts() public {
        _submitBlockProof(g, 0);
        vm.expectRevert(GnosisRangeVerifier.AnchorMismatch.selector);
        _submitBlockProof(g, 0);
    }

    function test_wrongAnchorReverts() public {
        vm.expectRevert(GnosisRangeVerifier.AnchorMismatch.selector);
        _submitBlockProof(g, 2);
    }

    function test_nonPosterReverts() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        bytes memory p = _blockProof(0);
        vm.expectRevert(GnosisRangeVerifier.NotPoster.selector);
        g.submitRange(s, p, false);
    }

    function test_tamperedPublicsReverts() public {
        uint256[3] memory pos = [uint256(100), 130, 60];
        for (uint256 k = 0; k < 3; k++) {
            bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
            s[pos[k]] = bytes1(uint8(s[pos[k]]) ^ 1);
            bytes memory p = _blockProof(0);
            vm.prank(POSTER);
            vm.expectRevert(k == 2 ? GnosisRangeVerifier.AnchorMismatch.selector : MockZiskVerifier.BadMockProof.selector);
            g.submitRange(s, p, false);
        }
    }

    function test_wrongVkPairReverts() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        bytes memory pl = _blockProof(0);
        vm.prank(POSTER);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(s, pl, true);

        bytes memory f = _stream(_foldPath(0, "stream_hex"));
        bytes memory pf = _foldProof(0);
        vm.prank(POSTER);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(f, pf, false);
    }

    function test_proofWithExtraWordReverts() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        uint256[24] memory w = _words(vm.parseJsonBytes32(json, _blockProofPath(0, "mock_digest.program_pair")));
        w[23] = 1;
        bytes memory p = abi.encode(w);
        vm.prank(POSTER);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(s, p, false);
    }

    function test_proofLengthNot768Reverts() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        bytes memory p = _blockProof(0);
        bytes memory longer = bytes.concat(p, bytes32(0));
        vm.prank(POSTER);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(s, longer, false);
        bytes memory shorter = new bytes(736);
        for (uint256 i = 0; i < 736; i++) {
            shorter[i] = p[i];
        }
        vm.prank(POSTER);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(s, shorter, false);
    }

    function _rejectSelector(string memory reason) internal pure returns (bytes4) {
        bytes32 h = keccak256(bytes(reason));
        if (h == keccak256("length")) return PublicValuesV1.BadLength.selector;
        if (h == keccak256("schema")) return PublicValuesV1.BadSchema.selector;
        if (h == keccak256("padding")) return PublicValuesV1.NonZeroPadding.selector;
        if (h == keccak256("chain")) return GnosisRangeVerifier.ChainIdMismatch.selector;
        if (h == keccak256("order")) return GnosisRangeVerifier.NotAscending.selector;
        revert("unmapped reason");
    }

    function test_decodeRejectVectors() public {
        uint256 n = _count(".decode_rejects");
        uint256 checked;
        for (uint256 i = 0; i < n; i++) {
            string memory b = string.concat(".decode_rejects[", vm.toString(i), "].");
            string[] memory layers = vm.parseJsonStringArray(json, string.concat(b, "layers"));
            bool sol;
            for (uint256 k = 0; k < layers.length; k++) {
                if (keccak256(bytes(layers[k])) == keccak256("solidity")) sol = true;
            }
            if (!sol) continue;
            bytes memory s = vm.parseJsonBytes(json, string.concat(b, "stream_hex"));
            bytes memory p = _blockProof(0);
            bytes4 sel = _rejectSelector(vm.parseJsonString(json, string.concat(b, "reason")));
            vm.prank(POSTER);
            vm.expectRevert(sel);
            g.submitRange(s, p, false);
            checked++;
        }
        assertEq(checked, 9);
        assertEq(g.terminalNumber(), 17000000);
    }

    function test_mockConstructorOffAnvilReverts() public {
        vm.chainId(100);
        vm.expectRevert(MockZiskVerifier.NotLocalChain.selector);
        new MockZiskVerifier();
    }

    function test_constructorRejectsZero() public {
        vm.expectRevert(GnosisRangeVerifier.ZeroVerifier.selector);
        new GnosisRangeVerifier(ruleChainId, programVK, rootC, recurserVK, IZkProgramVerifier(address(0)), POSTER, 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.ZeroPoster.selector);
        new GnosisRangeVerifier(ruleChainId, programVK, rootC, recurserVK, mock, address(0), 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.DuplicateKeys.selector);
        new GnosisRangeVerifier(ruleChainId, recurserVK, rootC, recurserVK, mock, POSTER, 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.DuplicateKeys.selector);
        new GnosisRangeVerifier(ruleChainId, programVK, recurserVK, recurserVK, mock, POSTER, 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.ZeroChainId.selector);
        new GnosisRangeVerifier(0, programVK, rootC, recurserVK, mock, POSTER, 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.ZeroKey.selector);
        new GnosisRangeVerifier(ruleChainId, 0, rootC, recurserVK, mock, POSTER, 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.ZeroKey.selector);
        new GnosisRangeVerifier(ruleChainId, programVK, 0, recurserVK, mock, POSTER, 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.ZeroKey.selector);
        new GnosisRangeVerifier(ruleChainId, programVK, rootC, 0, mock, POSTER, 1, 0, 0);
        vm.expectRevert(GnosisRangeVerifier.ProgramKeysEqual.selector);
        new GnosisRangeVerifier(ruleChainId, programVK, programVK, recurserVK, mock, POSTER, 1, 0, 0);
    }

    function _validProofFor(bytes memory s, bool agg) internal returns (bytes memory) {
        bytes memory vf = new PVHarness().form(s);
        return agg ? _proof(_digest(recurserVK, recurserVK, vf)) : _proof(_digest(programVK, rootC, vf));
    }

    function _submitValid(bytes memory s, bytes4 err) internal {
        bytes memory p = _validProofFor(s, false);
        vm.prank(POSTER);
        vm.expectRevert(err);
        g.submitRange(s, p, false);
    }

    function _flip(uint256 pos) internal view returns (bytes memory s) {
        s = _stream(_blockProofPath(0, "stream_hex"));
        s[pos] = bytes1(uint8(s[pos]) ^ 1);
    }

    function test_validProofPositiveControl() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        bytes memory p = _validProofFor(s, false);
        vm.prank(POSTER);
        g.submitRange(s, p, false);
        assertEq(g.terminalNumber(), 17000001);
    }

    function test_blockProofOfTenBlocksVerifies() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        s[84] = bytes1(uint8(s[84]) + 9);  // terminal = anchor + 10
        bytes memory p = _validProofFor(s, false);
        vm.prank(POSTER);
        g.submitRange(s, p, false);
        assertEq(g.terminalNumber(), 17000010);
    }

    function test_onlyAnchorNumberDiffers() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        assertEq(uint8(s[12]), 0x40);
        s[12] = 0x00;
        _submitValid(s, GnosisRangeVerifier.AnchorMismatch.selector);
    }

    function test_onlyAnchorHashDiffers() public {
        _submitValid(_flip(20), GnosisRangeVerifier.AnchorMismatch.selector);
        _submitValid(_flip(51), GnosisRangeVerifier.AnchorMismatch.selector);
    }

    function test_onlyAnchorStateRootDiffers() public {
        _submitValid(_flip(52), GnosisRangeVerifier.AnchorMismatch.selector);
        _submitValid(_flip(83), GnosisRangeVerifier.AnchorMismatch.selector);
    }

    function test_onlyChainIdDiffers() public {
        _submitValid(_flip(4), GnosisRangeVerifier.ChainIdMismatch.selector);
    }

    function test_onlyOrderViolated() public {
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        for (uint256 i = 0; i < 8; i++) {
            s[84 + i] = s[12 + i];
        }
        _submitValid(s, GnosisRangeVerifier.NotAscending.selector);
    }

    function test_onlySchemaDiffers() public {
        _submitValid(_flip(0), PublicValuesV1.BadSchema.selector);
    }
}

contract RealVerifierWiringTest is VectorBase {
    function setUp() public {
        _loadVectors();
    }

    function test_adapterRejectsCodelessVerifier() public {
        vm.expectRevert(ZiskVerifierAdapter.NoVerifierCode.selector);
        new ZiskVerifierAdapter(address(0xdead));
        vm.expectRevert(ZiskVerifierAdapter.NoVerifierCode.selector);
        new ZiskVerifierAdapter(address(0));
    }

    function test_mockProofRejectedByRealVerifier() public {
        ZiskVerifier real = new ZiskVerifier();
        ZiskVerifierAdapter adapter = new ZiskVerifierAdapter(address(real));
        GnosisRangeVerifier g = _deploy(adapter);
        assertEq(g.proofSystem(), adapter.proofSystem());
        bytes memory s = _stream(_blockProofPath(0, "stream_hex"));
        bytes memory p = _blockProof(0);
        vm.prank(POSTER);
        vm.expectRevert(ZiskVerifierAdapter.BadProofLength.selector);
        g.submitRange(s, p, false);
        bytes memory q = new bytes(32 * adapter.proofWords());
        for (uint256 i = 0; i < p.length; i++) {
            q[i] = p[i];
        }
        vm.prank(POSTER);
        vm.expectRevert(ZiskVerifier.InvalidProof.selector);
        g.submitRange(s, q, false);
        assertEq(g.terminalNumber(), 17000000);
    }
}

contract PublicValuesV1TestGnosis is PublicValuesV1Test {
    constructor() {
        vectorFile = GNOSIS_VECTORS;
        ruleChainId = 100;
    }
}

contract GnosisRangeVerifierTestGnosis is GnosisRangeVerifierTest {
    constructor() {
        vectorFile = GNOSIS_VECTORS;
        ruleChainId = 100;
    }
}

contract RealVerifierWiringTestGnosis is RealVerifierWiringTest {
    constructor() {
        vectorFile = GNOSIS_VECTORS;
        ruleChainId = 100;
    }
}

/// Streams of the other chain are refused.
contract CrossChainTest is Test {
    string internal chiado;
    string internal gnosis;
    MockZiskVerifier internal mock;
    address internal constant POSTER = address(0xB0B);

    function setUp() public {
        chiado = vm.readFile("../rollup/vectors/public_values_v1.json");
        gnosis = vm.readFile("../rollup/vectors/public_values_v1_gnosis.json");
        mock = new MockZiskVerifier();
    }

    function _deploy(uint64 chain, string memory anchorJson) internal returns (GnosisRangeVerifier) {
        return new GnosisRangeVerifier(
            chain,
            vm.parseJsonBytes32(chiado, ".constants.example_keys.program_vk"),
            vm.parseJsonBytes32(chiado, ".constants.example_keys.root_c_vadcop_final"),
            vm.parseJsonBytes32(chiado, ".constants.example_keys.recurser_vk"),
            IZkProgramVerifier(address(mock)),
            POSTER,
            uint64(vm.parseJsonUint(anchorJson, ".block_proofs[0].fields.anchor_number")),
            vm.parseJsonBytes32(anchorJson, ".block_proofs[0].fields.anchor_hash"),
            vm.parseJsonBytes32(anchorJson, ".block_proofs[0].fields.anchor_state_root")
        );
    }

    function _proof(string memory j) internal pure returns (bytes memory) {
        uint256[24] memory p;
        p[0] = uint256(bytes32("GNL3-MOCK-PROOF-V1"));
        p[1] = uint256(vm.parseJsonBytes32(j, ".block_proofs[0].mock_digest.program_pair"));
        return abi.encode(p);
    }

    function test_eachChainAcceptsItsOwnStream() public {
        GnosisRangeVerifier gc = _deploy(10200, chiado);
        GnosisRangeVerifier gg = _deploy(100, gnosis);
        vm.startPrank(POSTER);
        gc.submitRange(vm.parseJsonBytes(chiado, ".block_proofs[0].stream_hex"), _proof(chiado), false);
        gg.submitRange(vm.parseJsonBytes(gnosis, ".block_proofs[0].stream_hex"), _proof(gnosis), false);
        vm.stopPrank();
        assertEq(gc.terminalNumber(), 17000001);
        assertEq(gg.terminalNumber(), 17000001);
        assertEq(gc.chainId(), 10200);
        assertEq(gg.chainId(), 100);
    }

    function test_chain100DeploymentRejectsChiadoStream() public {
        GnosisRangeVerifier gg = _deploy(100, chiado);
        bytes memory s = vm.parseJsonBytes(chiado, ".block_proofs[0].stream_hex");
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifier.ChainIdMismatch.selector);
        gg.submitRange(s, _proof(chiado), false);
        assertEq(gg.terminalNumber(), 17000000);
    }

    function test_chiadoDeploymentRejectsChain100Stream() public {
        GnosisRangeVerifier gc = _deploy(10200, gnosis);
        bytes memory s = vm.parseJsonBytes(gnosis, ".block_proofs[0].stream_hex");
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifier.ChainIdMismatch.selector);
        gc.submitRange(s, _proof(gnosis), false);
        assertEq(gc.terminalNumber(), 17000000);
    }
}
