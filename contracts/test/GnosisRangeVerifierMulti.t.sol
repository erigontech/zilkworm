// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {VectorBase} from "./GnosisRangeVerifier.t.sol";
import {GnosisRangeVerifierMulti} from "../src/GnosisRangeVerifierMulti.sol";
import {AirbenderVerifierAdapter} from "../src/AirbenderVerifierAdapter.sol";
import {AirbenderNullRegistry} from "../src/AirbenderNullRegistry.sol";
import {MockZiskVerifier} from "../src/MockZiskVerifier.sol";
import {IZkProgramVerifier} from "../src/IZkProgramVerifier.sol";
import {PublicValuesV1} from "../src/PublicValuesV1.sol";

/// Stands in for the wrap verifier: returns (publicInput, auxInput) for registered proofs, reverts otherwise.
contract FakeWrapVerifier {
    mapping(bytes32 => bytes32) public publicInputOf;
    bytes32 public immutable auxInput;

    constructor(bytes32 aux) {
        auxInput = aux;
    }

    function register(bytes calldata proof, bytes32 publicInput) external {
        publicInputOf[keccak256(proof)] = publicInput;
    }

    fallback(bytes calldata proof) external returns (bytes memory) {
        bytes32 pi = publicInputOf[keccak256(proof)];
        require(pi != 0, "fake wrap: unknown proof");
        return abi.encode(pi, auxInput);
    }
}

/// Another mock proof system: accepts abi.encode(keccak256(name, vk, root, form)).
abstract contract MockLegVerifier is IZkProgramVerifier {
    function name() public pure virtual returns (bytes32);

    function verify(bytes32 vk, bytes32 root, bytes calldata form, bytes calldata proof) external pure override {
        require(keccak256(proof) == keccak256(abi.encode(keccak256(abi.encode(name(), vk, root, form)))), "mock leg");
    }

    function proofSystem() external pure override returns (bytes32) {
        return name();
    }
}

contract MockLegNamedMock is MockLegVerifier {
    function name() public pure override returns (bytes32) {
        return "mock";
    }
}

contract MockLegThird is MockLegVerifier {
    function name() public pure override returns (bytes32) {
        return "third";
    }
}

contract FormHarness {
    function form(bytes calldata s) external pure returns (bytes memory) {
        return PublicValuesV1.toVerifierForm(s);
    }
}

contract GnosisRangeVerifierMultiTest is VectorBase {
    bytes32 constant AB_PROGRAM = keccak256("airbender recursion chain hash");

    event RangeVerified(
        uint64 indexed anchorNumber,
        uint64 indexed terminalNumber,
        bytes32 anchorHash,
        bytes32 terminalHash,
        bytes32 terminalStateRoot,
        uint256 verifiedLegs,
        uint256 aggregateLegs
    );

    MockZiskVerifier zisk;
    FakeWrapVerifier wrap;
    AirbenderVerifierAdapter airbender;
    GnosisRangeVerifierMulti g;
    FormHarness fh;

    function setUp() public {
        vectorFile = GNOSIS_VECTORS;
        ruleChainId = 100;
        _loadVectors();
        fh = new FormHarness();
        zisk = new MockZiskVerifier();
        wrap = new FakeWrapVerifier(AB_PROGRAM);
        airbender = new AirbenderVerifierAdapter(address(wrap));
        g = _deployMulti(2);
    }

    function _legs() internal view returns (GnosisRangeVerifierMulti.Leg[] memory legs) {
        legs = new GnosisRangeVerifierMulti.Leg[](2);
        legs[0] = GnosisRangeVerifierMulti.Leg(zisk, programVK, rootC, recurserVK);
        legs[1] = GnosisRangeVerifierMulti.Leg(airbender, AB_PROGRAM, address(wrap).codehash, 0);
    }

    function _deployMulti(uint256 threshold) internal returns (GnosisRangeVerifierMulti) {
        return _deployWith(_legs(), threshold);
    }

    function _deployWith(GnosisRangeVerifierMulti.Leg[] memory legs, uint256 threshold)
        internal
        returns (GnosisRangeVerifierMulti)
    {
        return new GnosisRangeVerifierMulti(
            ruleChainId,
            legs,
            threshold,
            POSTER,
            uint64(vm.parseJsonUint(json, ".block_proofs[0].fields.anchor_number")),
            vm.parseJsonBytes32(json, ".block_proofs[0].fields.anchor_hash"),
            vm.parseJsonBytes32(json, ".block_proofs[0].fields.anchor_state_root")
        );
    }

    function _s(uint256 i) internal view returns (bytes memory) {
        return _stream(_blockProofPath(i, "stream_hex"));
    }

    /// A wrap proof the fake verifier accepts for keccak256(stream).
    function _abProof(bytes memory stream, uint256 salt) internal returns (bytes memory proof) {
        proof = abi.encodePacked("AB-PROOF", salt, keccak256(stream));
        wrap.register(proof, keccak256(stream));
    }

    function _proofs(bytes memory z, bytes memory a) internal pure returns (bytes[] memory p) {
        p = new bytes[](2);
        p[0] = z;
        p[1] = a;
    }

    function _submit(GnosisRangeVerifierMulti t, uint256 i) internal {
        bytes memory s = _s(i);
        bytes[] memory p = _proofs(_blockProof(i), _abProof(s, i));
        vm.prank(POSTER);
        t.submitRange(s, p, 0);
    }

    function test_bothLegsAccept() public {
        bytes memory s = _s(0);
        bytes[] memory p = _proofs(_blockProof(0), _abProof(s, 0));
        vm.expectEmit(true, true, false, true, address(g));
        emit RangeVerified(
            uint64(vm.parseJsonUint(json, _blockProofPath(0, "fields.anchor_number"))),
            uint64(vm.parseJsonUint(json, _blockProofPath(0, "fields.terminal_number"))),
            vm.parseJsonBytes32(json, _blockProofPath(0, "fields.anchor_hash")),
            vm.parseJsonBytes32(json, _blockProofPath(0, "fields.terminal_hash")),
            vm.parseJsonBytes32(json, _blockProofPath(0, "fields.terminal_state_root")),
            3,
            0
        );
        vm.prank(POSTER);
        g.submitRange(s, p, 0);
        assertEq(g.terminalHash(), vm.parseJsonBytes32(json, _blockProofPath(0, "fields.terminal_hash")));
        assertEq(g.terminalStateRoot(), vm.parseJsonBytes32(json, _blockProofPath(0, "fields.terminal_state_root")));
    }

    function test_sequenceOfRanges() public {
        for (uint256 i; i < 3; ++i) {
            _submit(g, i);
        }
        assertEq(g.terminalNumber(), 17000003);
        assertEq(g.terminalHash(), vm.parseJsonBytes32(json, _blockProofPath(2, "fields.terminal_hash")));
    }

    function test_ziskAloneRejected() public {
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.BelowThreshold.selector);
        g.submitRange(_s(0), _proofs(_blockProof(0), ""), 0);
    }

    function test_airbenderAloneRejected() public {
        bytes memory s = _s(0);
        bytes memory a = _abProof(s, 0);
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.BelowThreshold.selector);
        g.submitRange(s, _proofs("", a), 0);
    }

    function test_noProofsRejected() public {
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.BelowThreshold.selector);
        g.submitRange(_s(0), _proofs("", ""), 0);
    }

    function test_oneOfTwoAcceptsEitherAlone() public {
        GnosisRangeVerifierMulti one = _deployMulti(1);
        vm.prank(POSTER);
        one.submitRange(_s(0), _proofs(_blockProof(0), ""), 0);
        bytes memory s1 = _s(1);
        bytes memory a1 = _abProof(s1, 1);
        vm.prank(POSTER);
        one.submitRange(s1, _proofs("", a1), 0);
        assertEq(one.terminalHash(), vm.parseJsonBytes32(json, _blockProofPath(1, "fields.terminal_hash")));
    }

    function test_airbenderProofOfOtherPublicValuesRejected() public {
        bytes memory a = _abProof(_s(1), 0);
        vm.prank(POSTER);
        vm.expectRevert(AirbenderVerifierAdapter.PublicValuesMismatch.selector);
        g.submitRange(_s(0), _proofs(_blockProof(0), a), 0);
    }

    function test_ziskProofOfOtherPublicValuesRejected() public {
        bytes memory s = _s(0);
        bytes memory a = _abProof(s, 0);
        bytes memory z = _blockProof(1);
        vm.prank(POSTER);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(s, _proofs(z, a), 0);
    }

    function test_tamperedPublicValuesRejected() public {
        bytes memory s = _s(0);
        bytes memory z = _blockProof(0);
        bytes memory a = _abProof(s, 0);
        s[124] ^= 0x01;
        vm.prank(POSTER);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(s, _proofs(z, a), 0);
    }

    function test_replayRejected() public {
        _submit(g, 0);
        bytes memory s = _s(0);
        bytes[] memory p = _proofs(_blockProof(0), _abProof(s, 0));
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.AnchorMismatch.selector);
        g.submitRange(s, p, 0);
    }

    function test_nonPosterRejected() public {
        bytes memory s = _s(0);
        bytes memory a = _abProof(s, 0);
        bytes[] memory p = _proofs(_blockProof(0), a);
        vm.expectRevert(GnosisRangeVerifierMulti.NotPoster.selector);
        g.submitRange(s, p, 0);
    }

    function test_badSchemaRejected() public {
        bytes memory s = _s(0);
        s[0] ^= 0x01;
        vm.prank(POSTER);
        vm.expectRevert(PublicValuesV1.BadSchema.selector);
        g.submitRange(s, _proofs("", ""), 0);
    }

    function test_chainIdMismatchRejected() public {
        bytes memory s = _s(0);
        s[4] ^= 0x01;
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.ChainIdMismatch.selector);
        g.submitRange(s, _proofs("", ""), 0);
    }

    function test_notAscendingRejected() public {
        bytes memory s = _s(0);
        for (uint256 i; i < 8; ++i) {
            s[84 + i] = s[12 + i];
        }
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.NotAscending.selector);
        g.submitRange(s, _proofs("", ""), 0);
    }

    function test_proofCountMismatch() public {
        bytes[] memory p = new bytes[](1);
        p[0] = _blockProof(0);
        vm.prank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.ProofCountMismatch.selector);
        g.submitRange(_s(0), p, 0);
    }

    function test_aggregateMask() public {
        bytes memory f = _stream(_foldPath(0, "stream_hex"));
        bytes memory a = _abProof(f, 7);
        bytes[] memory p = _proofs(_foldProof(0), a);
        vm.startPrank(POSTER);
        vm.expectRevert(GnosisRangeVerifierMulti.NoAggregateKey.selector);
        g.submitRange(f, p, 3);
        vm.expectRevert(GnosisRangeVerifierMulti.BadAggregateMask.selector);
        g.submitRange(f, p, 4);
        vm.expectRevert(MockZiskVerifier.BadMockProof.selector);
        g.submitRange(f, p, 0);
        g.submitRange(f, p, 1);
        vm.stopPrank();
        assertEq(g.terminalNumber(), 17000002);
    }

    function test_airbenderProgramMismatch() public {
        GnosisRangeVerifierMulti.Leg[] memory legs = _legs();
        legs[1].programVK = keccak256("another program");
        GnosisRangeVerifierMulti t = _deployWith(legs, 2);
        bytes memory s = _s(0);
        bytes memory a = _abProof(s, 0);
        vm.prank(POSTER);
        vm.expectRevert(AirbenderVerifierAdapter.ProgramMismatch.selector);
        t.submitRange(s, _proofs(_blockProof(0), a), 0);
    }

    function test_airbenderWrapMismatch() public {
        GnosisRangeVerifierMulti.Leg[] memory legs = _legs();
        legs[1].rootC = keccak256("another wrap");
        GnosisRangeVerifierMulti t = _deployWith(legs, 2);
        bytes memory s = _s(0);
        bytes memory a = _abProof(s, 0);
        vm.prank(POSTER);
        vm.expectRevert(AirbenderVerifierAdapter.WrapVerifierMismatch.selector);
        t.submitRange(s, _proofs(_blockProof(0), a), 0);
    }

    function test_airbenderUnknownProofRejected() public {
        vm.prank(POSTER);
        vm.expectRevert(AirbenderVerifierAdapter.ProofRejected.selector);
        g.submitRange(_s(0), _proofs(_blockProof(0), hex"01"), 0);
    }

    function test_constructorChecks() public {
        GnosisRangeVerifierMulti.Leg[] memory legs = _legs();
        vm.expectRevert(GnosisRangeVerifierMulti.BadThreshold.selector);
        _deployWith(legs, 0);
        vm.expectRevert(GnosisRangeVerifierMulti.BadThreshold.selector);
        _deployWith(legs, 3);
        vm.expectRevert(GnosisRangeVerifierMulti.BadLegCount.selector);
        _deployWith(new GnosisRangeVerifierMulti.Leg[](0), 1);

        legs[1].verifier = zisk;
        vm.expectRevert(GnosisRangeVerifierMulti.DuplicateVerifier.selector);
        _deployWith(legs, 2);

        legs = _legs();
        legs[1].verifier = new MockLegNamedMock();
        vm.expectRevert(GnosisRangeVerifierMulti.DuplicateProofSystem.selector);
        _deployWith(legs, 2);

        legs = _legs();
        legs[1].programVK = 0;
        vm.expectRevert(GnosisRangeVerifierMulti.ZeroKey.selector);
        _deployWith(legs, 2);

        legs = _legs();
        legs[1].rootC = legs[1].programVK;
        vm.expectRevert(GnosisRangeVerifierMulti.ProgramKeysEqual.selector);
        _deployWith(legs, 2);

        legs = _legs();
        legs[0].recurserVK = legs[0].programVK;
        vm.expectRevert(GnosisRangeVerifierMulti.DuplicateKeys.selector);
        _deployWith(legs, 2);

        legs = _legs();
        legs[0].verifier = IZkProgramVerifier(address(0));
        vm.expectRevert(GnosisRangeVerifierMulti.ZeroVerifier.selector);
        _deployWith(legs, 2);
    }

    function test_threeLegsTwoOfThree() public {
        GnosisRangeVerifierMulti.Leg[] memory legs = new GnosisRangeVerifierMulti.Leg[](3);
        GnosisRangeVerifierMulti.Leg[] memory two = _legs();
        legs[0] = two[0];
        legs[1] = two[1];
        MockLegThird third = new MockLegThird();
        legs[2] = GnosisRangeVerifierMulti.Leg(third, keccak256("vk3"), keccak256("root3"), 0);
        GnosisRangeVerifierMulti t = _deployWith(legs, 2);
        bytes memory s = _s(0);
        bytes memory p3 = abi.encode(keccak256(abi.encode(bytes32("third"), keccak256("vk3"), keccak256("root3"), fh.form(s))));
        bytes[] memory p = new bytes[](3);
        p[0] = _blockProof(0);
        p[2] = p3;
        vm.prank(POSTER);
        t.submitRange(s, p, 0);
        assertEq(t.terminalHash(), vm.parseJsonBytes32(json, _blockProofPath(0, "fields.terminal_hash")));
    }

    function test_adapterStatementIsKeccakOfStream() public view {
        for (uint256 i; i < 3; ++i) {
            bytes memory s = _s(i);
            assertEq(airbender.statementOf(fh.form(s)), keccak256(s));
        }
    }

    function test_adapterRejectsPaddingAndLength() public {
        bytes memory f = fh.form(_s(0));
        for (uint256 k; k < 64; k += 7) {
            bytes memory m = bytes.concat(f);
            m[8 * k + 4 + (k % 4)] = 0x01;
            vm.expectRevert(AirbenderVerifierAdapter.NonZeroPadding.selector);
            airbender.statementOf(m);
        }
        vm.expectRevert(AirbenderVerifierAdapter.BadPublicValuesLength.selector);
        airbender.statementOf(_s(0));
    }

    function test_adapterNeedsVerifierCode() public {
        vm.expectRevert(AirbenderVerifierAdapter.NoVerifierCode.selector);
        new AirbenderVerifierAdapter(address(0xdead));
    }

    function test_gasSubmitTwoOfTwoMocks() public {
        bytes memory s = _s(0);
        bytes[] memory p = _proofs(_blockProof(0), _abProof(s, 0));
        vm.prank(POSTER);
        uint256 before = gasleft();
        g.submitRange(s, p, 0);
        emit log_named_uint("submitRange 2/2 mock legs gas", before - gasleft());
    }

    function test_deployedSizesFitEip170() public {
        AirbenderNullRegistry reg = new AirbenderNullRegistry();
        emit log_named_uint("GnosisRangeVerifierMulti runtime bytes", address(g).code.length);
        emit log_named_uint("AirbenderVerifierAdapter runtime bytes", address(airbender).code.length);
        emit log_named_uint("AirbenderNullRegistry runtime bytes", address(reg).code.length);
        assertLt(address(g).code.length, 24_577);
        assertLt(address(airbender).code.length, 24_577);
        assertLt(address(reg).code.length, 24_577);
    }
}
