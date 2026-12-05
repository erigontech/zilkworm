// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.t.sol";
import {Vm} from "forge-std/Vm.sol";
import {ProofSystemBatchPerVerificationEntries, RollupIdWithProofSystems} from "../src/EEZ.sol";
import {Rollup} from "../src/rollupContract/Rollup.sol";
import {IProofSystem} from "../src/interfaces/IProofSystem.sol";
import {
    ExecutionEntry,
    RollupUpdate,
    L2ToL1Call,
    ExpectedL1ToL2Call,
    StaticExecutionEntry,
    ExpectedRootPerRollup
} from "../src/interfaces/IEEZ.sol";

/// @notice Reverts with the hash it was given when armed, so the test can read each per-PS publicInputsHash.
contract ProbePS is IProofSystem {
    error Seen(bytes32 h);

    bool public armed;

    function arm(bool a) external {
        armed = a;
    }

    function verify(bytes calldata, bytes32 h) external view override returns (bool) {
        if (armed) revert Seen(h);
        return true;
    }
}

contract PIVectorsTest is Base {
    ProbePS internal p0;
    ProbePS internal p1;
    RollupHandle internal ra;
    RollupHandle internal rb;
    bytes32[2] internal vkA = [keccak256("vkey-A-0"), keccak256("vkey-A-1")];
    bytes32[2] internal vkB = [keccak256("vkey-B-0"), keccak256("vkey-B-1")];
    string internal out = "[";
    uint256 internal count;

    function setUp() public {
        setUpBase();
        ProbePS x = new ProbePS();
        ProbePS y = new ProbePS();
        (p0, p1) = address(x) < address(y) ? (x, y) : (y, x);
        address[] memory psList = new address[](2);
        psList[0] = address(p0);
        psList[1] = address(p1);
        bytes32[] memory ka = new bytes32[](2);
        ka[0] = vkA[0];
        ka[1] = vkA[1];
        bytes32[] memory kb = new bytes32[](2);
        kb[0] = vkB[0];
        kb[1] = vkB[1];
        ra = _makeRollupCustom(keccak256("state-A"), psList, ka, 1, defaultOwner);
        rb = _makeRollupCustom(keccak256("state-B"), psList, kb, 1, defaultOwner);
    }

    // ── JSON helpers ──

    function _q(string memory s) internal pure returns (string memory) {
        return string.concat('"', s, '"');
    }

    function _h(bytes32 h) internal pure returns (string memory) {
        return _q(vm.toString(h));
    }

    function _b(bytes memory b) internal pure returns (string memory) {
        return _q(vm.toString(b));
    }

    function _u(uint256 v) internal pure returns (string memory) {
        return _q(vm.toString(v));
    }

    function _i(int256 v) internal pure returns (string memory) {
        return _q(vm.toString(v));
    }

    function _a(address v) internal pure returns (string memory) {
        return _q(vm.toString(v));
    }

    function _t(bool v) internal pure returns (string memory) {
        return v ? "true" : "false";
    }

    function _kv(string memory k, string memory v) internal pure returns (string memory) {
        return string.concat('"', k, '":', v);
    }

    function _hashes(bytes32[] memory v) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i = 0; i < v.length; i++) {
            s = string.concat(s, i == 0 ? "" : ",", _h(v[i]));
        }
        s = string.concat(s, "]");
    }

    function _callJ(L2ToL1Call memory c) internal pure returns (string memory) {
        return string.concat(
            "{",
            _kv("revert_next_n_calls", _u(c.revertNextNCalls)),
            ",",
            _kv("is_static", _t(c.isStatic)),
            ",",
            _kv("gas", _u(c.gas)),
            ",",
            _kv("source_address", _a(c.sourceAddress)),
            ",",
            _kv("source_rollup_id", _u(c.sourceRollupId)),
            ",",
            _kv("target_address", _a(c.targetAddress)),
            ",",
            _kv("value", _u(c.value)),
            ",",
            _kv("data", _b(c.data)),
            "}"
        );
    }

    function _callsJ(L2ToL1Call[] memory v) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i = 0; i < v.length; i++) {
            s = string.concat(s, i == 0 ? "" : ",", _callJ(v[i]));
        }
        s = string.concat(s, "]");
    }

    function _reentrantJ(ExpectedL1ToL2Call[] memory v) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i = 0; i < v.length; i++) {
            s = string.concat(
                s,
                i == 0 ? "" : ",",
                string.concat(
                    "{",
                    _kv("expected_l1_to_l2_hash", _h(v[i].expectedL1toL2Hash)),
                    ",",
                    _kv("l2_to_l1_calls", _callsJ(v[i].l2ToL1Calls)),
                    ",",
                    _kv("reverted_or_static_rolling_hash", _h(v[i].revertedOrStaticRollingHash)),
                    ",",
                    _kv("success", _t(v[i].success)),
                    ",",
                    _kv("return_data", _b(v[i].returnData)),
                    "}"
                )
            );
        }
        s = string.concat(s, "]");
    }

    function _updatesJ(RollupUpdate[] memory v) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i = 0; i < v.length; i++) {
            s = string.concat(
                s,
                i == 0 ? "" : ",",
                string.concat(
                    "{",
                    _kv("rollup_id", _u(v[i].rollupId)),
                    ",",
                    _kv("ether_delta", _i(v[i].etherDelta)),
                    ",",
                    _kv("current_root", _h(v[i].currentRoot)),
                    ",",
                    _kv("new_root", _h(v[i].newRoot)),
                    "}"
                )
            );
        }
        s = string.concat(s, "]");
    }

    function _entryJ(ExecutionEntry memory e) internal pure returns (string memory) {
        return string.concat(
            "{",
            _kv("rollup_updates", _updatesJ(e.rollupUpdates)),
            ",",
            _kv("proxy_entry_hash", _h(e.proxyEntryHash)),
            ",",
            _kv("l2_to_l1_calls", _callsJ(e.l2ToL1Calls)),
            ",",
            _kv("expected_l1_to_l2_calls", _reentrantJ(e.expectedL1ToL2Calls)),
            ",",
            string.concat(
                _kv("rolling_hash", _h(e.rollingHash)),
                ",",
                _kv("destination_rollup_id", _u(e.destinationRollupId)),
                ",",
                _kv("success", _t(e.success)),
                ",",
                _kv("return_data", _b(e.returnData)),
                "}"
            )
        );
    }

    function _staticEntryJ(StaticExecutionEntry memory e) internal pure returns (string memory) {
        string memory roots = "[";
        for (uint256 i = 0; i < e.expectedRoots.length; i++) {
            roots = string.concat(
                roots,
                i == 0 ? "" : ",",
                "{",
                _kv("rollup_id", _u(e.expectedRoots[i].rollupId)),
                ",",
                _kv("root", _h(e.expectedRoots[i].root)),
                "}"
            );
        }
        roots = string.concat(roots, "]");
        return string.concat(
            "{",
            _kv("expected_roots", roots),
            ",",
            _kv("proxy_entry_hash", _h(e.proxyEntryHash)),
            ",",
            _kv("l2_to_l1_calls", _callsJ(e.l2ToL1Calls)),
            ",",
            _kv("rolling_hash", _h(e.rollingHash)),
            ",",
            _kv("destination_rollup_id", _u(e.destinationRollupId)),
            ",",
            _kv("success", _t(e.success)),
            ",",
            _kv("return_data", _b(e.returnData)),
            "}"
        );
    }

    // ── scenario plumbing ──

    function _vkeyOf(uint64 rid, uint256 psIdx) internal view returns (bytes32) {
        return rid == ra.id ? vkA[psIdx] : vkB[psIdx];
    }

    function _psList(uint256 n) internal view returns (address[] memory l, bytes[] memory proofs) {
        l = new address[](n);
        proofs = new bytes[](n);
        l[0] = address(p0);
        if (n > 1) l[1] = address(p1);
        for (uint256 i = 0; i < n; i++) {
            proofs[i] = "proof";
        }
    }

    function _newBatch(
        ExecutionEntry[] memory entries,
        StaticExecutionEntry[] memory statics,
        uint256 nPs,
        RollupIdWithProofSystems[] memory rps,
        uint256 imm
    )
        internal
        view
        returns (ProofSystemBatchPerVerificationEntries memory b)
    {
        (address[] memory l, bytes[] memory proofs) = _psList(nPs);
        b = _raw(entries, statics, l, proofs, rps, imm, 0);
    }

    function _rps(uint64 rid, uint64[] memory idx) internal pure returns (RollupIdWithProofSystems memory) {
        return RollupIdWithProofSystems({rollupId: rid, proofSystemIndexes: idx});
    }

    function _idx(uint64 a) internal pure returns (uint64[] memory v) {
        v = new uint64[](1);
        v[0] = a;
    }

    function _idx(uint64 a, uint64 b) internal pure returns (uint64[] memory v) {
        v = new uint64[](2);
        v[0] = a;
        v[1] = b;
    }

    function _one(RollupIdWithProofSystems memory x) internal pure returns (RollupIdWithProofSystems[] memory v) {
        v = new RollupIdWithProofSystems[](1);
        v[0] = x;
    }

    function _two(RollupIdWithProofSystems memory x, RollupIdWithProofSystems memory y)
        internal
        pure
        returns (RollupIdWithProofSystems[] memory v)
    {
        v = new RollupIdWithProofSystems[](2);
        v[0] = x;
        v[1] = y;
    }

    function _arm(uint256 k, bool on) internal {
        if (k == 0) p0.arm(on);
        else p1.arm(on);
    }

    function _probe(ProofSystemBatchPerVerificationEntries memory b, address sender, uint256 k)
        internal
        returns (bytes32 h)
    {
        _arm(k, true);
        vm.prank(sender);
        try rollups.postAndVerifyBatch(b) {
            revert("probe did not revert");
        } catch (bytes memory r) {
            require(r.length == 36 && bytes4(r) == ProbePS.Seen.selector, "unexpected revert");
            assembly {
                h := mload(add(r, 36))
            }
        }
        _arm(k, false);
    }

    function _probes(ProofSystemBatchPerVerificationEntries memory b, address sender)
        internal
        returns (string memory hs)
    {
        hs = "[";
        for (uint256 k = 0; k < b.proofSystems.length; k++) {
            hs = string.concat(hs, k == 0 ? "" : ",", _h(_probe(b, sender, k)));
        }
        hs = string.concat(hs, "]");
    }

    function _post(ProofSystemBatchPerVerificationEntries memory b, address sender) internal returns (bytes32 shared) {
        vm.recordLogs();
        vm.prank(sender);
        rollups.postAndVerifyBatch(b);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("BatchPosted(bytes32,uint64[])")) shared = bytes32(logs[i].data);
        }
        require(shared != bytes32(0), "no BatchPosted");
    }

    function _entriesJ(ProofSystemBatchPerVerificationEntries memory b)
        internal
        pure
        returns (string memory ents, bytes32[] memory eh)
    {
        ents = "[";
        eh = new bytes32[](b.entries.length);
        for (uint256 i = 0; i < b.entries.length; i++) {
            ents = string.concat(ents, i == 0 ? "" : ",", _entryJ(b.entries[i]));
            eh[i] = keccak256(abi.encode(b.entries[i]));
        }
        ents = string.concat(ents, "]");
    }

    function _staticsJ(ProofSystemBatchPerVerificationEntries memory b)
        internal
        pure
        returns (string memory sts, bytes32[] memory sh)
    {
        sts = "[";
        sh = new bytes32[](b.staticEntries.length);
        for (uint256 i = 0; i < b.staticEntries.length; i++) {
            sts = string.concat(sts, i == 0 ? "" : ",", _staticEntryJ(b.staticEntries[i]));
            sh[i] = keccak256(abi.encode(b.staticEntries[i]));
        }
        sts = string.concat(sts, "]");
    }

    function _blobsJ(ProofSystemBatchPerVerificationEntries memory b) internal view returns (string memory blobs) {
        blobs = "[";
        for (uint256 i = 0; i < b.blobIndices.length; i++) {
            blobs = string.concat(blobs, i == 0 ? "" : ",", _h(blobhash(b.blobIndices[i])));
        }
        blobs = string.concat(blobs, "]");
    }

    function _psJ(RollupIdWithProofSystems memory x) internal view returns (string memory pss) {
        pss = "[";
        for (uint256 j = 0; j < x.proofSystemIndexes.length; j++) {
            pss = string.concat(
                pss,
                j == 0 ? "" : ",",
                "{",
                _kv("ps_index", _u(x.proofSystemIndexes[j])),
                ",",
                _kv("vkey", _h(_vkeyOf(x.rollupId, x.proofSystemIndexes[j]))),
                "}"
            );
        }
        pss = string.concat(pss, "]");
    }

    function _rollupsJ(ProofSystemBatchPerVerificationEntries memory b)
        internal
        view
        returns (string memory rolls, bytes32[] memory ch)
    {
        rolls = "[";
        ch = new bytes32[](b.rollupIdsWithProofSystems.length);
        for (uint256 r = 0; r < ch.length; r++) {
            RollupIdWithProofSystems memory x = b.rollupIdsWithProofSystems[r];
            bytes memory cd = Rollup(_getRollupContract(x.rollupId)).getCustomData(b.blockNumber);
            ch[r] = keccak256(abi.encode(x.rollupId, cd));
            rolls = string.concat(
                rolls,
                r == 0 ? "" : ",",
                "{",
                _kv("rollup_id", _u(x.rollupId)),
                ",",
                _kv("custom_data", _b(cd)),
                ",",
                _kv("proof_systems", _psJ(x)),
                "}"
            );
        }
        rolls = string.concat(rolls, "]");
    }

    function _emit(string memory name, ProofSystemBatchPerVerificationEntries memory b, address sender) internal {
        string memory hs = _probes(b, sender);
        bytes32 shared = _post(b, sender);
        (string memory ents, bytes32[] memory eh) = _entriesJ(b);
        (string memory sts, bytes32[] memory sh) = _staticsJ(b);
        (string memory rolls, bytes32[] memory ch) = _rollupsJ(b);
        string memory head = string.concat(
            "{",
            _kv("name", _q(name)),
            ",",
            _kv("entries", ents),
            ",",
            _kv("static_entries", sts),
            ",",
            _kv("blob_hashes", _blobsJ(b)),
            ",",
            _kv("call_data", _b(b.callData)),
            ",",
            _kv("block_number", _u(b.blockNumber)),
            ","
        );
        string memory exp = string.concat(
            "{",
            _kv("entry_hashes", _hashes(eh)),
            ",",
            _kv("static_entry_hashes", _hashes(sh)),
            ",",
            _kv("custom_data_hashes", _hashes(ch)),
            ",",
            _kv("shared_public_input", _h(shared)),
            ",",
            _kv("public_inputs_hashes", hs),
            "}"
        );
        string memory tail = string.concat(
            _kv("bound_sender", _a(b.bindMsgSenderInPublicInput ? sender : address(0))),
            ",",
            _kv("num_proof_systems", _u(b.proofSystems.length)),
            ",",
            _kv("rollups", rolls),
            ",",
            _kv("expected", exp),
            "}"
        );
        out = string.concat(out, count == 0 ? "" : ",\n", head, tail);
        count++;
    }

    // ── builders ──

    function _upd(uint64 rid, int192 d, bytes32 cur, bytes32 nw) internal pure returns (RollupUpdate memory) {
        return RollupUpdate({rollupId: rid, etherDelta: d, currentRoot: cur, newRoot: nw});
    }

    function _c(uint64 srcRid, uint256 val, bool isStatic, uint16 rev, uint64 gas_, bytes memory data)
        internal
        pure
        returns (L2ToL1Call memory)
    {
        return L2ToL1Call({
            revertNextNCalls: rev,
            isStatic: isStatic,
            gas: gas_,
            sourceAddress: address(uint160(0xD00D0000 + srcRid)),
            sourceRollupId: srcRid,
            targetAddress: address(uint160(0xBEEF0000 + uint160(data.length))),
            value: val,
            data: data
        });
    }

    function _bytesN(uint256 n, uint8 seed) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            b[i] = bytes1(uint8(seed + i * 7));
        }
    }

    function _queuedEntry(uint64 dest, RollupUpdate[] memory ups, bytes32 tag) internal pure returns (ExecutionEntry memory e) {
        e.rollupUpdates = ups;
        e.proxyEntryHash = keccak256(abi.encode("proxy", tag));
        e.l2ToL1Calls = new L2ToL1Call[](0);
        e.expectedL1ToL2Calls = new ExpectedL1ToL2Call[](0);
        e.rollingHash = keccak256(abi.encode("rolling", tag));
        e.destinationRollupId = dest;
        e.success = true;
    }

    function _ups1(uint64 rid, int192 d, bytes32 tag) internal pure returns (RollupUpdate[] memory v) {
        v = new RollupUpdate[](1);
        v[0] = _upd(rid, d, keccak256(abi.encode("cur", tag)), keccak256(abi.encode("new", tag)));
    }

    function _ups2(uint64 r1, int192 d1, uint64 r2, int192 d2, bytes32 tag)
        internal
        pure
        returns (RollupUpdate[] memory v)
    {
        v = new RollupUpdate[](2);
        v[0] = _upd(r1, d1, keccak256(abi.encode("cur1", tag)), keccak256(abi.encode("new1", tag)));
        v[1] = _upd(r2, d2, keccak256(abi.encode("cur2", tag)), keccak256(abi.encode("new2", tag)));
    }

    function _noEntries() internal pure returns (ExecutionEntry[] memory) {
        return new ExecutionEntry[](0);
    }

    function _noStatics() internal pure returns (StaticExecutionEntry[] memory) {
        return new StaticExecutionEntry[](0);
    }

    function _ra1() internal view returns (RollupIdWithProofSystems[] memory) {
        return _one(_rps(uint64(ra.id), _idx(0)));
    }

    function _bothRollups() internal view returns (RollupIdWithProofSystems[] memory) {
        return _two(_rps(uint64(ra.id), _idx(0, 1)), _rps(uint64(rb.id), _idx(1)));
    }

    function _nestedEntries() internal view returns (ExecutionEntry[] memory es) {
        uint64 a = uint64(ra.id);
        uint64 b = uint64(rb.id);
        es = new ExecutionEntry[](3);
        es[0] = _queuedEntry(a, _ups2(a, -1, b, 1, "n0"), "n0");
        es[0].l2ToL1Calls = new L2ToL1Call[](2);
        es[0].l2ToL1Calls[0] = _c(a, 1 ether, false, 0, 100000, _bytesN(4, 1));
        es[0].l2ToL1Calls[1] = _c(b, 0, true, 1, 0, _bytesN(33, 2));
        es[1] = _queuedEntry(b, _ups1(b, type(int192).min, "n1"), "n1");
        es[1].expectedL1ToL2Calls = new ExpectedL1ToL2Call[](2);
        es[1].expectedL1ToL2Calls[0].expectedL1toL2Hash = keccak256("e0");
        es[1].expectedL1ToL2Calls[0].l2ToL1Calls = new L2ToL1Call[](1);
        es[1].expectedL1ToL2Calls[0].l2ToL1Calls[0] = _c(b, 7, false, 0, 5, _bytesN(1, 3));
        es[1].expectedL1ToL2Calls[0].success = true;
        es[1].expectedL1ToL2Calls[0].returnData = _bytesN(31, 4);
        es[1].expectedL1ToL2Calls[1].expectedL1toL2Hash = keccak256("e1");
        es[1].expectedL1ToL2Calls[1].revertedOrStaticRollingHash = keccak256("rev");
        es[1].expectedL1ToL2Calls[1].success = false;
        es[1].expectedL1ToL2Calls[1].returnData = _bytesN(64, 5);
        es[1].success = false;
        es[1].returnData = _bytesN(100, 6);
        es[2] = _queuedEntry(a, _ups1(a, type(int192).max, "n2"), "n2");
        es[2].l2ToL1Calls = new L2ToL1Call[](1);
        es[2].l2ToL1Calls[0] = _c(a, type(uint256).max, false, type(uint16).max, type(uint64).max, _bytesN(32, 9));
        es[2].returnData = _bytesN(1, 7);
    }

    function _staticEntries() internal view returns (StaticExecutionEntry[] memory ss) {
        uint64 a = uint64(ra.id);
        uint64 b = uint64(rb.id);
        ss = new StaticExecutionEntry[](2);
        ss[0].expectedRoots = new ExpectedRootPerRollup[](2);
        ss[0].expectedRoots[0] = ExpectedRootPerRollup(a, keccak256("ra"));
        ss[0].expectedRoots[1] = ExpectedRootPerRollup(b, keccak256("rb"));
        ss[0].proxyEntryHash = keccak256("sp0");
        ss[0].l2ToL1Calls = new L2ToL1Call[](2);
        ss[0].l2ToL1Calls[0] = _c(a, 0, true, 0, 0, _bytesN(36, 1));
        ss[0].l2ToL1Calls[1] = _c(b, 0, true, 0, 0, "");
        ss[0].rollingHash = keccak256("sr0");
        ss[0].destinationRollupId = b;
        ss[0].success = true;
        ss[0].returnData = _bytesN(32, 2);
        ss[1].expectedRoots = new ExpectedRootPerRollup[](1);
        ss[1].expectedRoots[0] = ExpectedRootPerRollup(a, keccak256("ra2"));
        ss[1].proxyEntryHash = keccak256("sp1");
        ss[1].l2ToL1Calls = new L2ToL1Call[](0);
        ss[1].rollingHash = keccak256("sr1");
        ss[1].destinationRollupId = a;
        ss[1].success = false;
        ss[1].returnData = _bytesN(5, 3);
    }

    // ── the vector run ──

    function test_generateVectors() public {
        address sender = makeAddr("submitter");
        uint64 a = uint64(ra.id);
        uint64 b = uint64(rb.id);
        vm.roll(1000);
        vm.warp(1_700_000_000);

        // 1. empty batch
        _emit("empty", _newBatch(_noEntries(), _noStatics(), 1, _ra1(), 0), sender);

        // 2. ordinary immediate entry with rollupUpdates
        ExecutionEntry[] memory one = new ExecutionEntry[](1);
        one[0] = _immediateEntry(a, _getRollupState(a), keccak256("state-A-1"));
        _emit("ordinary_entry", _newBatch(one, _noStatics(), 1, _ra1(), 1), sender);

        // 3. several entries with nested calls, two rollups, two proof systems
        _emit("nested_calls", _newBatch(_nestedEntries(), _noStatics(), 2, _bothRollups(), 0), sender);

        // 4. static entries
        _emit("static_entries", _newBatch(_noEntries(), _staticEntries(), 2, _bothRollups(), 0), sender);

        // 5. entries + statics + callData
        ProofSystemBatchPerVerificationEntries memory b5 =
            _newBatch(_nestedEntries(), _staticEntries(), 2, _bothRollups(), 0);
        b5.callData = _bytesN(300, 11);
        _emit("entries_statics_calldata", b5, sender);

        // 6. callData lengths around word boundaries
        ProofSystemBatchPerVerificationEntries memory b6 = _newBatch(_noEntries(), _noStatics(), 1, _ra1(), 0);
        b6.callData = _bytesN(1, 1);
        _emit("calldata_1", b6, sender);
        b6.callData = _bytesN(32, 2);
        _emit("calldata_32", b6, sender);

        // 7. customData: uint64.max
        ProofSystemBatchPerVerificationEntries memory b7 = _newBatch(_nestedEntries(), _noStatics(), 2, _bothRollups(), 0);
        b7.blockNumber = type(uint64).max;
        _emit("block_number_max", b7, sender);

        // 8. customData: specific recent block
        ProofSystemBatchPerVerificationEntries memory b8 = _newBatch(_noEntries(), _noStatics(), 1, _ra1(), 0);
        b8.blockNumber = 990;
        _emit("block_number_specific", b8, sender);

        // 9. bound sender on
        ProofSystemBatchPerVerificationEntries memory b9 = _newBatch(_nestedEntries(), _noStatics(), 2, _bothRollups(), 0);
        b9.bindMsgSenderInPublicInput = true;
        _emit("bound_sender_on", b9, sender);
        b9.blockNumber = type(uint64).max;
        _emit("bound_sender_on_block_max", b9, sender);

        // 10. rollup B only, PS 1 only (different vkey, one PS with no rollup is absent)
        _emit("rollup_b_ps1", _newBatch(_noEntries(), _noStatics(), 2, _one(_rps(b, _idx(1))), 0), sender);

        // 11. both PS listed, rollup A uses only PS 0, rollup B uses only PS 1 (PS accumulators differ)
        _emit(
            "split_proof_systems",
            _newBatch(
                _noEntries(),
                _noStatics(),
                2,
                _two(_rps(a, _idx(0)), _rps(b, _idx(1))),
                0
            ),
            sender
        );

        // 12. blob hashes
        bytes32[] memory bl = new bytes32[](3);
        bl[0] = bytes32(uint256(0x01) << 248 | 0xaa);
        bl[1] = bytes32(uint256(0x01) << 248 | 0xbb);
        bl[2] = bytes32(uint256(0x01) << 248 | 0xcc);
        vm.blobhashes(bl);
        ProofSystemBatchPerVerificationEntries memory b12 = _newBatch(_noEntries(), _noStatics(), 1, _ra1(), 0);
        b12.blobIndices = new uint256[](2);
        b12.blobIndices[0] = 2;
        b12.blobIndices[1] = 0;
        _emit("blob_hashes", b12, sender);

        out = string.concat(out, "\n]\n");
        vm.writeFile("./pi_vectors.json", out);
    }
}
