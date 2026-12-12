// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEST blockchain_tests_engine runner (execution-spec-tests v5 HiveFixture subtests): per subtest it builds a HostDb from
// the pre alloc, runs BlockPipeline + EngineApi with the production configuration, and answers each engineNewPayloads
// directive through EngineApi::handle (the handler a JSON-RPC newPayload hits), then checks:
//   1. forkchoiceUpdated to the genesis block answers VALID;
//   2. each payload answers VALID, or INVALID with a validationError of the class the fixture pins (the state-transition
//      runner's exception map);
//   3. a VALID payload is followed by forkchoiceUpdatedVy naming its hash, answering VALID (a sibling branch is executed by
//      that forkchoice: the reorg path);
//   4. at the end the head is `lastblockhash` and its state root is the postState alloc's.
// Follows execution-spec-tests' hive consumer (simulator_logic/test_via_engine.py). Skipped with the reason on its line: a
// network that is not ours, a payload directive version outside 1..5, a forkchoice version outside 1..4.
//
// Exit codes, for ctest (SKIP_RETURN_CODE 2): 0 all subtests passed (skips allowed), 1 any failed, 2 every subtest skipped.
//
// Usage:
//   z6m_eest_engine [flags] <fixture.json> [<fixture2> ...]
// Flags (defaults are the node's):
//   --no-witness        skip witness assembly (emit_witness off)
//   --no-bal            skip the EIP-7928 access-list recording (--no-bal)
//   --reuse-deltas      rebalance every account's balance/nonce as deltas
//                       (--reuse-deltas; "per-field" reuse)
//   --reuse on|off      reuse captures in the serial pass (--reuse-speculation)
//   --spec-race on|off  release the serial pass at the cap (--spec-race)
//   --spec-race-reexec-max-gas N   (--spec-race-reexec-max-gas)
//   --read-memo on|off  the engine reads the workers' backend answers first (--read-memo)
//   --nocap-ahead on|off  walk ahead every transaction the pass runs itself (--nocap-ahead, min gas 0)

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <evmc/evmc.hpp>
#include <intx/intx.hpp>
#include <magic_enum/magic_enum.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/test_util.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/dev/state_transition.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_defaults.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/print.hpp>

using namespace zilkworm::host;
using nlohmann::json;
using silkworm::ByteView;
using silkworm::Bytes;
using zilkworm::Account;

namespace fs = std::filesystem;
namespace trie = silkworm::trie;

namespace {

// ---------------------------------------------------------------------------
// hex / number helpers (fixture values are 0x-prefixed, balances may be wide)
// ---------------------------------------------------------------------------

std::optional<Bytes> decode_hex(std::string_view s) {
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.remove_prefix(2);
    if (s.empty()) return Bytes{};
    return silkworm::from_hex(s);
}

uint64_t hex_u64(std::string_view s) {
    const auto b = decode_hex(s);
    if (!b || b->empty() || b->size() > 8) return 0;
    uint64_t v = 0;
    for (const uint8_t c : *b) v = (v << 8) | c;
    return v;
}

//! Hand-rolled so both intx builds take it: chfast's from_string wants a base
//! argument, the vendored snapshot's takes none. EEST balances are 0x hex.
intx::uint256 hex_u256(std::string_view s) {
    intx::uint256 v{};
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        for (size_t i = 2; i < s.size(); ++i) {
            const char c = s[i];
            const int d = c <= '9' ? c - '0' : ((c | 32) - 'a' + 10);
            v = (v << 4) + intx::uint256{static_cast<uint64_t>(d)};
        }
    } else {
        for (const char c : s) {
            if (c < '0' || c > '9') return {};
            v = v * 10 + intx::uint256{static_cast<uint64_t>(c - '0')};
        }
    }
    return v;
}

evmc::bytes32 hex_hash(std::string_view s) {
    evmc::bytes32 h{};
    if (const auto b = decode_hex(s)) {
        const size_t n = std::min<size_t>(b->size(), 32);
        std::memcpy(h.bytes + 32 - n, b->data(), n);
    }
    return h;
}

evmc::address hex_addr(std::string_view s) {
    evmc::address a{};
    if (const auto b = decode_hex(s)) {
        const size_t n = std::min<size_t>(b->size(), 20);
        std::memcpy(a.bytes + 20 - n, b->data(), n);
    }
    return a;
}

std::string hex_of(const evmc::bytes32& h) {
    return "0x" + silkworm::to_hex(ByteView{h.bytes, 32});
}

// ---------------------------------------------------------------------------
// genesis state from an EEST alloc: rows, code, trie nodes, root
// ---------------------------------------------------------------------------

struct GenAccount {
    evmc::address addr{};
    uint64_t nonce{0};
    intx::uint256 balance{0};
    Bytes code;
    evmc::bytes32 code_hash{silkworm::kEmptyHash};
    std::vector<std::pair<evmc::bytes32, evmc::bytes32>> storage;  // zero values dropped
    evmc::bytes32 storage_root{};
};

std::vector<GenAccount> parse_alloc(const json& alloc) {
    std::vector<GenAccount> out;
    out.reserve(alloc.size());
    for (const auto& [addr_hex, j] : alloc.items()) {
        GenAccount a{};
        a.addr = hex_addr(addr_hex);
        if (j.contains("nonce")) a.nonce = hex_u64(j["nonce"].get<std::string>());
        if (j.contains("balance")) a.balance = hex_u256(j["balance"].get<std::string>());
        if (j.contains("code")) {
            if (auto code = decode_hex(j["code"].get<std::string>())) {
                if (!code->empty()) {
                    a.code = std::move(*code);
                    const auto h = silkworm::keccak256(ByteView{a.code.data(), a.code.size()});
                    std::memcpy(a.code_hash.bytes, h.bytes, 32);
                }
            }
        }
        if (j.contains("storage")) {
            for (const auto& [k_hex, v_hex] : j["storage"].items()) {
                const auto k = decode_hex(k_hex);
                const auto v = decode_hex(v_hex.get<std::string>());
                if (!k || !v) continue;
                if (k->empty() || k->size() > 32 || v->empty() || v->size() > 32) continue;
                // EEST writes slots unpadded ("0x22" is slot 0x22): left-pad,
                // as to_bytes32 does for the converter.
                evmc::bytes32 key{}, value{};
                std::memcpy(key.bytes + 32 - k->size(), k->data(), k->size());
                std::memcpy(value.bytes + 32 - v->size(), v->data(), v->size());
                if (!evmc::is_zero(value)) a.storage.emplace_back(key, value);
            }
        }
        out.push_back(std::move(a));
    }
    // Trie leaves go in strictly increasing key order; sort by the key they hash to.
    std::sort(out.begin(), out.end(), [](const GenAccount& l, const GenAccount& r) {
        evmc::bytes32 lk{}, rk{};
        const auto lh = silkworm::keccak256(ByteView{l.addr.bytes, 20});
        const auto rh = silkworm::keccak256(ByteView{r.addr.bytes, 20});
        std::memcpy(lk.bytes, lh.bytes, 32);
        std::memcpy(rk.bytes, rh.bytes, 32);
        return std::memcmp(lk.bytes, rk.bytes, 32) < 0;
    });
    return out;
}

//! One trie build: leaves in key order, every node captured with its path.
struct TrieBuild {
    evmc::bytes32 root{};
    //! (path nibbles, node rlp, node hash) in creation order.
    std::vector<std::tuple<Bytes, Bytes, evmc::bytes32>> nodes;
};

TrieBuild build_trie(const std::vector<std::pair<evmc::bytes32, Bytes>>& leaves) {
    TrieBuild out;
    trie::HashBuilder hb;
    hb.rlp_hash_collector = [&out](ByteView path_nibbles, ByteView node_rlp,
                                   const evmc::bytes32& node_hash) {
        Bytes path(path_nibbles.data(), path_nibbles.size());
        Bytes rlp(node_rlp.data(), node_rlp.size());
        out.nodes.emplace_back(std::move(path), std::move(rlp), node_hash);
    };
    for (const auto& [key, value] : leaves) {
        hb.add_leaf(trie::unpack_nibbles(ByteView{key.bytes, 32}), value);
    }
    out.root = hb.root_hash();
    return out;
}

//! Storage root of one account, its nonzero slots sorted by keccak(slot).
evmc::bytes32 storage_trie(const GenAccount& a, TrieBuild& nodes_out) {
    if (a.storage.empty()) return silkworm::kEmptyRoot;
    std::vector<std::pair<evmc::bytes32, Bytes>> leaves;
    leaves.reserve(a.storage.size());
    for (const auto& [slot, value] : a.storage) {
        evmc::bytes32 kh{};
        const auto h = silkworm::keccak256(ByteView{slot.bytes, 32});
        std::memcpy(kh.bytes, h.bytes, 32);
        Bytes leaf;
        silkworm::rlp::encode(leaf, silkworm::zeroless_view(ByteView{value.bytes, 32}));
        leaves.emplace_back(kh, std::move(leaf));
    }
    std::sort(leaves.begin(), leaves.end(),
              [](const auto& l, const auto& r) { return std::memcmp(l.first.bytes, r.first.bytes, 32) < 0; });
    TrieBuild b = build_trie(leaves);
    nodes_out.nodes.insert(nodes_out.nodes.end(),
                           std::make_move_iterator(b.nodes.begin()),
                           std::make_move_iterator(b.nodes.end()));
    return b.root;
}

//! State root over an alloc, plus every trie node (storage + account tries).
//! Used twice per subtest: the genesis store and the post-state check.
//! Fills each account's storage_root on the way (the caller stores the rows).
struct StateBuild {
    evmc::bytes32 root{};
    //! owner (0 = account trie, else keccak(address)), path, rlp, hash.
    std::vector<std::tuple<evmc::bytes32, Bytes, Bytes, evmc::bytes32>> nodes;
};

StateBuild build_state(std::vector<GenAccount>& accounts) {
    StateBuild out;
    std::vector<std::pair<evmc::bytes32, Bytes>> acct_leaves;
    acct_leaves.reserve(accounts.size());
    for (auto& a : accounts) {
        TrieBuild st;
        const evmc::bytes32 sroot = storage_trie(a, st);
        a.storage_root = sroot;
        evmc::bytes32 owner{};
        const auto oh = silkworm::keccak256(ByteView{a.addr.bytes, 20});
        std::memcpy(owner.bytes, oh.bytes, 32);
        for (auto& [path, rlp, hash] : st.nodes) {
            out.nodes.emplace_back(owner, std::move(path), std::move(rlp), hash);
        }
        Account wire{};
        std::memcpy(wire.addr, a.addr.bytes, 20);
        wire.nonce = a.nonce;
        std::memcpy(wire.balance, &a.balance, 32);
        std::memcpy(wire.code_hash, a.code_hash.bytes, 32);
        uint8_t buf[zilkworm::kAccRlpBufSize];
        const auto n = wire.rlp_into(buf, sroot);
        evmc::bytes32 kh{};
        const auto h = silkworm::keccak256(ByteView{a.addr.bytes, 20});
        std::memcpy(kh.bytes, h.bytes, 32);
        acct_leaves.emplace_back(kh, Bytes(reinterpret_cast<const uint8_t*>(buf), n));
    }
    std::sort(acct_leaves.begin(), acct_leaves.end(),
              [](const auto& l, const auto& r) { return std::memcmp(l.first.bytes, r.first.bytes, 32) < 0; });
    TrieBuild ab = build_trie(acct_leaves);
    for (auto& [path, rlp, hash] : ab.nodes) {
        out.nodes.emplace_back(evmc::bytes32{}, std::move(path), std::move(rlp), hash);
    }
    out.root = ab.root;
    return out;
}

// ---------------------------------------------------------------------------
// the genesis header, straight from the fixture's genesisBlockHeader
// ---------------------------------------------------------------------------

std::optional<silkworm::BlockHeader> parse_genesis_header(const json& g) {
    silkworm::BlockHeader h{};
    if (g.contains("parentHash")) h.parent_hash = hex_hash(g["parentHash"].get<std::string>());
    if (g.contains("uncleHash")) h.ommers_hash = hex_hash(g["uncleHash"].get<std::string>());
    if (g.contains("coinbase")) h.beneficiary = hex_addr(g["coinbase"].get<std::string>());
    if (g.contains("stateRoot")) h.state_root = hex_hash(g["stateRoot"].get<std::string>());
    if (g.contains("transactionsTrie")) h.transactions_root = hex_hash(g["transactionsTrie"].get<std::string>());
    if (g.contains("receiptTrie")) h.receipts_root = hex_hash(g["receiptTrie"].get<std::string>());
    if (g.contains("bloom")) {
        if (auto bloom = decode_hex(g["bloom"].get<std::string>())) {
            const size_t n = std::min<size_t>(bloom->size(), silkworm::kBloomByteLength);
            std::memcpy(h.logs_bloom.data() + silkworm::kBloomByteLength - n, bloom->data(), n);
        }
    }
    if (g.contains("difficulty")) h.difficulty = hex_u256(g["difficulty"].get<std::string>());
    if (g.contains("number")) h.number = hex_u64(g["number"].get<std::string>());
    if (g.contains("gasLimit")) h.gas_limit = hex_u64(g["gasLimit"].get<std::string>());
    if (g.contains("gasUsed")) h.gas_used = hex_u64(g["gasUsed"].get<std::string>());
    if (g.contains("timestamp")) h.timestamp = hex_u64(g["timestamp"].get<std::string>());
    if (g.contains("extraData")) {
        if (auto e = decode_hex(g["extraData"].get<std::string>())) h.extra_data = std::move(*e);
    }
    if (g.contains("mixHash")) h.prev_randao = hex_hash(g["mixHash"].get<std::string>());
    if (g.contains("nonce")) {
        if (auto n = decode_hex(g["nonce"].get<std::string>())) {
            const size_t k = std::min<size_t>(n->size(), 8);
            std::memcpy(h.nonce.data() + 8 - k, n->data() + n->size() - k, k);
        }
    }
    if (g.contains("baseFeePerGas")) h.base_fee_per_gas = hex_u256(g["baseFeePerGas"].get<std::string>());
    if (g.contains("withdrawalsRoot")) h.withdrawals_root = hex_hash(g["withdrawalsRoot"].get<std::string>());
    if (g.contains("blobGasUsed")) h.blob_gas_used = hex_u64(g["blobGasUsed"].get<std::string>());
    if (g.contains("excessBlobGas")) h.excess_blob_gas = hex_u64(g["excessBlobGas"].get<std::string>());
    if (g.contains("parentBeaconBlockRoot"))
        h.parent_beacon_block_root = hex_hash(g["parentBeaconBlockRoot"].get<std::string>());
    if (g.contains("requestsHash")) h.requests_hash = hex_hash(g["requestsHash"].get<std::string>());
    // Amsterdam (EIP-7928/7843): the genesis header carries both fields; a
    // genesis without them is a pre-Amsterdam header and its hash check says so.
    // slotNumber rides fixtures both ways: a number (a generator that maps the
    // CL's Uint64 straight to JSON writes one) and the hex string the EEST
    // header schema names. hex_u64 takes only the 0x form, so a number goes
    // through its own value.
    if (g.contains("blockAccessListHash"))
        h.block_access_list_hash = hex_hash(g["blockAccessListHash"].get<std::string>());
    if (g.contains("slotNumber")) {
        const auto& sn = g["slotNumber"];
        if (sn.is_number()) {
            h.slot_number = sn.get<uint64_t>();
        } else {
            h.slot_number = hex_u64(sn.get<std::string>());
        }
    }
    return h;
}

//! Build the test's store: flat rows, code, trie nodes, header, meta. All in one
//! transaction; `false` is a database error (the temp file said so on stderr).
bool store_genesis(HostDb& db, const std::vector<GenAccount>& accounts, const StateBuild& state,
                   const silkworm::BlockHeader& header, const silkworm::ChainConfig& chain) {
    auto w = db.begin_write();
    if (!w) return false;
    // The header store carries the header-only RLP (what commit_block puts and
    // what AncestorCache::read decodes); the genesis BLOCK RLP is what the
    // witness assembler re-encodes from Config::genesis.
    Bytes header_rlp;
    silkworm::rlp::encode(header_rlp, header);
    for (const auto& a : accounts) {
        if (!a.code.empty()) {
            if (!db.put_code(*w, a.code_hash, ByteView{a.code.data(), a.code.size()})) return false;
        }
        for (const auto& [slot, value] : a.storage) {
            if (!db.put_storage(*w, a.addr, slot, value)) return false;
        }
        AccountRow row{};
        row.nonce = a.nonce;
        row.balance = a.balance;
        row.code_hash = a.code_hash;
        row.storage_root = a.storage_root;
        if (!db.put_account(*w, a.addr, row)) return false;
    }
    for (const auto& [owner, path, rlp, hash] : state.nodes) {
        // Both stores, as chain_replay_test seeds one: by position (the path
        // store the fold descends) and by hash (the fallback §17.9 left in).
        if (!db.put_node(*w, hash, ByteView{rlp.data(), rlp.size()})) return false;
        if (!db.put_node_at(*w, owner, std::span<const uint8_t>{path.data(), path.size()}, hash,
                            ByteView{rlp.data(), rlp.size()}))
            return false;
    }
    if (!db.put_header(*w, header.number, header_rlp)) return false;
    if (!db.put_canonical(*w, header.number, header.hash())) return false;
    if (!db.put_hash2num(*w, header.hash(), header.number)) return false;
    Meta m{};
    m.head = header.number;
    m.head_hash = header.hash();
    m.state_root = header.state_root;
    m.chain_id = chain.chain_id;
    if (!db.put_meta(*w, m)) return false;
    return w->commit().has_value();
}

// ---------------------------------------------------------------------------
// one subtest
// ---------------------------------------------------------------------------

enum class Sub { kPass, kFail, kSkip };

//! Config::reuse_general_deltas on the newpayload-ideas line; the simplified
//! base retired the field (the general-deltas check is the only one there), so
//! the setter is a no-op on it -- detected, not macro-gated.
template <typename Config>
auto set_deltas(Config& pc, bool on, int) -> decltype(void(pc.reuse_general_deltas = on)) {
    pc.reuse_general_deltas = on;
}
template <typename Config>
void set_deltas(Config&, bool, long = 0) {}

//! Flags over the base configuration: the z6m_node defaults (node_defaults.hpp), or Config{} with --legacy-config.
struct EngineOptions {
    bool legacy{false};
    bool emit_witness{true};
    BlockPipeline::Config::Bal record_bal{BlockPipeline::Config::Bal::kAuto};
    bool reuse_deltas{false};
    bool payload_sax{false};  // --payload-sax: the request body parsed in one pass
    bool payload_scan{false};  // --payload-scan: the strict newPayload scan (node default unless --legacy-config)
    std::optional<uint8_t> reuse_mode;
    std::optional<bool> spec_race, front_overlap, root_writes_only, early_storage_fold, parallel_account_fold,
        witness_defer, reuse_per_field, acct_fold_deletes, read_memo, pass_ahead, walker_never, nocap_ahead;
    std::optional<size_t> acct_fold_min_updates;  // 0: every block with a branch root is split
    std::optional<uint64_t> spec_race_reexec_max_gas;
    std::optional<unsigned> parallel_folds;
    std::string stats_file;  // --stats-file: one engagement line appended per run
};

unsigned parallel_folds_of(const EngineOptions& o) {
    return o.parallel_folds.value_or(o.legacy ? 0u : zilkworm::host::node_defaults::kParallelFolds);
}

//! One mapping: the node's defaults (not with --legacy-config), then the flags, then the node's demotions.
void configure(BlockPipeline::Config& pc, const EngineOptions& o) {
    namespace nd = zilkworm::host::node_defaults;
    if (!o.legacy) nd::apply(pc);
    pc.emit_witness = o.emit_witness;
    pc.record_bal = o.record_bal;
    set_deltas(pc, o.reuse_deltas);
    if (o.reuse_mode) pc.reuse_mode = *o.reuse_mode;
    if (o.spec_race) pc.spec_race = *o.spec_race;
    if (o.spec_race_reexec_max_gas) pc.spec_race_reexec_max_gas = *o.spec_race_reexec_max_gas;
    if (o.front_overlap) pc.front_overlap = *o.front_overlap;
    if (o.root_writes_only) pc.root_writes_only = *o.root_writes_only;
    if (o.early_storage_fold) pc.early_storage_fold = *o.early_storage_fold;
    if (o.parallel_account_fold) pc.parallel_account_fold = *o.parallel_account_fold;
    if (o.acct_fold_deletes) pc.acct_fold_deletes = *o.acct_fold_deletes;
    if (o.acct_fold_min_updates) pc.account_fold_min_updates = *o.acct_fold_min_updates;
    if (o.witness_defer) pc.witness_defer = *o.witness_defer;
    if (o.reuse_per_field) pc.reuse_per_field = *o.reuse_per_field;
    if (o.read_memo) pc.read_memo = *o.read_memo;
    if (o.pass_ahead) pc.pass_ahead = *o.pass_ahead;
    if (o.walker_never) pc.walker_never = *o.walker_never;
    if (o.nocap_ahead) {
        pc.nocap_ahead = *o.nocap_ahead;
        pc.nocap_ahead_min_gas = 0;  // every transaction the pass runs itself
    }
    if (o.legacy) pc.spec_race_reexec_max_gas = pc.spec_race ? pc.spec_race_reexec_max_gas : 0;
    else nd::demote(pc, parallel_folds_of(o));
}

//! What the pipeline reported over the run's newPayload blocks (Outcome fields), for a gate that must show the
//! configuration was live.
struct Engagement {
    uint64_t blocks{0}, reuse_used{0}, early_mode1{0}, early_mode2{0}, early_used{0}, rwo{0}, folds_parallel{0},
        acct_fold_mode1{0}, acct_fold_dels{0}, scanned{0}, memo_blocks{0}, memo_hits{0}, wn_run{0}, wn_held{0}, wn_failed{0};
    void note(const BlockPipeline::Outcome& out) {
        ++blocks;
        reuse_used += out.reuse_used;
        early_mode1 += out.us.early_fold_mode == 1;
        early_mode2 += out.us.early_fold_mode == 2;
        early_used += out.us.early_fold_used > 0;
        rwo += out.us.rwo == 1;
        folds_parallel += out.us.folds_parallel > 0;
        acct_fold_mode1 += out.us.acct_fold_mode == 1;
        acct_fold_dels += out.us.acct_fold_dels > 0;
        memo_blocks += out.memo_hits > 0;
        memo_hits += out.memo_hits;
        if (out.wn) {
            wn_run += out.wn->run;
            wn_held += out.wn->held;
            wn_failed += out.wn->failed;
        }
    }
    std::string line() const {
        return "engaged: blocks=" + std::to_string(blocks) + " reuse_used=" + std::to_string(reuse_used) +
               " early_fold_mode1=" + std::to_string(early_mode1) + " early_fold_mode2=" + std::to_string(early_mode2) +
               " early_fold_used=" + std::to_string(early_used) + " rwo=" + std::to_string(rwo) +
               " folds_parallel=" + std::to_string(folds_parallel) + " acct_fold_mode1=" + std::to_string(acct_fold_mode1) +
               " acct_fold_dels=" + std::to_string(acct_fold_dels) +
               " scanned=" + std::to_string(scanned) + " memo_blocks=" + std::to_string(memo_blocks) +
               " memo_hits=" + std::to_string(memo_hits) + " wn_run=" + std::to_string(wn_run) +
               " wn_held=" + std::to_string(wn_held) + " wn_failed=" + std::to_string(wn_failed);
    }
};
Engagement g_engaged;

// Private temp dir per store, so a sync-failure marker beside the store file is removed with the dir.
struct TempDbPath {
    fs::path path;  //!< the store file
    fs::path dir;   //!< the store's private temp dir
    explicit TempDbPath(const std::string& tag) {
        static std::atomic<int> seq{0};
        const auto name = "z6m_eest_engine_" + tag + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++);
        dir = fs::temp_directory_path() / name;
        path = dir / (name + ".mdbx");
        cleanup();
        std::error_code ec;
        fs::create_directories(dir, ec);
    }
    ~TempDbPath() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

//! Directive versions and error codes: EEST serializes them as strings.
int json_int(const json& v, int dflt) {
    if (v.is_number()) return v.get<int>();
    if (v.is_string()) return std::atoi(v.get<std::string>().c_str());
    return dflt;
}

//! One JSON-RPC exchange with the node's engine handler. Returns the parsed
//! response object (its "result" or "error" is what the caller inspects).
json rpc(EngineApi& api, const std::string& method, json params) {
    json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", std::move(params)}};
    return json::parse(api.handle(req.dump()));
}

struct SubResult {
    Sub sub{Sub::kPass};
    std::string why;
};

SubResult run_subtest([[maybe_unused]] const std::string& name, const json& test, const EngineOptions& opts) {
    const auto net_it = silkworm::test::kNetworkConfig.find(
        test.value("network", std::string{}));
    if (net_it == silkworm::test::kNetworkConfig.end()) return {Sub::kSkip, "unknown network"};

    const auto& nps = test["engineNewPayloads"];
    if (!nps.is_array() || nps.empty()) return {Sub::kSkip, "no engineNewPayloads"};

    const auto g = test.find("genesisBlockHeader");
    if (g == test.end()) return {Sub::kSkip, "no genesisBlockHeader"};
    auto header = parse_genesis_header(*g);
    if (!header) return {Sub::kFail, "bad genesisBlockHeader"};
    auto accounts = parse_alloc(test["pre"]);  // build_state fills the roots
    StateBuild state = build_state(accounts);
    if (state.root != header->state_root) {
        return {Sub::kFail, "pre alloc root " + hex_of(state.root) + " != genesis header " +
                                hex_of(header->state_root)};
    }
    // The fixture carries the genesis hash it filled from this header: a field
    // mapping bug shows here before any payload runs.
    if (g->contains("hash") && header->hash() != hex_hash((*g)["hash"].get<std::string>())) {
        return {Sub::kFail, "genesis header hash " + hex_of(header->hash()) + " != fixture " +
                                g->at("hash").get<std::string>()};
    }

    TempDbPath tmp{"e"};
    HostDb::Options o{};
    o.map_size = 2ull << 30;  // subtests are small; 2 GiB of lazy address space
    auto db = HostDb::open(tmp.path, o);
    if (!db) return {Sub::kFail, "HostDb::open failed"};
    if (!store_genesis(**db, accounts, state, *header, net_it->second))
        return {Sub::kFail, "store_genesis failed"};

    BlockPipeline::Config pc{};
    pc.chain = &net_it->second;
    pc.network = test.value("network", std::string{"Mainnet"});
    pc.genesis.header = *header;
    configure(pc, opts);
    BlockPipeline pipe{**db, pc};
    pipe.refresh_head();

    EngineApi api{pipe, **db, net_it->second};
    api.set_payload_sax(opts.payload_sax);
    api.set_payload_scan(opts.payload_scan);
    api.set_outcome_observer([](const BlockPipeline::Outcome& out) { g_engaged.note(out); });
    struct ScanTally {  // the payloads --payload-scan read, at every return
        EngineApi& api;
        ~ScanTally() { g_engaged.scanned += api.payloads_scan_fast(); }
    } scan_tally{api};

    // 1. forkchoiceUpdated to the genesis must answer VALID (the consumer's
    // first step; safe and finalized stay zero as its ForkchoiceState leaves them).
    {
        const auto fcu_v = json_int(nps[0]["forkchoiceUpdatedVersion"], 3);
        const auto r = rpc(api, "engine_forkchoiceUpdatedV" + std::to_string(fcu_v),
                           json::array({json{{"headBlockHash", hex_of(header->hash())},
                                             {"safeBlockHash", hex_of(evmc::bytes32{})},
                                             {"finalizedBlockHash", hex_of(evmc::bytes32{})}}}));
        if (!r.contains("result") || r["result"]["payloadStatus"]["status"] != "VALID") {
            return {Sub::kFail, "forkchoice to genesis: " + r.dump()};
        }
    }

    for (size_t np_i = 0; np_i < nps.size(); ++np_i) {
        const auto& np = nps[np_i];
        const int np_v = json_int(np["newPayloadVersion"], 3);
        const int fcu_v = json_int(np["forkchoiceUpdatedVersion"], 3);
        if (np_v < 1 || np_v > 5 || fcu_v < 1 || fcu_v > 4)
            return {Sub::kSkip, "engine directive version " + std::to_string(np_v) + "/" +
                                    std::to_string(fcu_v)};

        const auto& params = np["params"];
        const auto r = rpc(api, "engine_newPayloadV" + std::to_string(np_v), params);

        if (np.contains("errorCode")) {
            const auto want = json_int(np["errorCode"], 0);
            if (!r.contains("error") || r["error"].value("code", 0) != want) {
                return {Sub::kFail, "want error code " + std::to_string(want) + ", got " + r.dump()};
            }
            continue;
        }

        const std::string want = np.contains("validationError") ? "INVALID" : "VALID";
        if (!r.contains("result")) {
            return {Sub::kFail, "want " + want + ", got rpc error: " + r.dump()};
        }
        const std::string got = r["result"].value("status", std::string{});
        if (got != want) {
            const std::string got_err =
                r["result"].contains("validationError") &&
                        !r["result"]["validationError"].is_null()
                    ? r["result"]["validationError"].dump()
                    : std::string{"null"};
            const auto h = pipe.head();
            return {Sub::kFail, "payload " + std::to_string(np_i) + ": status: want " + want +
                                    ", got " + got + " (" + got_err + "); head " +
                                    std::to_string(h.number) + "=" + hex_of(h.hash) +
                                    ", payload parent " + params[0]["parentHash"].get<std::string>() +
                                    ", number " + params[0]["blockNumber"].get<std::string>()};
        }
        if (want == "INVALID") {
            if (!r["result"].contains("validationError") ||
                r["result"]["validationError"].is_null()) {
                return {Sub::kFail, "INVALID without a validationError"};
            }
            const std::string got_err = r["result"]["validationError"].get<std::string>();
            const std::string want_err = np["validationError"].is_string()
                                             ? np["validationError"].get<std::string>()
                                             : np["validationError"].dump();
            // The class match: the engine names a ValidationResult; the map is the
            // state-transition runner's. A pre-insert answer names itself, and
            // each one satisfies only the expectation class it is: the size
            // short-circuit is RLP_BLOCK_LIMIT_EXCEEDED, the header commitment
            // is INVALID_BLOCK_HASH, and "malformed payload" is the payload's
            // own RLP -- INCORRECT_BLOCK_FORMAT or RLP_STRUCTURES_ENCODING.
            bool matched = false;
            if (const auto vr = magic_enum::enum_cast<silkworm::ValidationResult>(got_err)) {
                matched = silkworm::cmd::state_transition::eest_exception_match(*vr, want_err);
            } else {
                static const std::unordered_map<std::string_view, std::vector<std::string_view>>
                    pre_insert{
                        {"oversize-block", {"BlockException.RLP_BLOCK_LIMIT_EXCEEDED"}},
                        {"blockHash does not match payload", {"BlockException.INVALID_BLOCK_HASH"}},
                        {"malformed payload",
                         {"BlockException.INCORRECT_BLOCK_FORMAT", "BlockException.RLP_STRUCTURES_ENCODING"}},
                    };
                if (const auto it = pre_insert.find(got_err); it != pre_insert.end()) {
                    // One of the expectation's pipe-separated alternatives must be
                    // in the answer's own class; an expectation of another class
                    // does not match. The splitter rides a view of want_err:
                    // std::string::substr would hand tok a view of a temporary
                    // dead at the semicolon -- a freed chunk reads whatever
                    // free() wrote over its first bytes, and no long token
                    // matches again.
                    const std::string_view want_view = want_err;
                    size_t pos = 0;
                    while (pos <= want_view.size()) {
                        const auto sep = want_view.find('|', pos);
                        const auto end = (sep == std::string_view::npos) ? want_view.size() : sep;
                        const std::string_view tok = want_view.substr(pos, end - pos);
                        matched = std::find(it->second.begin(), it->second.end(), tok) != it->second.end();
                        if (matched || sep == std::string_view::npos) break;
                        pos = sep + 1;
                    }
                }
            }
            if (!matched) {
                return {Sub::kFail, "validationError: want " + want_err + ", got " + got_err};
            }
            continue;  // an INVALID payload gets no forkchoice (the consumer skips it)
        }

        const auto fcu = rpc(api, "engine_forkchoiceUpdatedV" + std::to_string(fcu_v),
                             json::array({json{{"headBlockHash", params[0]["blockHash"]},
                                               {"safeBlockHash", hex_of(evmc::bytes32{})},
                                               {"finalizedBlockHash", hex_of(evmc::bytes32{})}}}));
        if (!fcu.contains("result") || fcu["result"]["payloadStatus"]["status"] != "VALID") {
            return {Sub::kFail, "forkchoice to payload: " + fcu.dump()};
        }
    }

    // 4. the head is the fixture's lastblockhash, carrying the post state.
    if (test.contains("lastblockhash")) {
        const evmc::bytes32 want = hex_hash(test["lastblockhash"].get<std::string>());
        if (pipe.head().hash != want) {
            return {Sub::kFail, "lastblockhash: want " + hex_of(want) + ", got " +
                                    hex_of(pipe.head().hash)};
        }
    }
    if (test.contains("postState")) {
        auto post = parse_alloc(test["postState"]);
        const evmc::bytes32 want_root = build_state(post).root;
        if (want_root != pipe.head().state_root) {
            return {Sub::kFail, "postState root: want " + hex_of(want_root) + ", got " +
                                    hex_of(pipe.head().state_root)};
        }
    }
    return {Sub::kPass, {}};
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

bool on_off(std::string_view flag, const std::string& v) {
    if (v == "on") return true;
    if (v == "off") return false;
    std::cerr << flag << ": on or off\n";
    exit(2);
}

EngineOptions parse_flags(int argc, char** argv, int& first_file) {
    EngineOptions o{};
    for (int i = first_file; i < argc; ++i)  // anywhere: a flag's value is not a file either way
        if (std::string_view{argv[i]} == "--legacy-config") o.legacy = true;
    o.payload_scan = !o.legacy && zilkworm::host::node_defaults::kPayloadScan;
    const auto val = [&](std::string_view flag) -> std::string {
        if (first_file + 1 >= argc) {
            std::cerr << flag << ": needs a value\n";
            exit(2);
        }
        return argv[++first_file];
    };
    for (; first_file < argc; ++first_file) {
        const std::string a = argv[first_file];
        if (a == "--legacy-config") continue;
        else if (a == "--no-witness") o.emit_witness = false;
        else if (a == "--bal") o.record_bal = BlockPipeline::Config::Bal::kOn;
        else if (a == "--no-bal") o.record_bal = BlockPipeline::Config::Bal::kOff;
        else if (a == "--reuse-deltas") o.reuse_deltas = true;
        else if (a == "--reuse") o.reuse_mode = on_off(a, val(a)) ? 2 : 0;
        else if (a == "--spec-race") o.spec_race = on_off(a, val(a));
        else if (a == "--spec-race-reexec-max-gas") o.spec_race_reexec_max_gas = std::stoull(val(a));
        else if (a == "--root-writes-only") o.root_writes_only = on_off(a, val(a));
        else if (a == "--early-storage-fold") o.early_storage_fold = on_off(a, val(a));
        else if (a == "--parallel-account-fold") o.parallel_account_fold = on_off(a, val(a));
        else if (a == "--acct-fold-deletes") o.acct_fold_deletes = on_off(a, val(a));
        else if (a == "--acct-fold-min-updates") o.acct_fold_min_updates = static_cast<size_t>(std::stoull(val(a)));
        else if (a == "--witness-defer") o.witness_defer = on_off(a, val(a));
        else if (a == "--read-memo") o.read_memo = on_off(a, val(a));
        else if (a == "--pass-ahead") o.pass_ahead = on_off(a, val(a));
        else if (a == "--walker-never") o.walker_never = on_off(a, val(a));
        else if (a == "--nocap-ahead") o.nocap_ahead = on_off(a, val(a));
        else if (a == "--parallel-folds") o.parallel_folds = static_cast<unsigned>(std::stoul(val(a)));
        else if (a == "--stats-file") o.stats_file = val(a);
        else if (a == "--reuse-per-field" || a == "--front-overlap" || a == "--payload-sax" || a == "--payload-scan") {
            // bare = on; an on|off value rides when given
            bool v = true;
            if (first_file + 1 < argc && (std::string_view{argv[first_file + 1]} == "on" ||
                                          std::string_view{argv[first_file + 1]} == "off"))
                v = std::string_view{argv[++first_file]} == "on";
            if (a == "--reuse-per-field") o.reuse_per_field = v;
            else if (a == "--front-overlap") o.front_overlap = v;
            else if (a == "--payload-sax") o.payload_sax = v;
            else o.payload_scan = v;
        } else if (a.rfind("--", 0) == 0) {
            std::cerr << "unknown flag: " << a << "\n";
            exit(2);
        } else break;  // the first file
    }
    return o;
}

}  // namespace

int main(int argc, char** argv) {
    int first_file = 1;
    const EngineOptions opts = parse_flags(argc, argv, first_file);
    if (first_file >= argc) {
        std::cerr << "usage: z6m_eest_engine [flags] <fixture.json> ...\n";
        return 2;
    }

    zilkworm::host::parallel_folds_setting().store(parallel_folds_of(opts));
    if (!opts.legacy) silkworm::set_shared_code_cache(zilkworm::host::node_defaults::kSharedCodeCache);
    size_t passed = 0, failed = 0, skipped = 0, files = 0;
    for (int i = first_file; i < argc; ++i) {
        const fs::path p{argv[i]};
        std::ifstream f(p, std::ios::binary);
        if (f.fail()) {
            std::cerr << "cannot read " << p << "\n";
            return 3;
        }
        const std::string text{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>{}};
        json root;
        try {
            root = json::parse(text);
        } catch (const std::exception& e) {
            std::cerr << p << ": json parse error: " << e.what() << "\n";
            return 3;
        }
        ++files;
        for (const auto& [name, test] : root.items()) {
            SubResult r;
            try {
                r = run_subtest(name, test, opts);
            } catch (const std::exception& e) {
                r = {Sub::kFail, std::string{"exception: "} + e.what()};
            }
            switch (r.sub) {
                case Sub::kPass:
                    ++passed;
                    sys_println(("PASS " + name).c_str());
                    break;
                case Sub::kFail:
                    ++failed;
                    sys_println(("FAIL " + name + ": " + r.why).c_str());
                    break;
                case Sub::kSkip:
                    ++skipped;
                    sys_println(("SKIP " + name + ": " + r.why).c_str());
                    break;
            }
        }
    }
    sys_println(("eest-engine: files=" + std::to_string(files) + " passed=" + std::to_string(passed) +
                 " failed=" + std::to_string(failed) + " skipped=" + std::to_string(skipped))
                    .c_str());
    sys_println(g_engaged.line().c_str());
    if (!opts.stats_file.empty()) {
        std::ofstream sf(opts.stats_file, std::ios::app);  // one short line: appends of parallel runs do not interleave
        sf << g_engaged.line() << "\n";
    }
    if (failed > 0) return 1;
    if (passed == 0) return 2;  // every subtest skipped
    return 0;
}