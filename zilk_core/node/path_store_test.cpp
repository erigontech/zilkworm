// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Does the path-keyed node store hold every position the trie references?
//
// Impl unit 17 §17.9. On a live hoodi node the answer is no: one storage trie
// carried 65 stale and 206 absent positions against 61,739,298 clean ones in
// the account trie, and every missing node was in the hash-keyed table. Nothing
// is lost -- position is. That difference is invisible in production because the
// hash-keyed table answers what the path store gets wrong, which is exactly why
// the hash-keyed write cannot be removed yet.
//
// So this test writes ONLY path-keyed rows. There is no hash table to fall back
// to, which turns a masked inconsistency into a hard failure, and then walks the
// finished trie and checks every reference against the row at that position.
//
// The account trie being clean while storage tries are not points at deletions:
// storage is where slots get cleared, and clearing is what collapses a branch,
// merges an extension, and moves a subtree whose own nodes never changed and so
// never reached the sink.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <bit>
#include <cstring>
#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <vector>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/snapshot_import.hpp>
#include <zilk_core/node/trie_test_util.hpp>
#include <zilk_core/node/witness_recorder.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

struct TempDb {
    std::filesystem::path dir;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_pathstore_" + std::string{tag} + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~TempDb() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::unique_ptr<HostDb> open() {
        HostDb::Options o{};
        o.map_size = 512ull << 20;
        auto db = HostDb::open(dir / "state.mdbx", o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

evmc::bytes32 kec(ByteView v) { return std::bit_cast<evmc::bytes32>(silkworm::keccak256(v)); }

evmc::bytes32 be32(uint64_t v) {
    evmc::bytes32 o{};
    for (int i = 0; i < 8; ++i) o.bytes[31 - static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
    return o;
}

//! A slot change, in the shape GridMPT wants: previous value and current value,
//! zero meaning absent.
struct SlotChange {
    evmc::bytes32 slot;
    evmc::bytes32 before;
    evmc::bytes32 after;
};

//! Fold `changes` into the trie rooted at `prev_root` and write ONLY the
//! path-keyed rows the sink emits. Returns the new root.
evmc::bytes32 fold_and_store(HostDb& db, const evmc::bytes32& owner,
                             const evmc::bytes32& prev_root,
                             const std::vector<SlotChange>& changes, bool& failed) {
    failed = false;
    auto txn = db.begin_write();
    REQUIRE(txn.has_value());

    auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
    ::zilkworm::DirectState direct{std::span<uint8_t>{blob.data(), blob.size()}};
    DbHostBackend backend{db, *txn};
    WitnessRecorder rec;
    direct.attach_host(backend, rec);

    CollectingNodeSink sink;
    ::zilkworm::GridMPT<true> trie{direct, silkworm::kEmptyRoot};
    trie.set_node_sink(&sink);
    trie.set_trie_label("storage");

    std::vector<::zilkworm::TrieNodeFlat> upd;
    upd.reserve(changes.size());
    for (const auto& c : changes) {
        if (c.before == c.after) continue;
        auto& node = upd.emplace_back(kec(ByteView{c.slot.bytes, 32}));
        if (!evmc::is_zero(c.before)) {
            Bytes iv;
            silkworm::rlp::encode(iv, silkworm::zeroless_view(ByteView{c.before.bytes, 32}));
            node.self_initial_len = static_cast<uint8_t>(iv.size());
            std::memcpy(node.buf, iv.data(), iv.size());
        }
        Bytes cv;
        if (!evmc::is_zero(c.after)) {
            silkworm::rlp::encode(cv, silkworm::zeroless_view(ByteView{c.after.bytes, 32}));
        } else {
            cv.push_back(0x80);
        }
        node.current_off = 40;
        node.current_len = static_cast<uint8_t>(cv.size());
        std::memcpy(node.buf + 40, cv.data(), cv.size());
    }
    std::sort(upd.begin(), upd.end());

    trie.set_owner(owner);
    trie.reset(prev_root);
    auto root = trie.calc_root_from_updates({upd.data(), upd.size()});
    if (trie.failed()) {
        failed = true;
        return {};
    }
    if (evmc::is_zero(root)) root = silkworm::kEmptyRoot;

    for (const auto& np : sink.puts()) {
        const ByteView r{np.rlp.data(), np.rlp.size()};
        REQUIRE(db.put_node_at(*txn, np.owner, {np.path.data(), np.path_len}, np.hash, r)
                    .has_value());
        // Deliberately NO put_node here: the hash-keyed table is what masks the
        // gap this test exists to find.
    }
    REQUIRE(txn->commit().has_value());
    return root;
}

struct WalkResult {
    size_t checked{0};
    size_t stale{0};
    size_t absent{0};
    std::vector<std::string> notes;
};

//! Descend from `root`, checking every reference against the row at that
//! position. Same question z6m_dbstat --walk asks a live database.
WalkResult walk(const HostDb& db, const evmc::bytes32& owner, const evmc::bytes32& root) {
    WalkResult out{};
    if (root == silkworm::kEmptyRoot) return out;
    auto txn = db.begin_read();
    REQUIRE(txn.has_value());

    struct Item {
        std::vector<uint8_t> path;
        evmc::bytes32 expect;
    };
    std::vector<Item> queue{{{}, root}};
    while (!queue.empty()) {
        const Item it = std::move(queue.back());
        queue.pop_back();
        std::string ph;
        for (uint8_t n : it.path) ph.push_back("0123456789abcdef"[n & 0x0F]);

        auto row = db.get_node_at(*txn, owner, {it.path.data(), it.path.size()});
        if (!row) {
            ++out.absent;
            if (out.notes.size() < 12) out.notes.push_back("ABSENT /" + ph);
            continue;
        }
        ++out.checked;
        if (!node_hash_matches(row->first, it.expect)) {
            ++out.stale;
            if (out.notes.size() < 12) out.notes.push_back("STALE /" + ph);
            continue;
        }

        std::vector<ByteView> items;
        {
            ByteView v{row->second};
            auto h = silkworm::rlp::decode_header(v);
            if (!h || !h->list) continue;
            while (!v.empty()) {
                auto ih = silkworm::rlp::decode_header(v);
                if (!ih || ih->payload_length > v.size()) break;
                items.emplace_back(v.data(), ih->payload_length);
                v.remove_prefix(ih->payload_length);
                if (items.size() > 17) { items.clear(); break; }
            }
        }
        if (items.size() == 17) {
            for (size_t i = 0; i < 16; ++i) {
                if (items[i].size() != 32) continue;
                Item child{};
                child.path = it.path;
                child.path.push_back(static_cast<uint8_t>(i));
                std::memcpy(child.expect.bytes, items[i].data(), 32);
                queue.push_back(std::move(child));
            }
        } else if (items.size() == 2 && items[1].size() == 32 && !items[0].empty()) {
            const uint8_t first = items[0][0];
            if ((first & 0x20) != 0) continue;  // leaf
            Item child{};
            child.path = it.path;
            if ((first & 0x10) != 0) child.path.push_back(static_cast<uint8_t>(first & 0x0F));
            for (size_t i = 1; i < items[0].size(); ++i) {
                child.path.push_back(static_cast<uint8_t>(items[0][i] >> 4));
                child.path.push_back(static_cast<uint8_t>(items[0][i] & 0x0F));
            }
            std::memcpy(child.expect.bytes, items[1].data(), 32);
            queue.push_back(std::move(child));
        }
    }
    return out;
}

//! The root a from-scratch build of `live` reaches, for comparison.
evmc::bytes32 expected_root(const std::map<evmc::bytes32, evmc::bytes32,
                                           zilkworm::host::testutil::Bytes32Less>& live) {
    zilkworm::host::testutil::LeafMap leaves;
    for (const auto& [slot, val] : live) {
        if (evmc::is_zero(val)) continue;
        Bytes v;
        silkworm::rlp::encode(v, silkworm::zeroless_view(ByteView{val.bytes, 32}));
        leaves.emplace(kec(ByteView{slot.bytes, 32}), v);
    }
    bool bad = false;
    const auto r = zilkworm::host::testutil::gridmpt_root(leaves, &bad);
    REQUIRE_FALSE(bad);
    return r;
}

}  // namespace

TEST_CASE("the path store holds every position a storage trie references",
          "[node][pathstore][unit17]") {
    TempDb tmp{"collapse"};
    auto db = tmp.open();
    const auto owner = kec(ByteView{reinterpret_cast<const uint8_t*>("owner"), 5});

    std::map<evmc::bytes32, evmc::bytes32, zilkworm::host::testutil::Bytes32Less> live;
    evmc::bytes32 root = silkworm::kEmptyRoot;
    bool failed = false;

    // Build a trie big enough to have real branches and extensions.
    {
        std::vector<SlotChange> ch;
        for (uint64_t i = 1; i <= 400; ++i) {
            const auto slot = be32(i);
            const auto val = be32(0x1000000 + i * 7919);
            ch.push_back({slot, {}, val});
            live[slot] = val;
        }
        root = fold_and_store(*db, owner, root, ch, failed);
        REQUIRE_FALSE(failed);
        REQUIRE(root == expected_root(live));
        const auto w = walk(*db, owner, root);
        INFO("after the initial build");
        CHECK(w.stale == 0);
        CHECK(w.absent == 0);
        CHECK(w.checked > 10);
    }

    // Now delete slots. A deletion is what collapses a branch to a single child,
    // which turns it into an extension, which merges with the extension above --
    // and every one of those moves a subtree whose own nodes did not change.
    for (int round = 0; round < 8; ++round) {
        std::vector<SlotChange> ch;
        size_t k = 0;
        for (auto& [slot, val] : live) {
            if (evmc::is_zero(val)) continue;
            if ((k + static_cast<size_t>(round)) % 3 == 0) {
                ch.push_back({slot, val, {}});
                val = evmc::bytes32{};
            }
            ++k;
        }
        if (ch.empty()) break;
        root = fold_and_store(*db, owner, root, ch, failed);
        INFO("deletion round " << round);
        REQUIRE_FALSE(failed);
        CHECK(root == expected_root(live));

        const auto w = walk(*db, owner, root);
        std::string detail;
        for (const auto& n : w.notes) detail += n + " ";
        INFO("round " << round << ": " << w.checked << " checked, " << w.stale << " stale, "
                      << w.absent << " absent -- " << detail);
        CHECK(w.stale == 0);
        CHECK(w.absent == 0);
    }
}

TEST_CASE("the import writes a row for every position a storage trie references",
          "[node][pathstore][unit17]") {
    // The collapse test above passes, which rules out the first guess: in a
    // radix trie a node's path is its key prefix, so collapsing an ancestor
    // removes intermediate nodes but does not move the survivors. Nothing is
    // relocated, so nothing can be left behind by relocation.
    //
    // That leaves the other engine. Storage rows on a live node come from the
    // importer's HashBuilder, not from GridMPT, and GridMPT only ever
    // materialises the nodes an update path runs through -- a node that is
    // referenced but never on an update path is never re-emitted, so its row is
    // whatever the import left. If the import's position coverage has holes,
    // they sit there until a fold happens to descend through one.
    TempDb tmp{"import"};
    auto db = tmp.open();

    // One account with a storage trie large enough to have inlined leaves,
    // stored leaves, branches and extensions.
    evmc::address addr{};
    addr.bytes[19] = 0x11;
    std::map<evmc::bytes32, evmc::bytes32, zilkworm::host::testutil::Bytes32Less> slots;
    for (uint64_t i = 1; i <= 3000; ++i) {
        // Mixed value widths on purpose: a leaf under 32 bytes is inlined into
        // its parent and has no row of its own, and the boundary between the two
        // is where a coverage bug would hide.
        slots[be32(i)] = (i % 3 == 0) ? be32(i) : kec(ByteView{reinterpret_cast<uint8_t*>(&i),
                                                              sizeof i});
    }

    std::vector<uint8_t> acct, stor, code, hdrs;
    auto put_u64 = [](uint64_t v, std::vector<uint8_t>& o) {
        for (int i = 0; i < 8; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
    };
    auto put_u32 = [](uint32_t v, std::vector<uint8_t>& o) {
        for (int i = 0; i < 4; ++i) o.push_back(static_cast<uint8_t>(v >> (8 * i)));
    };
    acct.insert(acct.end(), addr.bytes, addr.bytes + 20);
    put_u64(1, acct);
    const auto bal = be32(1234);
    acct.insert(acct.end(), bal.bytes, bal.bytes + 32);
    acct.insert(acct.end(), silkworm::kEmptyHash.bytes, silkworm::kEmptyHash.bytes + 32);
    for (const auto& [slot, val] : slots) {
        stor.insert(stor.end(), addr.bytes, addr.bytes + 20);
        stor.insert(stor.end(), slot.bytes, slot.bytes + 32);
        stor.insert(stor.end(), val.bytes, val.bytes + 32);
    }

    const auto sroot = expected_root(slots);
    zilkworm::host::testutil::LeafMap acct_leaves;
    {
        ::zilkworm::Account a{};
        std::memcpy(a.addr, addr.bytes, 20);
        a.nonce = 1;
        const auto b = intx::be::load<intx::uint256>(bal.bytes);
        std::memcpy(a.balance, &b, 32);
        std::memcpy(a.code_hash, silkworm::kEmptyHash.bytes, 32);
        uint8_t buf[zilkworm::kAccRlpBufSize];
        const uint8_t n = a.rlp_into(buf, sroot);
        acct_leaves.emplace(kec(ByteView{addr.bytes, 20}), Bytes{buf, buf + n});
    }
    bool bad = false;
    const auto state_root = zilkworm::host::testutil::gridmpt_root(acct_leaves, &bad);
    REQUIRE_FALSE(bad);

    silkworm::BlockHeader h{};
    h.number = 100;
    h.state_root = state_root;
    h.gas_limit = 30'000'000;
    h.timestamp = 1'700'000'000;
    h.difficulty = 0;
    h.base_fee_per_gas = 7;
    Bytes hrlp;
    silkworm::rlp::encode(hrlp, h);
    put_u64(100, hdrs);
    put_u32(static_cast<uint32_t>(hrlp.size()), hdrs);
    hdrs.insert(hdrs.end(), hrlp.begin(), hrlp.end());

    auto write_all = [&](const char* ext, const std::vector<uint8_t>& v) {
        std::FILE* f = std::fopen((tmp.dir / ("d" + std::string{ext})).c_str(), "wb");
        REQUIRE(f != nullptr);
        if (!v.empty()) REQUIRE(std::fwrite(v.data(), 1, v.size(), f) == v.size());
        REQUIRE(std::fclose(f) == 0);
    };
    write_all(".acct", acct);
    write_all(".stor", stor);
    write_all(".code", code);
    write_all(".hdrs", hdrs);
    {
        const std::string meta =
            "{\"chain\": \"mainnet\", \"block_number\": 100, \"block_hash\": \"0x" +
            silkworm::to_hex(ByteView{h.hash().bytes, 32}) + "\", \"state_root\": \"0x" +
            silkworm::to_hex(ByteView{state_root.bytes, 32}) + "\"}\n";
        write_all(".meta.json", std::vector<uint8_t>{meta.begin(), meta.end()});
    }

    ImportOptions io{};
    io.dump = {tmp.dir / "d.acct", tmp.dir / "d.stor", tmp.dir / "d.code", tmp.dir / "d.hdrs",
               tmp.dir / "d.meta.json"};
    io.tmp_dir = tmp.dir / "tmp";
    auto rep = import_dump(*db, io);
    REQUIRE(rep.has_value());
    REQUIRE(rep->root_ok);

    const auto owner = kec(ByteView{addr.bytes, 20});
    const auto w = walk(*db, owner, sroot);
    std::string detail;
    for (const auto& n : w.notes) detail += n + " ";
    INFO(w.checked << " checked, " << w.stale << " stale, " << w.absent << " absent -- "
                   << detail);
    CHECK(w.checked > 10);
    CHECK(w.stale == 0);
    CHECK(w.absent == 0);

    // And the account trie, from the same import.
    const auto aw = walk(*db, evmc::bytes32{}, state_root);
    INFO("account trie: " << aw.checked << " checked, " << aw.stale << " stale, " << aw.absent
                          << " absent");
    CHECK(aw.stale == 0);
    CHECK(aw.absent == 0);
}

TEST_CASE("two positions holding the same node each need a row",
          "[node][pathstore][unit17]") {
    // Neither of the tests above reproduces §17.9, which leaves what production
    // does that they do not: it folds every storage trie in a block through ONE
    // sink. And CollectingNodeSink dedups by hash.
    //
    // Dedup by hash is right for a hash-keyed store, where one row serves every
    // position that references it, and wrong for a path-keyed one, where each
    // position is its own row. Two contracts with the same storage layout -- the
    // same token, the same proxy, the same anything deployed twice -- produce the
    // same node under two owners, and the second gets no row.
    //
    // The sink already counts distinct positions separately from deduped puts.
    // This is the difference between those two numbers, as a defect.
    TempDb tmp{"shared"};
    auto db = tmp.open();

    const auto owner_a = kec(ByteView{reinterpret_cast<const uint8_t*>("aaaa"), 4});
    const auto owner_b = kec(ByteView{reinterpret_cast<const uint8_t*>("bbbb"), 4});
    REQUIRE(owner_a != owner_b);

    std::map<evmc::bytes32, evmc::bytes32, zilkworm::host::testutil::Bytes32Less> live;
    std::vector<SlotChange> ch;
    for (uint64_t i = 1; i <= 120; ++i) {
        const auto slot = be32(i);
        const auto val = kec(ByteView{reinterpret_cast<uint8_t*>(&i), sizeof i});
        ch.push_back({slot, {}, val});
        live[slot] = val;
    }
    const auto want_root = expected_root(live);

    // Both owners, one sink, one transaction -- a block touching two contracts
    // that happen to hold identical storage.
    auto txn = db->begin_write();
    REQUIRE(txn.has_value());
    auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
    ::zilkworm::DirectState direct{std::span<uint8_t>{blob.data(), blob.size()}};
    DbHostBackend backend{*db, *txn};
    WitnessRecorder rec;
    direct.attach_host(backend, rec);
    CollectingNodeSink sink;
    ::zilkworm::GridMPT<true> trie{direct, silkworm::kEmptyRoot};
    trie.set_node_sink(&sink);

    std::vector<::zilkworm::TrieNodeFlat> upd;
    for (const auto& c : ch) {
        auto& node = upd.emplace_back(kec(ByteView{c.slot.bytes, 32}));
        Bytes cv;
        silkworm::rlp::encode(cv, silkworm::zeroless_view(ByteView{c.after.bytes, 32}));
        node.current_off = 40;
        node.current_len = static_cast<uint8_t>(cv.size());
        std::memcpy(node.buf + 40, cv.data(), cv.size());
    }
    std::sort(upd.begin(), upd.end());

    for (const auto& owner : {owner_a, owner_b}) {
        trie.set_owner(owner);
        trie.reset(silkworm::kEmptyRoot);
        const auto r = trie.calc_root_from_updates({upd.data(), upd.size()});
        REQUIRE_FALSE(trie.failed());
        CHECK(r == want_root);
    }

    INFO("sink saw " << sink.put_calls() << " put calls, " << sink.distinct_positions()
                     << " distinct positions, and kept " << sink.puts().size() << " puts");
    // The sink must keep one put per position, not one per hash. Two owners with
    // identical tries means every position is emitted twice under different
    // owners, so the counts differ by exactly the trie's size when hash dedup is
    // in the way.
    CHECK(sink.puts().size() == sink.distinct_positions());

    for (const auto& np : sink.puts()) {
        const ByteView r{np.rlp.data(), np.rlp.size()};
        REQUIRE(db->put_node_at(*txn, np.owner, {np.path.data(), np.path_len}, np.hash, r)
                    .has_value());
    }
    REQUIRE(txn->commit().has_value());

    for (const auto& owner : {owner_a, owner_b}) {
        const auto w = walk(*db, owner, want_root);
        std::string detail;
        for (const auto& n : w.notes) detail += n + " ";
        INFO("owner " << silkworm::to_hex(ByteView{owner.bytes, 32}) << ": " << w.checked
                      << " checked, " << w.stale << " stale, " << w.absent << " absent -- "
                      << detail);
        CHECK(w.stale == 0);
        CHECK(w.absent == 0);
    }
}

TEST_CASE("path store: the verdict rerun's payload check rejects a row corrupted in place",
          "[node][pathstore][triefault]") {
    TempDb tmp{"payload"};
    auto db = tmp.open();
    const evmc::bytes32 owner{};
    bool failed = false;
    const auto root = fold_and_store(*db, owner, silkworm::kEmptyRoot,
                                     {{be32(1), evmc::bytes32{}, be32(2)}, {be32(2), evmc::bytes32{}, be32(3)}},
                                     failed);
    REQUIRE_FALSE(failed);
    REQUIRE(root != silkworm::kEmptyRoot);

    auto rt = db->begin_read();
    REQUIRE(rt.has_value());
    const auto row = db->get_node_at(*rt, owner, {});
    REQUIRE(row.has_value());
    Bytes bad{row->second.begin(), row->second.end()};
    const auto fp = row->first;  // the fingerprint a reference compare sees
    rt->abort();
    bad[0] ^= 0x01;  // payload corrupted in place, fingerprint untouched

    {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->put_node_at(*w, owner, {}, fp, ByteView{bad}).has_value());
        REQUIRE(w->commit().has_value());
    }

    auto r = db->begin_read();
    REQUIRE(r.has_value());
    CHECK(db->get_node_at(*r, owner, {}).has_value());  // the fingerprint still matches the reference
    CHECK_FALSE(db->get_node_at(*r, owner, {}, /*verify*/true).has_value());  // the rehash does not
    r->abort();
}
