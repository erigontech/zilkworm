// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --parallel-account-fold: folding the account trie on other threads must change nothing.
//
// run_account_fold (dev/parallel_folds.hpp) splits the fold of the account trie over the 16 children of its root,
// folds the parts on the helper pool and merges them into the root. The claim is that nothing observable differs
// from GridMPT's own serial fold: not the root, not one row put into the sink nor the order of the rows, not an
// unlink, not one node the recorder saw (so not one byte of the witness), not a counter the pipeline reports.
// These tests build account tries of every shape the split has to meet -- deep and shallow, dense and sparse,
// with extensions under the root and at it, a root that is a leaf, a root of two children, a trie with nothing
// in it -- run blocks of changes, inserts and read-only proofs over them (and, where it must decline, deletes),
// fold each one both ways from the same nodes, and compare all of it.
//
// A result that is merely right is not enough: a part that fails is covered for by the serial fold, so the
// runs that must split also assert that they did, and with how many parts.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <cstring>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/dev/parallel_folds.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/thread_pool.hpp>
#include <zilk_core/node/witness_recorder.hpp>

namespace {

using silkworm::ByteView;
using silkworm::Bytes;
using silkworm::cmd::state_transition::AccountFoldOut;
using silkworm::cmd::state_transition::AccountFoldWhy;
using silkworm::cmd::state_transition::FoldStats;
using silkworm::cmd::state_transition::kParallelAccountFoldMinUpdates;
using silkworm::cmd::state_transition::ParallelFolds;
using silkworm::cmd::state_transition::run_account_fold;
using zilkworm::DirectState;
using zilkworm::GridMPT;
using zilkworm::HostBackend;
using zilkworm::NodeSink;
using zilkworm::TrieNodeFlat;
using zilkworm::WitnessSink;
using zilkworm::host::BlockWriteSet;
using zilkworm::host::CollectingNodeSink;

//! splitmix64: deterministic and the same everywhere, so a failing seed replays.
struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s{seed} {}
    uint64_t next() {
        uint64_t z = (s += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    uint32_t below(uint32_t n) { return static_cast<uint32_t>(next() % n); }
    bool pct(uint32_t p) { return below(100) < p; }
};

struct KeyLess {
    bool operator()(const evmc::bytes32& a, const evmc::bytes32& b) const {
        return std::memcmp(a.bytes, b.bytes, 32) < 0;
    }
};
using Leaves = std::map<evmc::bytes32, Bytes, KeyLess>;

//! The nodes a database would hold for one trie: by position, as the node reads ask for them, and by hash.
struct MemNodes {
    std::map<std::string, std::pair<evmc::bytes32, Bytes>> by_path;  //!< owner ++ path nibbles
    std::unordered_map<std::string, Bytes> by_hash;

    static std::string path_key(const evmc::bytes32& owner, std::span<const uint8_t> path) {
        std::string k{reinterpret_cast<const char*>(owner.bytes), 32};
        k.append(reinterpret_cast<const char*>(path.data()), path.size());
        return k;
    }
    void put(const BlockWriteSet::NodePut& p) {
        by_path[path_key(p.owner, std::span<const uint8_t>{p.path.data(), p.path_len})] = {p.hash, p.rlp};
        by_hash[std::string{reinterpret_cast<const char*>(p.hash.bytes), 32}] = p.rlp;
    }
};

//! A node source over MemNodes. Read-only, so any number of threads may share one.
class MemBackend final : public HostBackend {
  public:
    explicit MemBackend(const MemNodes& n) : n_{n} {}
    bool get_account(const evmc::address&, zilkworm::Account&) const noexcept override { return false; }
    bool get_storage(const evmc::address&, const evmc::bytes32&, evmc::bytes32&) const noexcept override {
        return false;
    }
    ByteView get_code(const evmc::bytes32&,
                               std::shared_ptr<const Bytes>* /*held*/ = nullptr) const noexcept override { return {}; }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override {
        const auto it = n_.by_hash.find(std::string{reinterpret_cast<const char*>(h.bytes), 32});
        if (it == n_.by_hash.end()) return std::nullopt;
        return ByteView{it->second.data(), it->second.size()};
    }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                                  std::span<const uint8_t> path) const noexcept override {
        const auto it = n_.by_path.find(MemNodes::path_key(owner, path));
        if (it == n_.by_path.end()) return std::nullopt;
        return std::make_pair(it->second.first, ByteView{it->second.second.data(), it->second.second.size()});
    }

  private:
    const MemNodes& n_;
};

//! A backend whose reads of some positions go wrong, to show that the serial fold covers for a part that cannot fold.
class FaultyBackend final : public HostBackend {
  public:
    enum class Mode { kMissing, kStale, kFallback };
    FaultyBackend(std::unique_ptr<HostBackend> inner, Mode mode, uint32_t every)
        : inner_{std::move(inner)}, mode_{mode}, every_{every} {}
    bool get_account(const evmc::address& a, zilkworm::Account& o) const noexcept override { return inner_->get_account(a, o); }
    bool get_storage(const evmc::address& a, const evmc::bytes32& k, evmc::bytes32& o) const noexcept override {
        return inner_->get_storage(a, k, o);
    }
    ByteView get_code(const evmc::bytes32& h,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept override { return inner_->get_code(h, held); }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override {
        if (mode_ == Mode::kMissing) return std::nullopt;
        return inner_->get_node(h);
    }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                                  std::span<const uint8_t> path) const noexcept override {
        auto r = inner_->get_node_at(owner, path);
        if (!r) return r;
        uint32_t h = 2166136261u;
        for (const uint8_t b : path) h = (h ^ b) * 16777619u;
        if (h % every_ != 0) return r;
        if (mode_ == Mode::kStale) {
            r->first.bytes[0] ^= 0xFF;
            return r;
        }
        return std::nullopt;
    }

  private:
    std::unique_ptr<HostBackend> inner_;
    Mode mode_;
    uint32_t every_;
};

//! The witness recorder's node half, for a state attached to the in-memory source.
class MemRecorder final : public WitnessSink {
  public:
    void note_account(const evmc::address&, const zilkworm::Account&) noexcept override { ++other; }
    void note_absent_account(const evmc::address&) noexcept override { ++other; }
    void note_storage(const evmc::address&, const evmc::bytes32&, const evmc::bytes32&) noexcept override { ++other; }
    void note_code(const evmc::bytes32&, ByteView) noexcept override { ++other; }
    void note_node(const evmc::bytes32& h, ByteView rlp) noexcept override {
        nodes.try_emplace(std::string{reinterpret_cast<const char*>(h.bytes), 32}, Bytes{rlp.data(), rlp.size()});
        ++calls;
    }
    std::map<std::string, Bytes> nodes;
    size_t calls{0}, other{0};
};

//! A state over nothing, to fold against: the nodes come from the source it is attached to.
struct Fold {
    std::vector<uint8_t> blob = DirectState::build_blob_from_accounts({}, {}, {});
    DirectState state{std::span<uint8_t>{blob.data(), blob.size()}};
    Fold() { REQUIRE(state.sanitize()); }
};

//! Everything a fold leaves that another fold of the same updates is compared against.
struct Result {
    evmc::bytes32 root{};
    bool failed{false};
    std::vector<BlockWriteSet::NodePut> puts;
    std::vector<evmc::bytes32> unlinks;
    size_t put_calls{0}, distinct{0};
    std::map<std::string, Bytes> nodes;
    size_t note_calls{0};
    uint64_t checks{0}, walk_bad{0}, drift{0};
    unsigned missing{0};
    DirectState::NodeSourceStats stats{};
    std::vector<evmc::bytes32> missing_hashes;
    FoldStats fs;
    bool split{false};
};

//! A trie built from `leaves` by GridMPT over nothing, with every node it wrote.
struct Built {
    evmc::bytes32 root{silkworm::kEmptyRoot};
    MemNodes nodes;
};

TrieNodeFlat make_insert(const evmc::bytes32& key, const Bytes& value) {
    TrieNodeFlat n{key};
    n.self_initial_len = 0;
    n.ext_initial = {};
    REQUIRE(value.size() <= sizeof(n.buf));
    std::memcpy(n.buf, value.data(), value.size());
    n.current_off = 0;
    n.current_len = static_cast<uint8_t>(value.size());
    return n;
}

Built build(const Leaves& leaves) {
    Built b;
    if (leaves.empty()) return b;
    Fold f;
    std::vector<TrieNodeFlat> ups;
    ups.reserve(leaves.size());
    for (const auto& [k, v] : leaves) ups.push_back(make_insert(k, v));
    CollectingNodeSink sink;
    GridMPT<true> t{f.state, silkworm::kEmptyRoot};
    t.set_node_sink(&sink);
    b.root = t.calc_root_from_updates({ups.data(), ups.size()});
    REQUIRE_FALSE(t.failed());
    for (const auto& p : sink.puts()) b.nodes.put(p);
    return b;
}

void run_on_threads(unsigned n, const std::function<void(unsigned)>& fn) {
    std::vector<std::thread> ts;
    ts.reserve(n);
    for (unsigned i = 0; i < n; ++i) ts.emplace_back([&fn, i] { fn(i); });
    for (auto& t : ts) t.join();
}

struct Split {
    unsigned threads{4};
    size_t min_updates{0};
    //! The root the block names, as RootChecker::check passes the header's (null = none: nothing is compared).
    const evmc::bytes32* expected{nullptr};
    //! Wraps each worker's backend (null = as it is).
    std::function<std::unique_ptr<HostBackend>(std::unique_ptr<HostBackend>)> wrap;
    //! --acct-fold-deletes: deletes split too; both folds note nothing (the writes-only fold's way).
    bool deletes{false};
    //! With `deletes`: the notes on all the same (deletes then decline).
    bool notes_on{false};
};

//! One block of updates folded over `b`, serially (`split` null) or with run_account_fold, the way RootChecker::check
//! does it: the trie built on the root, the fold on the workers if it can be, GridMPT's own otherwise.
Result fold_block(const Built& b, std::span<const TrieNodeFlat> updates, const Split* split, bool notes = true) {
    Result r;
    Fold f;
    MemBackend be{b.nodes};
    MemRecorder rec;
    f.state.attach_host(be, rec);
    f.state.note_nodes(notes);
    CollectingNodeSink sink;
    GridMPT<true> trie{f.state, b.root};
    trie.set_node_sink(&sink);
    trie.set_trie_label("account");
    AccountFoldOut af;
    if (split != nullptr) {
        ParallelFolds pf;
        pf.threads = split->threads;
        pf.run = [](unsigned n, const std::function<void(unsigned)>& fn) { run_on_threads(n, fn); };
        pf.open_backend = [&]() -> std::unique_ptr<HostBackend> {
            std::unique_ptr<HostBackend> own = std::make_unique<MemBackend>(b.nodes);
            return split->wrap ? split->wrap(std::move(own)) : std::move(own);
        };
        pf.recorder = &rec;
        pf.account_fold = true;
        pf.account_min_updates = split->min_updates;
        pf.account_fold_deletes = split->deletes;
        pf.notes = notes;
        r.split = run_account_fold(f.state, &sink, pf, trie, b.root, split->expected, updates, r.fs, af);
    }
    r.root = r.split ? af.root : trie.calc_root_from_updates(updates);
    const auto& ps = trie.path_stats();
    r.checks = ps.checks + (r.split ? af.path_checks : 0);
    r.walk_bad = ps.walk_bad + ps.bad_walk + ps.key_len_bad + (r.split ? af.path_walk_bad : 0);
    r.drift = ps.consumed_drift + (r.split ? af.path_consumed_drift : 0);
    r.missing = trie.missing_count() + (r.split ? af.missing_nodes : 0);
    r.failed = trie.failed();
    r.puts = sink.puts();
    r.unlinks = sink.unlinks();
    r.put_calls = sink.put_calls();
    r.distinct = sink.distinct_positions();
    r.nodes = rec.nodes;
    r.note_calls = rec.calls;
    r.stats = f.state.node_source_stats();
    r.missing_hashes = f.state.missing_node_hashes();
    CHECK(rec.other == 0);
    return r;
}

//! Everything the two folds must agree on.
void expect_same(const Result& a, const Result& b) {
    CHECK(a.root == b.root);
    CHECK(a.failed == b.failed);
    CHECK(a.missing == b.missing);
    CHECK(a.checks == b.checks);
    CHECK(a.walk_bad == b.walk_bad);
    CHECK(a.drift == b.drift);
    // The sink, row by row and in order.
    REQUIRE(a.puts.size() == b.puts.size());
    bool same_puts = true;
    for (size_t i = 0; i < a.puts.size(); ++i) {
        const auto& x = a.puts[i];
        const auto& y = b.puts[i];
        same_puts = same_puts && x.owner == y.owner && x.hash == y.hash && x.rlp == y.rlp && x.path_len == y.path_len &&
                    x.path == y.path;
    }
    CHECK(same_puts);
    CHECK(a.unlinks == b.unlinks);
    CHECK(a.put_calls == b.put_calls);
    CHECK(a.distinct == b.distinct);
    // The recorder: every node, so every byte of the witness.
    {
        const bool same = a.nodes == b.nodes;
        CHECK(same);
    }
    CHECK(a.stats.path_hash_bad == b.stats.path_hash_bad);
    CHECK(a.stats.hash_fallbacks == b.stats.hash_fallbacks);
    CHECK(a.stats.path_hits == b.stats.path_hits + b.fs.path_hits);
    CHECK(a.missing_hashes == b.missing_hashes);
}

//! A random account value of the length of one: nonce, balance, storage root and code hash are never under 70 bytes.
Bytes random_value(Rng& rng) {
    Bytes v(70 + rng.below(40), 0);
    for (auto& c : v) c = static_cast<uint8_t>(rng.next());
    v[0] = 0xF8;  // looks like an RLP list; the fold never reads it
    return v;
}

evmc::bytes32 random_key(Rng& rng) {
    evmc::bytes32 k{};
    for (size_t i = 0; i < 4; ++i) {
        const uint64_t x = rng.next();
        std::memcpy(k.bytes + 8 * i, &x, 8);
    }
    return k;
}

//! The shapes of key sets the split has to meet.
struct KeyShape {
    //! The first nibbles keys may begin with (16 bits, one per nibble), 0xFFFF = all.
    uint16_t first{0xFFFF};
    //! Keys share this many leading bytes with a common prefix in `cluster` of every hundred (extensions under the root).
    uint32_t cluster_bytes{0}, cluster_pct{0};
};

evmc::bytes32 shaped_key(Rng& rng, const KeyShape& sh, const evmc::bytes32& prefix) {
    auto k = random_key(rng);
    if (sh.cluster_bytes != 0 && rng.pct(sh.cluster_pct)) std::memcpy(k.bytes, prefix.bytes, sh.cluster_bytes);
    for (;;) {
        if ((sh.first >> (k.bytes[0] >> 4)) & 1u) return k;
        k.bytes[0] = static_cast<uint8_t>(rng.next());
        if (sh.cluster_bytes != 0 && rng.pct(sh.cluster_pct)) k.bytes[0] = prefix.bytes[0];
    }
}

struct BlockShape {
    uint32_t modify{0}, read_only{0}, insert{0}, erase{0};
    KeyShape insert_keys{};
    //! Only changes to keys that begin with one of these nibbles (16 bits).
    uint16_t touch{0xFFFF};
};

//! The block's updates over `leaves` (changed, read-only, inserted, and deleted keys), sorted by key, and `leaves`
//! as the block leaves them. `store` keeps the old values the updates refer to, which must outlive the updates.
std::vector<TrieNodeFlat> gen_block(Rng& rng, Leaves& leaves, const BlockShape& sh, const KeyShape& ks,
                                    const evmc::bytes32& prefix, std::list<Bytes>& store) {
    std::map<evmc::bytes32, TrieNodeFlat, KeyLess> ups;
    std::vector<evmc::bytes32> keys;
    for (const auto& [k, v] : leaves) {
        if ((sh.touch >> (k.bytes[0] >> 4)) & 1u) keys.push_back(k);
    }
    const auto pick = [&]() -> const evmc::bytes32* {
        if (keys.empty()) return nullptr;
        for (int tries = 0; tries < 20; ++tries) {
            const auto& k = keys[rng.below(static_cast<uint32_t>(keys.size()))];
            if (ups.count(k) == 0) return &k;
        }
        return nullptr;
    };
    const auto with_initial = [&](const evmc::bytes32& k) {
        TrieNodeFlat n{k};
        store.push_back(leaves.at(k));
        n.self_initial_len = 0;
        n.ext_initial = ByteView{store.back().data(), store.back().size()};
        return n;
    };
    for (uint32_t i = 0; i < sh.modify; ++i) {
        const auto* k = pick();
        if (k == nullptr) break;
        const auto v = random_value(rng);
        auto n = with_initial(*k);
        std::memcpy(n.buf, v.data(), v.size());
        n.current_off = 0;
        n.current_len = static_cast<uint8_t>(v.size());
        leaves[*k] = v;
        ups.emplace(*k, n);
    }
    for (uint32_t i = 0; i < sh.read_only; ++i) {
        const auto* k = pick();
        if (k == nullptr) break;
        auto n = with_initial(*k);
        n.current_off = 0;
        n.current_len = 0;
        ups.emplace(*k, n);
    }
    for (uint32_t i = 0; i < sh.erase; ++i) {
        const auto* k = pick();
        if (k == nullptr) break;
        auto n = with_initial(*k);
        n.buf[0] = 0x80;
        n.current_off = 0;
        n.current_len = 1;
        leaves.erase(*k);
        ups.emplace(*k, n);
    }
    for (uint32_t i = 0; i < sh.insert; ++i) {
        const auto k = shaped_key(rng, ks, prefix);
        if (leaves.count(k) != 0 || ups.count(k) != 0) continue;
        const auto v = random_value(rng);
        leaves[k] = v;
        ups.emplace(k, make_insert(k, v));
    }
    std::vector<TrieNodeFlat> out;
    out.reserve(ups.size());
    for (auto& [k, n] : ups) out.push_back(n);
    return out;
}


//! What run_account_fold must say about a block over leaves `before`: split it, or decline and why.
AccountFoldWhy expected_why(const Leaves& before, const std::vector<TrieNodeFlat>& ups, size_t min_updates,
                            bool deletes = false) {
    if (ups.empty() || ups.size() < min_updates) return AccountFoldWhy::kSmall;
    std::set<uint8_t> first;
    for (const auto& [k, v] : before) first.insert(static_cast<uint8_t>(k.bytes[0] >> 4));
    if (first.size() < 2) return AccountFoldWhy::kRoot;  // empty, a leaf, or an extension: not a branch
    bool del = false;
    for (const auto& u : ups) del = del || (u.current_len == 1 && u.buf[u.current_off] == 0x80);
    if (!del) return AccountFoldWhy::kNone;
    if (!deletes) return AccountFoldWhy::kDeletion;
    // A subtrie of the root emptied: its part is not clean.
    std::set<uint8_t> after = first;
    std::map<uint8_t, int> left;
    for (const auto& [k, v] : before) ++left[static_cast<uint8_t>(k.bytes[0] >> 4)];
    for (const auto& u : ups) {
        const auto nib = static_cast<uint8_t>(u.key.bytes[0] >> 4);
        if (u.current_len == 1 && u.buf[u.current_off] == 0x80) --left[nib];
        else if (u.current_len != 0 && before.count(u.key) == 0) ++left[nib];
    }
    for (const auto nib : first) {
        if (left[nib] == 0) return AccountFoldWhy::kPart;
    }
    return AccountFoldWhy::kNone;
}

size_t distinct_first_nibbles(const std::vector<TrieNodeFlat>& ups) {
    std::set<uint8_t> first;
    for (const auto& u : ups) first.insert(static_cast<uint8_t>(u.key.bytes[0] >> 4));
    return first.size();
}

struct Totals {
    size_t blocks{0}, split{0}, declined{0}, parts{0}, puts{0}, nodes{0}, updates{0};
};

//! One block folded both ways, compared, and (if the fold worked) applied to `built` so that the next block starts from
//! it. `before` is the leaves as they were when the block began.
Result run_both(Built& built, const Leaves& before, const std::vector<TrieNodeFlat>& ups, const Split& sp, Totals& tot,
                bool must_work = true) {
    const bool notes = !sp.deletes || sp.notes_on;
    const auto ser = fold_block(built, {ups.data(), ups.size()}, nullptr, notes);
    // The block names the root the serial fold found, as a good block's header does.
    Split named = sp;
    if (named.expected == nullptr) named.expected = &ser.root;
    const auto par = fold_block(built, {ups.data(), ups.size()}, &named, notes);
    expect_same(ser, par);
    const auto want = expected_why(before, ups, sp.min_updates, sp.deletes && !sp.notes_on);
    if (must_work) {
        // A decline that the shape does not explain would pass the comparison above: it is the serial fold.
        CHECK(static_cast<int>(par.fs.acct_why) == static_cast<int>(want));
        CHECK(par.split == (want == AccountFoldWhy::kNone));
        if (want == AccountFoldWhy::kNone) CHECK(par.fs.acct_parts == distinct_first_nibbles(ups));
        else CHECK(par.fs.acct_parts == 0);
    }
    if (par.split) CHECK(par.fs.acct_workers >= 1);
    CHECK(par.fs.acct_workers <= sp.threads);
    ++tot.blocks;
    tot.updates += ups.size();
    if (par.split) {
        ++tot.split;
        tot.parts += par.fs.acct_parts;
    } else {
        ++tot.declined;
    }
    tot.puts += ser.puts.size();
    tot.nodes += ser.nodes.size();
    if (!ser.failed) {
        for (const auto& p : ser.puts) built.nodes.put(p);
        built.root = ser.root;
    }
    return par;
}

Leaves random_leaves(Rng& rng, size_t n, const KeyShape& ks, const evmc::bytes32& prefix) {
    Leaves l;
    for (size_t i = 0; i < n; ++i) l[shaped_key(rng, ks, prefix)] = random_value(rng);
    return l;
}

void show(const char* what, const Totals& t) {
    std::printf("account fold, %s: %zu blocks (%zu split into %zu parts, %zu declined), %zu updates, %zu rows put, %zu nodes read\n",
                what, t.blocks, t.split, t.parts, t.declined, t.updates, t.puts, t.nodes);
}

}  // namespace

// The unchanged-root shortcut in grid_mpt.cpp skips the root put only when the fold read the root by its
// position and the row's fingerprint matched. When the row at the empty path is absent or stale -- a
// snapshot import's store, a stale §17.9 row -- the fold gets the root from the hash-keyed table, the
// store holds no root row at that position, and the put it skipped was the only thing that ever repaired
// the position: the fold must put it.
TEST_CASE("GridMPT puts an unchanged root it did not read by path", "[node][account-fold]") {
    Rng rng{5};
    Leaves pre;
    for (int i = 0; i < 4; ++i) pre[random_key(rng)] = random_value(rng);
    const Built built = build(pre);
    REQUIRE(built.nodes.by_hash.count(std::string{reinterpret_cast<const char*>(built.root.bytes), 32}) == 1);

    // A read-only proof of one key's pre-value: the fold changes nothing.
    std::list<Bytes> store;
    std::vector<TrieNodeFlat> ups;
    {
        const auto& k = pre.begin()->first;
        TrieNodeFlat n{k};
        store.push_back(pre.at(k));
        n.self_initial_len = 0;
        n.ext_initial = ByteView{store.back().data(), store.back().size()};
        ups.push_back(n);
    }

    // The row at the root's position is the root's, and matched: the shortcut takes, no row is put.
    {
        const auto r = fold_block(built, ups, nullptr);
        REQUIRE_FALSE(r.failed);
        CHECK(r.root == built.root);
        CHECK(r.stats.path_hits > 0);
        CHECK(r.puts.empty());
    }

    const std::string root_key(32, '\0');  // the account trie's owner, at the empty path
    // The row is stale (it holds another node): the root comes from the hash table, and the put repairs
    // the position -- the root, once, at the empty path.
    {
        Built stale = built;
        for (const auto& [k, v] : built.nodes.by_path) {
            if (k != root_key) {
                stale.nodes.by_path[root_key] = v;
                break;
            }
        }
        REQUIRE((stale.nodes.by_path.at(root_key).first.bytes[0] != built.root.bytes[0] ||
                 stale.nodes.by_path.at(root_key).second != built.nodes.by_path.at(root_key).second));
        const auto r = fold_block(stale, ups, nullptr);
        REQUIRE_FALSE(r.failed);
        CHECK(r.root == built.root);
        CHECK(r.stats.path_hash_bad == 1);
        CHECK(r.stats.hash_fallbacks == 1);
        REQUIRE(r.puts.size() == 1);
        CHECK(r.puts[0].path_len == 0);
        CHECK(r.puts[0].hash == built.root);
    }
    // The row is absent: the same repair.
    {
        Built absent = built;
        absent.nodes.by_path.erase(root_key);
        const auto r = fold_block(absent, ups, nullptr);
        REQUIRE_FALSE(r.failed);
        CHECK(r.root == built.root);
        CHECK(r.stats.hash_fallbacks == 1);
        REQUIRE(r.puts.size() == 1);
        CHECK(r.puts[0].path_len == 0);
        CHECK(r.puts[0].hash == built.root);
    }
}

TEST_CASE("account fold on workers changes nothing: dense tries, every worker count", "[node][account-fold]") {
    Rng rng{11};
    const evmc::bytes32 prefix{};
    for (const unsigned threads : {1u, 2u, 3u, 4u, 8u, 16u, 64u}) {
        CAPTURE(threads);
        auto leaves = random_leaves(rng, 3000, KeyShape{}, prefix);
        auto built = build(leaves);
        Totals tot;
        Split sp;
        sp.threads = threads;
        std::list<Bytes> store;
        for (int b = 0; b < 4; ++b) {
            const auto before = leaves;
            const auto ups = gen_block(rng, leaves, BlockShape{.modify = 150, .read_only = 100, .insert = 150}, KeyShape{}, prefix, store);
            run_both(built, before, ups, sp, tot);
        }
        CHECK(tot.split == 4);
        CHECK(tot.parts >= 4 * 12);  // 400 hashed keys fall in at least a dozen of the 16 subtries
        show("dense", tot);
    }
}

TEST_CASE("account fold on workers changes nothing: the shapes of the root", "[node][account-fold]") {
    const evmc::bytes32 prefix{};
    Split sp;
    sp.threads = 4;
    std::list<Bytes> store;
    auto block = [&](Rng& rng, Leaves& leaves, Built& built, const BlockShape& sh, const KeyShape& ks, Totals& tot,
                     const Split& s) {
        const auto before = leaves;
        const auto ups = gen_block(rng, leaves, sh, ks, prefix, store);
        return run_both(built, before, ups, s, tot);
    };

    SECTION("a root of two children") {
        Rng rng{21};
        KeyShape ks;
        ks.first = static_cast<uint16_t>((1u << 3) | (1u << 9));
        auto leaves = random_leaves(rng, 400, ks, prefix);
        auto built = build(leaves);
        Totals tot;
        for (int b = 0; b < 3; ++b) block(rng, leaves, built, BlockShape{.modify = 60, .read_only = 30, .insert = 60, .insert_keys = ks}, ks, tot, sp);
        CHECK(tot.split == 3);
        CHECK(tot.parts == 6);
        show("two-child root", tot);
    }
    SECTION("inserts into slots the root did not have") {
        Rng rng{22};
        KeyShape base;
        base.first = static_cast<uint16_t>((1u << 1) | (1u << 5));
        auto leaves = random_leaves(rng, 300, base, prefix);
        auto built = build(leaves);
        Totals tot;
        KeyShape more;
        more.first = static_cast<uint16_t>((1u << 2) | (1u << 3) | (1u << 7) | (1u << 12));
        const auto r = block(rng, leaves, built, BlockShape{.modify = 40, .insert = 80, .insert_keys = more}, more, tot, sp);
        CHECK(r.split);
        CHECK(r.fs.acct_parts == 6);  // slots 1 and 5 changed, 2, 3, 7 and 12 are new
        // and the next block sees the six
        block(rng, leaves, built, BlockShape{.modify = 100, .read_only = 40, .insert = 40}, KeyShape{}, tot, sp);
        show("new slots", tot);
    }
    SECTION("read-only proofs only: the root does not change") {
        Rng rng{23};
        auto leaves = random_leaves(rng, 800, KeyShape{}, prefix);
        auto built = build(leaves);
        Totals tot;
        const auto r = block(rng, leaves, built, BlockShape{.read_only = 300}, KeyShape{}, tot, sp);
        CHECK(r.split);
        CHECK(r.fs.acct_parts >= 12);
        show("read-only", tot);
    }
    SECTION("one subtrie only") {
        Rng rng{24};
        auto leaves = random_leaves(rng, 2000, KeyShape{}, prefix);
        auto built = build(leaves);
        Totals tot;
        KeyShape ks;
        ks.first = 1u << 7;
        const auto r = block(rng, leaves, built, BlockShape{.modify = 60, .read_only = 40, .insert = 40, .insert_keys = ks, .touch = 1u << 7}, ks, tot, sp);
        CHECK(r.split);
        CHECK(r.fs.acct_parts == 1);
        show("one subtrie", tot);
    }
    SECTION("keys that share bytes: extensions under the root's children, splits inside them") {
        Rng rng{25};
        evmc::bytes32 pre{};
        for (auto& c : pre.bytes) c = static_cast<uint8_t>(rng.next());
        KeyShape ks;
        ks.cluster_bytes = 3;
        ks.cluster_pct = 70;
        auto leaves = random_leaves(rng, 700, ks, pre);
        auto built = build(leaves);
        Totals tot;
        for (int b = 0; b < 5; ++b) {
            const auto before = leaves;
            const auto ups = gen_block(rng, leaves, BlockShape{.modify = 60, .read_only = 20, .insert = 80, .insert_keys = ks}, ks, pre, store);
            run_both(built, before, ups, sp, tot);
        }
        CHECK(tot.split == 5);
        show("clustered keys", tot);
    }
    SECTION("a root that is a leaf, an extension, or nothing is not split") {
        Rng rng{26};
        Totals tot;
        {  // a leaf
            auto leaves = random_leaves(rng, 1, KeyShape{}, prefix);
            auto built = build(leaves);
            const auto r = block(rng, leaves, built, BlockShape{.modify = 1, .insert = 200}, KeyShape{}, tot, sp);
            CHECK_FALSE(r.split);
            CHECK(static_cast<int>(r.fs.acct_why) == static_cast<int>(AccountFoldWhy::kRoot));
            // ...and the next block sees a branch
            const auto r2 = block(rng, leaves, built, BlockShape{.modify = 80, .insert = 80}, KeyShape{}, tot, sp);
            CHECK(r2.split);
        }
        {  // an extension: every key begins with the same nibble
            KeyShape ks;
            ks.first = 1u << 6;
            auto leaves = random_leaves(rng, 300, ks, prefix);
            auto built = build(leaves);
            const auto r = block(rng, leaves, built, BlockShape{.modify = 50, .insert = 80, .insert_keys = ks}, ks, tot, sp);
            CHECK_FALSE(r.split);
            CHECK(static_cast<int>(r.fs.acct_why) == static_cast<int>(AccountFoldWhy::kRoot));
            // inserting outside that nibble makes the root a branch: the block that does it still met an extension...
            const auto r2 = block(rng, leaves, built, BlockShape{.modify = 30, .insert = 100}, KeyShape{}, tot, sp);
            CHECK_FALSE(r2.split);
            CHECK(static_cast<int>(r2.fs.acct_why) == static_cast<int>(AccountFoldWhy::kRoot));
            // ...and the next one meets the branch
            const auto r3 = block(rng, leaves, built, BlockShape{.modify = 60, .insert = 60}, KeyShape{}, tot, sp);
            CHECK(r3.split);
        }
        {  // nothing at all
            Leaves leaves;
            auto built = build(leaves);
            const auto r = block(rng, leaves, built, BlockShape{.insert = 300}, KeyShape{}, tot, sp);
            CHECK_FALSE(r.split);
            CHECK(static_cast<int>(r.fs.acct_why) == static_cast<int>(AccountFoldWhy::kRoot));
            const auto r2 = block(rng, leaves, built, BlockShape{.modify = 100, .insert = 100}, KeyShape{}, tot, sp);
            CHECK(r2.split);
        }
        show("roots that are not branches", tot);
    }
    SECTION("a block that deletes an account is not split") {
        Rng rng{27};
        auto leaves = random_leaves(rng, 1500, KeyShape{}, prefix);
        auto built = build(leaves);
        Totals tot;
        const auto r = block(rng, leaves, built, BlockShape{.modify = 100, .insert = 50, .erase = 1}, KeyShape{}, tot, sp);
        CHECK_FALSE(r.split);
        CHECK(static_cast<int>(r.fs.acct_why) == static_cast<int>(AccountFoldWhy::kDeletion));
        // the next block has none, and is
        const auto r2 = block(rng, leaves, built, BlockShape{.modify = 100, .insert = 50}, KeyShape{}, tot, sp);
        CHECK(r2.split);
        // a whole subtrie emptied, and the root left with two children, one, none
        KeyShape ks;
        ks.first = static_cast<uint16_t>((1u << 2) | (1u << 11));
        auto small = random_leaves(rng, 60, ks, prefix);
        auto b2 = build(small);
        for (int k = 0; k < 2; ++k) {
            const auto before = small;
            std::vector<TrieNodeFlat> ups;
            std::list<Bytes> keep;
            const uint8_t nib = k == 0 ? 2 : 11;
            for (const auto& [key, v] : small) {
                if ((key.bytes[0] >> 4) != nib) continue;
                keep.push_back(v);
                TrieNodeFlat n{key};
                n.self_initial_len = 0;
                n.ext_initial = ByteView{keep.back().data(), keep.back().size()};
                n.buf[0] = 0x80;
                n.current_off = 0;
                n.current_len = 1;
                ups.push_back(n);
            }
            for (const auto& u : ups) small.erase(u.key);
            const auto rr = run_both(b2, before, ups, sp, tot);
            CHECK_FALSE(rr.split);
        }
        CHECK(small.empty());
        show("deletions", tot);
    }
    SECTION("a block too small to be worth it is not split") {
        Rng rng{28};
        auto leaves = random_leaves(rng, 500, KeyShape{}, prefix);
        auto built = build(leaves);
        Totals tot;
        Split small = sp;
        small.min_updates = kParallelAccountFoldMinUpdates;
        const auto r = block(rng, leaves, built, BlockShape{.modify = 10, .insert = 10}, KeyShape{}, tot, small);
        CHECK_FALSE(r.split);
        CHECK(static_cast<int>(r.fs.acct_why) == static_cast<int>(AccountFoldWhy::kSmall));
        const auto r2 = block(rng, leaves, built, BlockShape{.modify = 100, .insert = 50}, KeyShape{}, tot, small);
        CHECK(r2.split);
    }
}

TEST_CASE("account fold on workers: a part that cannot fold is covered for by the serial fold", "[node][account-fold]") {
    const evmc::bytes32 prefix{};
    Rng rng{31};
    for (const auto mode : {FaultyBackend::Mode::kMissing, FaultyBackend::Mode::kStale, FaultyBackend::Mode::kFallback}) {
        CAPTURE(static_cast<int>(mode));
        auto leaves = random_leaves(rng, 1500, KeyShape{}, prefix);
        auto built = build(leaves);
        Totals tot;
        Split sp;
        sp.threads = 4;
        sp.wrap = [mode](std::unique_ptr<HostBackend> in) -> std::unique_ptr<HostBackend> {
            return std::make_unique<FaultyBackend>(std::move(in), mode, 5);
        };
        std::list<Bytes> store;
        const auto before = leaves;
        const auto ups = gen_block(rng, leaves, BlockShape{.modify = 120, .read_only = 60, .insert = 60}, KeyShape{}, prefix, store);
        const auto r = run_both(built, before, ups, sp, tot, /*must_work=*/false);
        CHECK_FALSE(r.split);
        CHECK(static_cast<int>(r.fs.acct_why) == static_cast<int>(AccountFoldWhy::kPart));
        CHECK(r.fs.acct_parts == 0);
    }
}

TEST_CASE("account fold on workers: a fold that fails fails the same way", "[node][account-fold]") {
    const evmc::bytes32 prefix{};
    Rng rng{32};
    auto leaves = random_leaves(rng, 800, KeyShape{}, prefix);
    auto built = build(leaves);
    std::list<Bytes> store;
    auto before = leaves;
    auto ups = gen_block(rng, leaves, BlockShape{.modify = 80, .insert = 40}, KeyShape{}, prefix, store);
    // An update whose pre-value is not the leaf's: "Pre value mismatch in existing leaf".
    size_t at = 0;
    for (size_t i = 0; i < ups.size(); ++i) {
        if (ups[i].initial_value().size() != 0) at = i;
    }
    REQUIRE(ups[at].initial_value().size() != 0);
    store.push_back(Bytes(ups[at].initial_value().size(), 0x42));
    ups[at].ext_initial = ByteView{store.back().data(), store.back().size()};
    Split sp;
    sp.threads = 4;
    Totals tot;
    const auto ser = fold_block(built, {ups.data(), ups.size()}, nullptr);
    const auto par = fold_block(built, {ups.data(), ups.size()}, &sp);
    CHECK(ser.failed);
    CHECK(par.failed);
    CHECK(ser.root == par.root);
    CHECK_FALSE(par.split);
    CHECK(static_cast<int>(par.fs.acct_why) == static_cast<int>(AccountFoldWhy::kPart));
    expect_same(ser, par);
}

TEST_CASE("account fold on workers: a block that names another root is folded serially", "[node][account-fold]") {
    // The root the parts give is compared with the one the block names before anything of them is applied. A block that names
    // another (it is going to be answered INVALID), or a split that is wrong on a good block, gets the serial fold instead: no
    // row, unlink, node or counter of the parts reaches the sink, the recorder or the totals, so every observable is the serial
    // fold's. The root a block does name is split.
    const evmc::bytes32 prefix{};
    Rng rng{33};
    size_t declined = 0, split = 0;
    for (int round = 0; round < 8; ++round) {
        auto leaves = random_leaves(rng, 400 + rng.below(1500), KeyShape{}, prefix);
        auto built = build(leaves);
        std::list<Bytes> store;
        const auto ups = gen_block(rng, leaves, BlockShape{.modify = 60 + rng.below(80), .read_only = 20, .insert = 40 + rng.below(60)},
                                   KeyShape{}, prefix, store);
        const auto ser = fold_block(built, {ups.data(), ups.size()}, nullptr);
        evmc::bytes32 flip_first = ser.root, flip_last = ser.root;
        flip_first.bytes[0] ^= 0x01;
        flip_last.bytes[31] ^= 0x80;
        const evmc::bytes32 zero{};
        INFO("round " << round);
        // What it names instead: one bit off, the last bit off, nothing, the root the trie had before the block.
        const evmc::bytes32* const names[] = {&flip_first, &flip_last, &zero, &built.root};
        for (const evmc::bytes32* wrong : names) {
            Split sp;
            sp.threads = 1 + rng.below(8);
            sp.expected = wrong;
            const auto par = fold_block(built, {ups.data(), ups.size()}, &sp);
            CHECK_FALSE(par.split);
            CHECK(static_cast<int>(par.fs.acct_why) == static_cast<int>(AccountFoldWhy::kMismatch));
            CHECK(par.fs.acct_parts == 0);
            CHECK(par.fs.path_hits == 0);  // none of the parts' counters
            expect_same(ser, par);
            ++declined;
        }
        Split sp;
        sp.threads = 1 + rng.below(8);
        sp.expected = &ser.root;
        const auto par = fold_block(built, {ups.data(), ups.size()}, &sp);
        CHECK(par.split);
        CHECK(par.fs.acct_why == 0);
        expect_same(ser, par);
        ++split;
    }
    CHECK(declined == 32);
    CHECK(split == 8);
}

TEST_CASE("account fold on workers changes nothing: random chains", "[node][account-fold]") {
    Totals total;
    for (uint64_t seed = 1; seed <= 40; ++seed) {
        Rng rng{seed * 7919};
        const evmc::bytes32 prefix = random_key(rng);
        KeyShape ks;
        switch (rng.below(4)) {
            case 0: break;
            case 1: ks.first = static_cast<uint16_t>(1u + rng.below(0xFFFE)); break;
            case 2: ks.cluster_bytes = 1 + rng.below(4); ks.cluster_pct = 20 + rng.below(70); break;
            default: ks.first = static_cast<uint16_t>(0x0F0F); ks.cluster_bytes = 2; ks.cluster_pct = 50; break;
        }
        const size_t n = rng.below(4) == 0 ? rng.below(40) : 100 + rng.below(3000);
        auto leaves = random_leaves(rng, n, ks, prefix);
        auto built = build(leaves);
        Totals tot;
        Split sp;
        const unsigned counts[] = {1, 2, 3, 4, 6, 8, 16};
        sp.threads = counts[rng.below(7)];
        sp.min_updates = rng.pct(20) ? kParallelAccountFoldMinUpdates : 0;
        std::list<Bytes> store;
        for (int b = 0; b < 5; ++b) {
            BlockShape sh;
            sh.modify = rng.below(200);
            sh.read_only = rng.below(150);
            sh.insert = rng.below(200);
            sh.erase = rng.pct(25) ? 1 + rng.below(3) : 0;
            sh.touch = rng.pct(30) ? static_cast<uint16_t>(1u + rng.below(0xFFFE)) : uint16_t{0xFFFF};
            sh.insert_keys = ks;
            const auto before = leaves;
            auto ups = gen_block(rng, leaves, sh, rng.pct(70) ? ks : KeyShape{}, prefix, store);
            if (ups.empty()) continue;
            run_both(built, before, ups, sp, tot);
        }
        INFO("seed " << seed << " keys " << n << " threads " << sp.threads);
        total.blocks += tot.blocks;
        total.split += tot.split;
        total.declined += tot.declined;
        total.parts += tot.parts;
        total.puts += tot.puts;
        total.nodes += tot.nodes;
        total.updates += tot.updates;
    }
    CHECK(total.split > 20);
    CHECK(total.declined > 5);
    show("random chains", total);
}

TEST_CASE("account fold on workers with deletes (--acct-fold-deletes) changes nothing", "[node][account-fold][acct-fold-deletes]") {
    const evmc::bytes32 prefix{};
    std::list<Bytes> store;
    auto erase_nib = [&](Leaves& leaves, uint8_t nib, std::list<Bytes>& keep) {
        std::vector<TrieNodeFlat> ups;
        for (const auto& [key, v] : leaves) {
            if ((key.bytes[0] >> 4) != nib) continue;
            keep.push_back(v);
            TrieNodeFlat n{key};
            n.ext_initial = ByteView{keep.back().data(), keep.back().size()};
            n.buf[0] = 0x80;
            n.current_off = 0;
            n.current_len = 1;
            ups.push_back(n);
        }
        for (const auto& u : ups) leaves.erase(u.key);
        return ups;
    };
    SECTION("deletes in dense and sparse subtries, every worker count: split, same rows") {
        Rng rng{91};
        Totals tot;
        // 3000 keys: deep subtries; 48 keys: ~3 per subtrie, so a delete collapses the root's child itself
        for (const size_t n : {size_t{3000}, size_t{48}}) {
            for (const unsigned threads : {1u, 3u, 8u, 16u}) {
                auto leaves = random_leaves(rng, n, KeyShape{}, prefix);
                auto built = build(leaves);
                Split sp;
                sp.threads = threads;
                sp.deletes = true;
                for (int b = 0; b < 4; ++b) {
                    const auto before = leaves;
                    const uint32_t erase = n > 100 ? 1u + rng.below(40) : 1u + rng.below(3);
                    const auto ups = gen_block(rng, leaves, BlockShape{.modify = 20, .read_only = 10, .insert = 20, .erase = erase},
                                               KeyShape{}, prefix, store);
                    run_both(built, before, ups, sp, tot);
                }
            }
        }
        CHECK(tot.split > tot.blocks / 2);
        show("deletes", tot);
    }
    SECTION("clustered keys: extensions merge after a delete") {
        Totals tot;
        for (uint64_t seed = 1; seed <= 12; ++seed) {
            Rng rng{seed * 104729};
            KeyShape ks;
            ks.cluster_bytes = 1 + rng.below(3);
            ks.cluster_pct = 40 + rng.below(50);
            const evmc::bytes32 pre = random_key(rng);
            auto leaves = random_leaves(rng, 60 + rng.below(600), ks, pre);
            auto built = build(leaves);
            Split sp;
            sp.threads = 4;
            sp.deletes = true;
            for (int b = 0; b < 4; ++b) {
                const auto before = leaves;
                const auto ups = gen_block(rng, leaves, BlockShape{.modify = rng.below(30), .insert = rng.below(30), .erase = 1 + rng.below(8),
                                                                   .insert_keys = ks},
                                           ks, pre, store);
                if (ups.empty()) continue;
                run_both(built, before, ups, sp, tot);
            }
        }
        CHECK(tot.split > tot.blocks / 2);
        show("deletes, clustered", tot);
    }
    SECTION("a subtrie emptied is not split; notes on decline every delete") {
        Rng rng{93};
        Totals tot;
        KeyShape ks;
        ks.first = static_cast<uint16_t>((1u << 2) | (1u << 7) | (1u << 11));
        auto small = random_leaves(rng, 90, ks, prefix);
        auto b2 = build(small);
        Split sp;
        sp.deletes = true;
        std::list<Bytes> keep;
        auto before = small;
        auto ups = erase_nib(small, 2, keep);
        auto rr = run_both(b2, before, ups, sp, tot);  // root left with two children
        CHECK_FALSE(rr.split);
        CHECK(static_cast<int>(rr.fs.acct_why) == static_cast<int>(AccountFoldWhy::kPart));
        before = small;
        ups = erase_nib(small, 7, keep);
        rr = run_both(b2, before, ups, sp, tot);  // one: the root collapses
        CHECK_FALSE(rr.split);
        CHECK(static_cast<int>(rr.fs.acct_why) == static_cast<int>(AccountFoldWhy::kPart));

        auto leaves = random_leaves(rng, 1500, KeyShape{}, prefix);
        auto built = build(leaves);
        Split on = sp;
        on.notes_on = true;
        before = leaves;
        ups = gen_block(rng, leaves, BlockShape{.modify = 100, .insert = 50, .erase = 3}, KeyShape{}, prefix, store);
        rr = run_both(built, before, ups, on, tot);
        CHECK_FALSE(rr.split);
        CHECK(static_cast<int>(rr.fs.acct_why) == static_cast<int>(AccountFoldWhy::kDeletion));
        before = leaves;
        ups = gen_block(rng, leaves, BlockShape{.modify = 100, .insert = 50, .erase = 3}, KeyShape{}, prefix, store);
        rr = run_both(built, before, ups, sp, tot);
        CHECK(rr.split);
        CHECK(rr.fs.acct_dels >= 1);
    }
    SECTION("random chains with deletes") {
        Totals total;
        for (uint64_t seed = 1; seed <= 40; ++seed) {
            Rng rng{seed * 6271};
            const evmc::bytes32 pre = random_key(rng);
            KeyShape ks;
            switch (rng.below(4)) {
                case 0: break;
                case 1: ks.first = static_cast<uint16_t>(1u + rng.below(0xFFFE)); break;
                case 2: ks.cluster_bytes = 1 + rng.below(4); ks.cluster_pct = 20 + rng.below(70); break;
                default: ks.first = static_cast<uint16_t>(0x0F0F); ks.cluster_bytes = 2; ks.cluster_pct = 50; break;
            }
            const size_t n = rng.below(4) == 0 ? rng.below(60) : 100 + rng.below(3000);
            auto leaves = random_leaves(rng, n, ks, pre);
            auto built = build(leaves);
            Totals tot;
            Split sp;
            const unsigned counts[] = {1, 2, 3, 4, 6, 8, 16};
            sp.threads = counts[rng.below(7)];
            sp.deletes = true;
            for (int b = 0; b < 5; ++b) {
                BlockShape sh;
                sh.modify = rng.below(200);
                sh.read_only = rng.below(150);
                sh.insert = rng.below(200);
                sh.erase = rng.pct(70) ? 1 + rng.below(20) : 0;
                sh.touch = rng.pct(30) ? static_cast<uint16_t>(1u + rng.below(0xFFFE)) : uint16_t{0xFFFF};
                sh.insert_keys = ks;
                const auto before = leaves;
                auto ups = gen_block(rng, leaves, sh, rng.pct(70) ? ks : KeyShape{}, pre, store);
                if (ups.empty()) continue;
                run_both(built, before, ups, sp, tot);
            }
            INFO("seed " << seed << " keys " << n << " threads " << sp.threads);
            total.blocks += tot.blocks;
            total.split += tot.split;
            total.declined += tot.declined;
            total.parts += tot.parts;
            total.puts += tot.puts;
            total.nodes += tot.nodes;
            total.updates += tot.updates;
        }
        CHECK(total.split > 50);
        show("random chains, deletes", total);
    }
}

namespace {

//! Every put and unlink in one sequence, forks joined in order: the interleaving the write set sees.
class SeqSink final : public ::zilkworm::NodeSink {
  public:
    struct Op {
        bool unlink{false};
        evmc::bytes32 owner{}, hash{};
        std::vector<uint8_t> path;
        Bytes rlp;
        bool operator==(const Op&) const = default;
    };
    void put(const evmc::bytes32& owner, std::span<const uint8_t> path, const evmc::bytes32& hash, ByteView rlp) override {
        ops.push_back(Op{false, owner, hash, {path.begin(), path.end()}, Bytes{rlp}});
    }
    void unlink(const evmc::bytes32& old_hash) override { ops.push_back(Op{true, {}, old_hash, {}, {}}); }
    std::unique_ptr<::zilkworm::NodeSink> fork() override { return std::make_unique<SeqSink>(); }
    void join(::zilkworm::NodeSink& part) override {
        auto& p = static_cast<SeqSink&>(part);
        ops.insert(ops.end(), p.ops.begin(), p.ops.end());
        p.ops.clear();
    }
    std::vector<Op> ops;
};

struct SeqOut {
    evmc::bytes32 root{};
    std::vector<SeqSink::Op> ops;
    FoldStats fs;
    bool split{false};
};

//! fold_block with notes off and a SeqSink: serial (`split` null) or run_account_fold with --acct-fold-deletes.
SeqOut seq_fold(const Built& b, std::span<const TrieNodeFlat> updates, const Split* split) {
    SeqOut r;
    Fold f;
    MemBackend be{b.nodes};
    MemRecorder rec;
    f.state.attach_host(be, rec);
    f.state.note_nodes(false);
    SeqSink sink;
    GridMPT<true> trie{f.state, b.root};
    trie.set_node_sink(&sink);
    trie.set_trie_label("account");
    AccountFoldOut af;
    if (split != nullptr) {
        ParallelFolds pf;
        pf.threads = split->threads;
        pf.run = [](unsigned n, const std::function<void(unsigned)>& fn) { run_on_threads(n, fn); };
        pf.open_backend = [&]() -> std::unique_ptr<HostBackend> { return std::make_unique<MemBackend>(b.nodes); };
        pf.recorder = &rec;
        pf.account_fold = true;
        pf.account_min_updates = 0;
        pf.account_fold_deletes = true;
        pf.notes = false;
        r.split = run_account_fold(f.state, &sink, pf, trie, b.root, split->expected, updates, r.fs, af);
    }
    r.root = r.split ? af.root : trie.calc_root_from_updates(updates);
    REQUIRE_FALSE(trie.failed());
    r.ops = std::move(sink.ops);
    return r;
}

}  // namespace

TEST_CASE("account fold with deletes: puts and unlinks interleave as the serial fold's", "[node][account-fold][acct-fold-deletes]") {
    Totals tot;
    size_t split = 0, unlinks = 0;
    for (uint64_t seed = 1; seed <= 24; ++seed) {
        Rng rng{seed * 3571};
        const evmc::bytes32 pre = random_key(rng);
        KeyShape ks;
        if (seed % 3 == 1) { ks.cluster_bytes = 1 + rng.below(3); ks.cluster_pct = 40 + rng.below(50); }
        auto leaves = random_leaves(rng, seed % 2 == 0 ? 48 + rng.below(40) : 500 + rng.below(2500), ks, pre);
        auto built = build(leaves);
        std::list<Bytes> store;
        for (int b = 0; b < 3; ++b) {
            const auto ups = gen_block(rng, leaves, BlockShape{.modify = rng.below(120), .insert = rng.below(60), .erase = 1 + rng.below(12),
                                                               .insert_keys = ks},
                                       ks, pre, store);
            if (ups.empty()) continue;
            INFO("seed " << seed << " block " << b);
            const auto ser = seq_fold(built, {ups.data(), ups.size()}, nullptr);
            Split sp;
            sp.threads = 1 + rng.below(8);
            sp.expected = &ser.root;
            const auto par = seq_fold(built, {ups.data(), ups.size()}, &sp);
            CHECK(par.root == ser.root);
            const bool same_seq = par.ops == ser.ops;
            CHECK(same_seq);
            split += par.split;
            for (const auto& op : ser.ops) unlinks += op.unlink;
            const auto next = fold_block(built, {ups.data(), ups.size()}, nullptr);  // the next block starts from it
            for (const auto& p : next.puts) built.nodes.put(p);
            built.root = next.root;
            ++tot.blocks;
        }
    }
    CHECK(split > tot.blocks / 2);
    CHECK(unlinks > 0);
    std::printf("account fold, deletes, interleaving: %zu blocks, %zu split, %zu unlinks\n", tot.blocks, split, unlinks);
}

TEST_CASE("account fold with deletes: a block that names another root gets the serial fold", "[node][account-fold][acct-fold-deletes]") {
    // The parts' root is checked before anything of them is written: a wrong one leaves every op and the root the serial fold's.
    Rng rng{57};
    size_t declined = 0;
    for (int round = 0; round < 6; ++round) {
        auto leaves = random_leaves(rng, round % 2 == 0 ? 200 : 400 + rng.below(1500), KeyShape{}, evmc::bytes32{});
        auto built = build(leaves);
        std::list<Bytes> store;
        const auto ups = gen_block(rng, leaves, BlockShape{.modify = 40, .insert = 20, .erase = 2 + rng.below(6)}, KeyShape{},
                                   evmc::bytes32{}, store);
        const auto ser = seq_fold(built, {ups.data(), ups.size()}, nullptr);
        evmc::bytes32 flip = ser.root;
        flip.bytes[round % 32] ^= 0x04;
        const evmc::bytes32* const names[] = {&flip, &built.root};
        INFO("round " << round);
        for (const evmc::bytes32* wrong : names) {
            Split sp;
            sp.threads = 1 + rng.below(8);
            sp.expected = wrong;
            const auto par = seq_fold(built, {ups.data(), ups.size()}, &sp);
            CHECK_FALSE(par.split);
            CHECK(static_cast<int>(par.fs.acct_why) == static_cast<int>(AccountFoldWhy::kMismatch));
            CHECK(par.fs.acct_parts == 0);
            CHECK(par.fs.acct_dels == 0);
            CHECK(par.root == ser.root);
            const bool same_seq = par.ops == ser.ops;
            CHECK(same_seq);
            ++declined;
        }
    }
    CHECK(declined == 12);
}

// ======================================================================================================================
// What it buys (hidden: run by name, "[.account-fold-bench]"). A trie of a few hundred thousand accounts in a database
// (on tmpfs, so no drive is read), a block's updates warmed into the per-block node cache the way the prefetch leaves them,
// and the account fold run both ways from it, alternately, with everything the pipeline has around it: a state attached to
// the database's backend, a sink that collects, the pool, a read transaction per worker. Then the witness's second half.
// ======================================================================================================================

namespace {

using Clock = std::chrono::steady_clock;

double ms_between(Clock::time_point a, Clock::time_point b) {
    return static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count()) / 1e6;
}

struct Stat {
    std::vector<double> v;
    void add(double x) { v.push_back(x); }
    double pct(double p) const {
        auto c = v;
        std::sort(c.begin(), c.end());
        return c.empty() ? 0.0 : c[std::min(c.size() - 1, static_cast<size_t>(p * static_cast<double>(c.size())))];
    }
    double median() const { return pct(0.5); }
    double p90() const { return pct(0.9); }
};

struct TmpDb {
    std::filesystem::path path;
    explicit TmpDb(const char* tag) {
        path = std::filesystem::temp_directory_path() / ("z6m_acctfold_" + std::string{tag} + ".mdbx");
        cleanup();
    }
    ~TmpDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
};

}  // namespace

TEST_CASE("account fold on workers: what it saves on blocks of mainnet's shape", "[.][account-fold-bench]") {
    using zilkworm::host::DbHostBackend;
    using zilkworm::host::HostDb;
    using zilkworm::host::ThreadPool;
    using zilkworm::host::WitnessRecorder;
    const size_t accounts = [] {
        const char* e = std::getenv("Z6M_BENCH_ACCOUNTS");
        return e != nullptr ? static_cast<size_t>(std::strtoull(e, nullptr, 10)) : size_t{400000};
    }();
    const unsigned reps = [] {
        const char* e = std::getenv("Z6M_BENCH_REPS");
        return e != nullptr ? static_cast<unsigned>(std::strtoul(e, nullptr, 10)) : 25u;
    }();
    Rng rng{2026};
    const evmc::bytes32 prefix{};
    std::printf("building a trie of %zu accounts...\n", accounts);
    auto leaves = random_leaves(rng, accounts, KeyShape{}, prefix);
    Built built;
    {
        Fold f;
        std::vector<TrieNodeFlat> base_ups;
        base_ups.reserve(leaves.size());
        for (const auto& [k, v] : leaves) base_ups.push_back(make_insert(k, v));
        CollectingNodeSink base_sink;
        GridMPT<true> t{f.state, silkworm::kEmptyRoot};
        t.set_node_sink(&base_sink);
        built.root = t.calc_root_from_updates({base_ups.data(), base_ups.size()});
        REQUIRE_FALSE(t.failed());
        TmpDb tmp{"bench"};
        HostDb::Options o{};
        o.map_size = size_t{4} << 30;
        o.write_hash_nodes = false;
        auto dbr = HostDb::open(tmp.path, o);
        REQUIRE(dbr.has_value());
        auto db = std::move(*dbr);
        {
            zilkworm::host::BlockWriteSet ws{};
            ws.number = 1;
            ws.header.number = 1;
            ws.block_hash.bytes[0] = 1;
            ws.state_root = built.root;
            ws.nodes_put = base_sink.take_puts();
            std::printf("%zu node rows, root %s\n", ws.nodes_put.size(), silkworm::to_hex(ByteView{built.root.bytes, 32}).c_str());
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db->commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());
        }

        ThreadPool pool{16};
        const unsigned thread_counts[] = {2, 4, 8, 16};
        std::vector<size_t> update_counts{16, 32, 64, 96, 128, 200, 300, 650, 1500, 3000, 6000};
        if (const char* e = std::getenv("Z6M_BENCH_SIZES")) {  // "64,650": only these
            update_counts.clear();
            const std::string list{e};
            for (size_t pos = 0; pos < list.size();) {
                const size_t comma = list.find(',', pos);
                update_counts.push_back(static_cast<size_t>(std::strtoull(list.substr(pos, comma - pos).c_str(), nullptr, 10)));
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
        }
        // With Z6M_BENCH_SLEEP_MS the thread sleeps that long before every measured fold, serial or not, so the pool's threads
        // have gone back to sleep too (a node folds once in twelve seconds): the first fold after a pause pays for waking them.
        const unsigned sleep_ms = [] {
            const char* e = std::getenv("Z6M_BENCH_SLEEP_MS");
            return e != nullptr ? static_cast<unsigned>(std::strtoul(e, nullptr, 10)) : 0u;
        }();
        const auto pause = [sleep_ms] {
            if (sleep_ms != 0) std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
        };
        for (const size_t nupd : update_counts) {
            // A block's updates over the trie: changed accounts, read-only proofs and a few new ones, sorted by key.
            std::list<Bytes> store;
            Leaves cur = leaves;
            BlockShape sh;
            sh.modify = static_cast<uint32_t>(nupd * 55 / 100);
            sh.read_only = static_cast<uint32_t>(nupd * 40 / 100);
            sh.insert = static_cast<uint32_t>(nupd * 5 / 100);
            auto ups = gen_block(rng, cur, sh, KeyShape{}, prefix, store);
            // What the prefetch leaves in the node cache: the path of every key.
            zilkworm::host::prefetch::NodeCache cache;
            {
                auto rt = db->begin_read();
                REQUIRE(rt.has_value());
                for (const auto& u : ups) zilkworm::host::prefetch::warm_path(*db, *rt, evmc::bytes32{}, u.key, nullptr, &cache, nullptr);
                rt->abort();
            }

            Stat serial;
            std::map<unsigned, Stat> par, par_run, par_merge;
            evmc::bytes32 want_root{};
            size_t want_puts = 0;
            for (unsigned r = 0; r < reps + 3; ++r) {
                const bool warmup = r < 3;
                // serial
                {
                    auto rt = db->begin_read();
                    REQUIRE(rt.has_value());
                    DbHostBackend backend{*db, *rt};
                    backend.set_node_cache(&cache);
                    Fold fs;
                    WitnessRecorder rec;
                    fs.state.attach_host(backend, rec);
                    CollectingNodeSink sink;
                    pause();
                    const auto t0 = Clock::now();
                    GridMPT<true> trie{fs.state, built.root};
                    trie.set_node_sink(&sink);
                    trie.set_trie_label("account");
                    const auto root = trie.calc_root_from_updates({ups.data(), ups.size()});
                    const auto t1 = Clock::now();
                    REQUIRE_FALSE(trie.failed());
                    if (r == 0) {
                        want_root = root;
                        want_puts = sink.puts().size();
                    }
                    CHECK(root == want_root);
                    CHECK(sink.puts().size() == want_puts);
                    if (!warmup) serial.add(ms_between(t0, t1));
                    rt->abort();
                }
                for (const unsigned threads : thread_counts) {
                    auto rt = db->begin_read();
                    REQUIRE(rt.has_value());
                    DbHostBackend backend{*db, *rt};
                    backend.set_node_cache(&cache);
                    Fold fs;
                    WitnessRecorder rec;
                    fs.state.attach_host(backend, rec);
                    CollectingNodeSink sink;
                    std::atomic<size_t> hits{0}, misses{0};
                    auto pf = zilkworm::host::make_parallel_folds(pool, *db, cache, rec, threads, hits, misses);
                    pf.account_fold = true;
                    pf.account_min_updates = 0;
                    FoldStats fst;
                    AccountFoldOut af;
                    pause();
                    const auto t0 = Clock::now();
                    GridMPT<true> trie{fs.state, built.root};
                    trie.set_node_sink(&sink);
                    trie.set_trie_label("account");
                    const bool split = run_account_fold(fs.state, &sink, pf, trie, built.root, &want_root,
                                                        {ups.data(), ups.size()}, fst, af);
                    const auto t1 = Clock::now();
                    REQUIRE(split);
                    CHECK(af.root == want_root);
                    CHECK(sink.puts().size() == want_puts);
                    if (!warmup) {
                        par[threads].add(ms_between(t0, t1));
                        par_run[threads].add(static_cast<double>(fst.acct_run_us) / 1000.0);
                        par_merge[threads].add(static_cast<double>(fst.acct_merge_us) / 1000.0);
                    }
                    rt->abort();
                }
            }
            std::printf("account fold, %zu updates (%zu rows put): serial %.2f ms (p90 %.2f)", nupd, want_puts, serial.median(), serial.p90());
            for (const unsigned threads : thread_counts) {
                std::printf(" | %u workers %.2f ms (p90 %.2f; run %.2f, merge %.2f; x%.2f)", threads, par[threads].median(),
                            par[threads].p90(), par_run[threads].median(), par_merge[threads].median(),
                            serial.median() / std::max(1e-9, par[threads].median()));
            }
            std::printf("\n");
        }
    }
}

// join keeps a part's rows whole and splices them where the join came: the rows read are the eager join's, in its order.
TEST_CASE("CollectingNodeSink: a lazy join reads as the eager one, puts after it overwrite and a put after a read appends", "[node][sink]") {
    using zilkworm::host::CollectingNodeSink;
    const auto owner = [](uint8_t b) { evmc::bytes32 o{}; o.bytes[31] = b; return o; };
    const auto put = [&](::zilkworm::NodeSink& s, uint8_t own, uint8_t path, uint8_t tag) {
        const uint8_t pth[1] = {path};
        evmc::bytes32 h{};
        h.bytes[0] = tag;
        const uint8_t rlp[2] = {tag, tag};
        s.put(owner(own), {pth, 1}, h, silkworm::ByteView{rlp, 2});
    };
    const auto tags = [](CollectingNodeSink& s) {
        std::vector<int> t;
        for (const auto& np : s.puts()) t.push_back(np.hash.bytes[0]);
        return t;
    };
    CollectingNodeSink main;
    put(main, 1, 1, 1);
    put(main, 1, 2, 2);
    auto f1 = main.fork();
    auto f2 = main.fork();
    put(*f1, 2, 1, 10);
    put(*f1, 2, 2, 11);
    put(*f2, 3, 1, 20);
    main.join(*f1);
    put(main, 1, 3, 3);
    put(main, 1, 1, 4);  // overwrites the first row in place
    main.join(*f2);
    put(main, 1, 4, 5);
    CHECK(main.distinct_positions() == 7);  // the overwrite was not a new row
    CHECK(tags(main) == std::vector<int>{4, 2, 10, 11, 3, 20, 5});
    CHECK(main.distinct_positions() == 7);
    put(main, 1, 2, 6);  // after a read: the index is dropped, the repeat appends
    CHECK(tags(main) == std::vector<int>{4, 2, 10, 11, 3, 20, 5, 6});
    auto taken = main.take_puts();
    CHECK(taken.size() == 8);
}

// take_puts moves the rows out: a put after it must not find the index of rows that are gone.
TEST_CASE("CollectingNodeSink: a sink that never joined, put and taken twice", "[node][sink]") {
    using zilkworm::host::CollectingNodeSink;
    const auto owner = [](uint8_t b) { evmc::bytes32 o{}; o.bytes[31] = b; return o; };
    const auto put = [&](::zilkworm::NodeSink& s, uint8_t own, uint8_t path, uint8_t tag) {
        const uint8_t pth[1] = {path};
        evmc::bytes32 h{};
        h.bytes[0] = tag;
        const uint8_t rlp[2] = {tag, tag};
        s.put(owner(own), {pth, 1}, h, silkworm::ByteView{rlp, 2});
    };
    CollectingNodeSink s;
    put(s, 1, 1, 1);
    put(s, 1, 2, 2);
    const auto first = s.take_puts();
    CHECK(first.size() == 2);
    put(s, 1, 1, 7);  // the same position as a row that was taken
    const auto second = s.take_puts();
    REQUIRE(second.size() == 1);
    CHECK(second[0].hash.bytes[0] == 7);
    CHECK(s.put_calls() == 3);
}
