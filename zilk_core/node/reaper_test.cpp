// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The reaper (reaper.hpp), and what BlockPipeline hands it.
//
// A block that is answered VALID gives what it held -- its state, its node cache, its reuse table -- to
// a background thread instead of freeing it before execute() returns. What has to hold, and what
// nothing else enforces:
//   - an item is destroyed once, on the reaper's thread, or on the caller's when the reaper is behind
//     (two blocks' worth waiting) or has no thread: memory is bounded, and the old cost is never worse;
//   - submit() never waits for the thread;
//   - a block that is not answered VALID (INVALID, SYNCING, one that fell back to a re-run) frees what
//     it held on the spot, and the re-run's own, when it is VALID, goes to the reaper;
//   - what the pipeline produces does not depend on the reaper being there;
//   - a pipeline that is destroyed while the reaper holds blocks frees them (and does not hang).
// The first half drives the Reaper alone; the second a BlockPipeline over a small database, with
// transactions (speculative workers, reuse, the node cache: what a block's
// objects are made of), and the counters of the reaper itself.

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <evmone_precompiles/secp256k1.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/reaper.hpp>

using namespace zilkworm::host;
using namespace std::chrono_literals;
using silkworm::Bytes;
using silkworm::ByteView;

namespace {

//! An item that records the thread that destroyed it, and can be made to hold that thread. Only a thread other than
//! the one that made it waits (a test that does not get the reaper's thread must fail, not hang).
struct Probe final : Reapable {
    struct Log {
        std::atomic<int> gone{0};
        std::mutex mu;
        std::vector<std::thread::id> threads;  // one per destruction
    };
    Log& log;
    std::atomic<bool>* hold{nullptr};     // the destructor waits while this is true...
    std::atomic<bool>* entered{nullptr};  // ...after setting this
    const std::thread::id maker{std::this_thread::get_id()};

    explicit Probe(Log& l, std::atomic<bool>* h = nullptr, std::atomic<bool>* e = nullptr)
        : log{l}, hold{h}, entered{e} {}
    ~Probe() override {
        const bool elsewhere = std::this_thread::get_id() != maker;
        if (elsewhere && entered != nullptr) entered->store(true);
        while (elsewhere && hold != nullptr && hold->load()) std::this_thread::sleep_for(1ms);
        {
            std::lock_guard lk{log.mu};
            log.threads.push_back(std::this_thread::get_id());
        }
        log.gone.fetch_add(1);
    }
};

template <class Pred>
bool wait_for(Pred p, std::chrono::milliseconds limit = 20s) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!p()) {
        if (std::chrono::steady_clock::now() > end) return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

}  // namespace

TEST_CASE("Reaper destroys what it is given on its own thread, and drains what is queued when it goes",
          "[node][reaper]") {
    Probe::Log log;
    {
        Reaper r{2, 0};
        REQUIRE(r.live());
        CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
        r.wait_idle();
        REQUIRE(log.gone.load() == 1);
        CHECK(log.threads[0] != std::this_thread::get_id());
        const auto s = r.stats();
        CHECK(s.queued == 1);
        CHECK(s.reaped == 1);
        CHECK(s.full == 0);
        CHECK(s.pending == 0);

        // Whatever is still queued when the reaper is destroyed is destroyed, not dropped.
        r.pause_for_test();
        CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
        CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
        CHECK(log.gone.load() == 1);
    }
    CHECK(log.gone.load() == 3);
}

TEST_CASE("Reaper never holds more than max_pending: the next item is destroyed by the caller, on the spot",
          "[node][reaper]") {
    Probe::Log log;
    Reaper r{2, 0};
    r.pause_for_test();
    CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
    CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
    // Two are waiting: this one is destroyed before submit() returns, on this thread.
    CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kFull);
    REQUIRE(log.gone.load() == 1);
    CHECK(log.threads[0] == std::this_thread::get_id());
    auto s = r.stats();
    CHECK(s.queued == 2);
    CHECK(s.full == 1);
    CHECK(s.pending == 2);
    CHECK(s.max_pending_seen == 2);
    CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kFull);
    CHECK(log.gone.load() == 2);

    r.resume_for_test();
    r.wait_idle();
    CHECK(log.gone.load() == 4);
    s = r.stats();
    CHECK(s.reaped == 2);
    CHECK(s.pending == 0);
    // Room again: it takes the next one.
    CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
    r.wait_idle();
    CHECK(log.gone.load() == 5);
    CHECK(log.threads.back() != std::this_thread::get_id());
}

TEST_CASE("Reaper::submit does not wait for the thread, and an item being destroyed still counts", "[node][reaper]") {
    Probe::Log log;
    std::atomic<bool> hold{true}, entered{false};
    Reaper r{2, 0};
    CHECK(r.submit(std::make_unique<Probe>(log, &hold, &entered)) == Reaper::Took::kQueued);
    REQUIRE(wait_for([&] { return entered.load(); }));  // the thread is inside the first item's destructor
    // One in progress, so room for one more; the third is the caller's. None of this waits for the first.
    CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kFull);
    CHECK(std::chrono::steady_clock::now() - t0 < 5s);
    CHECK(log.gone.load() == 1);  // the caller's; the reaper's first is still held
    CHECK(r.stats().pending == 2);
    hold.store(false);
    r.wait_idle();
    CHECK(log.gone.load() == 3);
    CHECK(r.stats().reaped == 2);  // the first and the second; the third was the caller's
}

TEST_CASE("Reaper reports the time of the last item", "[node][reaper]") {
    Probe::Log log;
    std::atomic<bool> hold{true}, entered{false};
    Reaper r{2, 0};
    CHECK(r.last_us() == 0);
    r.submit(std::make_unique<Probe>(log, &hold, &entered));
    REQUIRE(wait_for([&] { return entered.load(); }));
    std::this_thread::sleep_for(30ms);
    hold.store(false);
    r.wait_idle();
    CHECK(r.last_us() >= 25'000);
    CHECK(r.stats().busy_us >= 25'000);
    CHECK(r.stats().last_us == r.last_us());
}

TEST_CASE("Reaper leaves an item alone for its start delay, and a shutdown does not wait the delay out",
          "[node][reaper]") {
    Probe::Log log;
    {
        Reaper r{2, 0, {}, 150ms};
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
        std::this_thread::sleep_for(20ms);
        CHECK(log.gone.load() == 0);  // not yet: it is the delay's
        r.wait_idle();
        CHECK(log.gone.load() == 1);
        CHECK(std::chrono::steady_clock::now() - t0 >= 150ms);
        CHECK(log.threads[0] != std::this_thread::get_id());
    }
    // A reaper that is being shut down drains what it holds at once, whatever the delay.
    const auto t1 = std::chrono::steady_clock::now();
    {
        Reaper r{2, 0, {}, std::chrono::hours{1}};
        CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
        CHECK(r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
    }
    CHECK(log.gone.load() == 3);
    CHECK(std::chrono::steady_clock::now() - t1 < 30s);
}

TEST_CASE("Reaper takes items from many threads and destroys each exactly once, within its bound",
          "[node][reaper][threads]") {
    Probe::Log log;
    constexpr size_t kProducers = 6, kEach = 300, kMax = 2;
    std::atomic<size_t> queued{0}, inlined{0};
    {
        Reaper r{kMax, 0};
        std::vector<std::thread> ts;
        for (size_t p = 0; p < kProducers; ++p) {
            ts.emplace_back([&] {
                for (size_t i = 0; i < kEach; ++i) {
                    (r.submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued ? queued : inlined).fetch_add(1);
                    if (i % 16 == 0) std::this_thread::yield();
                }
            });
        }
        for (auto& t : ts) t.join();
        r.wait_idle();
        const auto s = r.stats();
        CHECK(s.queued == queued.load());
        CHECK(s.full == inlined.load());
        CHECK(s.reaped == s.queued);
        CHECK(s.max_pending_seen <= kMax);
    }
    CHECK(log.gone.load() == static_cast<int>(kProducers * kEach));
    CHECK(queued.load() + inlined.load() == kProducers * kEach);
    CHECK(queued.load() > 0);
}

// ------------------------------------------------------------------ the pipeline

namespace {

using Curve = evmone::crypto::secp256k1::Curve;
using Fr = Curve::Fr;

const evmone::crypto::secp256k1::AffinePoint& generator() {
    using namespace intx::literals;
    static const evmone::crypto::secp256k1::AffinePoint G{
        Curve::Fp{0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
        Curve::Fp{0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
    return G;
}

evmc::bytes32 word(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    return h;
}
evmc::address addr(uint64_t n) {
    evmc::address a{};
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(n >> (8 * i));
    a.bytes[0] = 0xA1;
    return a;
}

//! A sender with a real secp256k1 key (a deterministic nonce), so the pipeline recovers it as it would on the wire.
struct Signer {
    intx::uint256 d;
    evmc::address address;

    explicit Signer(uint64_t seed) {
        const std::string tag = "z6m reaper test key " + std::to_string(seed);
        const auto h = silkworm::keccak256(ByteView{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
        d = intx::be::load<intx::uint256>(h.bytes) % (Curve::ORDER - 1) + 1;
        address = evmone::crypto::secp256k1::to_address(evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), d)));
    }

    void sign(silkworm::Transaction& tx) const {
        constexpr const auto& n = Curve::ORDER;
        Bytes preimage;
        tx.encode_for_signing(preimage);
        const auto h = silkworm::keccak256(preimage);
        const intx::uint256 z = intx::be::load<intx::uint256>(h.bytes) % n;
        for (uint64_t attempt = 0;; ++attempt) {
            uint8_t seed[72];
            intx::be::unsafe::store(seed, d);
            intx::be::unsafe::store(seed + 32, z);
            std::memcpy(seed + 64, &attempt, 8);
            const auto kh = silkworm::keccak256(ByteView{seed, sizeof seed});
            const intx::uint256 k = intx::be::load<intx::uint256>(kh.bytes) % (n - 1) + 1;
            const auto R = evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), k));
            const intx::uint256 rx = R.x.value();
            if (rx == 0 || rx >= n) continue;
            const Fr s = Fr{k}.inv() * (Fr{z} + Fr{rx} * Fr{d});
            intx::uint256 sv = s.value();
            if (sv == 0) continue;
            bool odd = (R.y.value() & 1) != 0;
            if (sv > n / 2) {  // EIP-2: the low half; the other root flips the parity
                sv = n - sv;
                odd = !odd;
            }
            tx.r = rx;
            tx.s = sv;
            tx.odd_y_parity = odd;
            tx.reset();
            return;
        }
    }
};

silkworm::Transaction transfer(const Signer& from, uint64_t nonce, const evmc::address& to, uint64_t value) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = 1'000'000'000;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 21000;
    tx.to = to;
    tx.value = value;
    from.sign(tx);
    return tx;
}

//! A chain in which every rule of the merge is in force from the first block (a list of withdrawals is enough to
//! change the state, and a block needs no proof of work).
silkworm::ChainConfig test_chain() {
    silkworm::ChainConfig c;
    c.chain_id = 1337;
    c.homestead_block = c.tangerine_whistle_block = c.spurious_dragon_block = c.byzantium_block = 0;
    c.constantinople_block = c.petersburg_block = c.istanbul_block = c.muir_glacier_block = c.berlin_block = 0;
    c.london_block = c.arrow_glacier_block = c.gray_glacier_block = 0;
    c.terminal_total_difficulty = 0;
    c.merge_netsplit_block = 0;
    c.shanghai_time = 0;
    return c;
}

silkworm::BlockHeader base_header() {
    silkworm::BlockHeader h;
    h.number = 1;
    h.ommers_hash = silkworm::kEmptyListHash;
    h.state_root = silkworm::kEmptyRoot;
    h.transactions_root = silkworm::kEmptyRoot;
    h.receipts_root = silkworm::kEmptyRoot;
    h.withdrawals_root = silkworm::kEmptyRoot;
    h.gas_limit = 30'000'000;
    h.gas_used = 15'000'000;
    h.timestamp = 1000;
    h.base_fee_per_gas = 1'000'000'000;
    return h;
}

//! A block of `txs` (plain transfers: 21,000 gas each, no logs) and `withdrawals`.
silkworm::Block make_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                           std::vector<silkworm::Transaction> txs, const evmc::bytes32& state_root) {
    silkworm::Block b;
    b.withdrawals = std::move(withdrawals);
    b.transactions = std::move(txs);
    auto& h = b.header;
    h.parent_hash = parent.hash();
    h.ommers_hash = silkworm::kEmptyListHash;
    h.beneficiary = addr(7);
    h.state_root = state_root;
    h.transactions_root = silkworm::protocol::compute_transaction_root(b);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (const auto& tx : b.transactions) {
        cumulative += 21000;
        silkworm::Receipt r;
        r.type = tx.type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    h.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    h.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    h.number = parent.number + 1;
    h.gas_limit = parent.gas_limit;
    h.timestamp = parent.timestamp + 12;
    h.prev_randao = word(h.number);
    h.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
    h.withdrawals_root = silkworm::protocol::compute_withdrawals_root(b);
    return b;
}

struct TempDb {
    std::filesystem::path path;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        // The process id too: ctest runs each test case as a process of its own, and in parallel.
        path = std::filesystem::temp_directory_path() /
               ("z6m_reaper_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" +
                std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
    std::unique_ptr<HostDb> open() const {
        HostDb::Options o{};
        o.map_size = 256ull << 20;  // the tests do not need 2 TB of address space
        o.retention = 8;
        auto db = HostDb::open(path, o);
        REQUIRE(db.has_value());
        return std::move(*db);
    }
};

//! A database holding only the header of block 1, and a pipeline over it as the node runs one: speculative workers
//! with reuse (and deltas), the trie-node cache, the witness.
struct Rig {
    using Outcome = BlockPipeline::Outcome;
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    BlockPipeline::TestHooks hooks;  // the pipeline points at this: it must outlive the pipeline
    std::unique_ptr<BlockPipeline> pipe;
    std::vector<Signer> signers;
    std::vector<uint64_t> nonces;
    uint64_t number{1};

    Rig(const char* tag, bool reap, bool async_commit, uint32_t fallback_every = 0) : tmp{tag} {
        db = tmp.open();
        BlockWriteSet ws{};
        ws.number = 1;
        ws.header = base_header();
        ws.block_hash = ws.header.hash();
        ws.state_root = ws.header.state_root;
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        REQUIRE(db->commit_block(*w, ws).has_value());
        REQUIRE(w->commit().has_value());
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";  // a name the bundle knows; nothing is verified against it
        pc.emit_witness = true;
        pc.keep_witness = 0;  // the witness rides the write set into the database
        pc.async_commit = async_commit;
        pc.prefetch_threads = 4;
        pc.prewarm_threads = 4;
        pc.reuse_mode = 2;
        pc.shared_node_cache_bytes = size_t{16} << 20;
        pc.test_hooks = &hooks;
        hooks.reuse_fallback_every = fallback_every;
        pc.reap_teardown = reap;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        for (uint64_t i = 1; i <= 5; ++i) signers.emplace_back(i);
        nonces.assign(signers.size(), 0);
    }

    silkworm::BlockHeader header(uint64_t n) {
        (void)pipe->sync();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto rlp = db->get_header_rlp(*rt, n);
        REQUIRE(rlp.has_value());
        silkworm::BlockHeader h;
        ByteView v{*rlp};
        REQUIRE(silkworm::rlp::decode(v, h));
        return h;
    }
    Bytes witness(uint64_t n) {
        (void)pipe->sync();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto w = db->get_witness(*rt, n);
        return w ? *w : Bytes{};
    }
    std::string state() {
        (void)pipe->sync();
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        std::string s;
        for (const auto& sg : signers) {
            const auto r = db->get_account(*rt, sg.address);
            s += r ? std::to_string(r->nonce) + ":" + intx::to_string(r->balance) : "none";
            s += ";";
        }
        for (uint64_t i = 0; i < 6; ++i) {
            const auto r = db->get_account(*rt, addr(500 + i));
            s += r ? intx::to_string(r->balance) : "none";
            s += ";";
        }
        return s;
    }

    std::vector<silkworm::Withdrawal> funding() const {
        std::vector<silkworm::Withdrawal> fund;
        for (size_t i = 0; i < signers.size(); ++i) fund.push_back({i, 1000 + i, signers[i].address, 1'000'000'000});
        return fund;
    }
    //! `n` transfers from random senders (in nonce order per sender) to a few recipients.
    std::vector<silkworm::Transaction> txs(std::mt19937_64& rng, size_t n) {
        std::vector<silkworm::Transaction> out;
        for (size_t i = 0; i < n; ++i) {
            const size_t s = rng() % signers.size();
            out.push_back(transfer(signers[s], nonces[s]++, addr(500 + rng() % 6), 1 + rng() % 1000));
        }
        return out;
    }

    //! The root of the next block: it is run once with a wrong one, which the pipeline answers INVALID, leaving the
    //! database as it was, and says what it computed.
    evmc::bytes32 learn(const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& t) {
        const auto parent = header(number);
        const auto probe = pipe->execute(make_block(parent, w, t, evmc::bytes32{}));
        INFO("probe: " << probe.validation_error);
        REQUIRE(probe.status == Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        return probe.state_root;
    }
    Outcome run(const std::vector<silkworm::Withdrawal>& w, const std::vector<silkworm::Transaction>& t,
                const evmc::bytes32& root) {
        const auto parent = header(number);
        auto out = pipe->execute(make_block(parent, w, t, root));
        if (out.status == Outcome::Status::kValid) ++number;
        return out;
    }
};

}  // namespace

TEST_CASE("BlockPipeline hands a VALID block's objects to the reaper, and nothing else", "[node][reaper][pipeline]") {
    const bool async_commit = GENERATE(false, true);
    CAPTURE(async_commit);
    Rig rig{"handoff", /*reap=*/true, async_commit};
    auto* reaper = rig.pipe->reaper_for_test();
    REQUIRE(reaper != nullptr);
    std::mt19937_64 rng{5};
    using Status = BlockPipeline::Outcome::Status;

    const auto fund = rig.funding();
    auto root = rig.learn(fund, {});
    // The wrong-root run was INVALID: it freed what it held where it stood.
    CHECK(reaper->stats().queued == 0);
    auto out = rig.run(fund, {}, root);
    REQUIRE(out.status == Status::kValid);
    uint64_t expect = 1;
    uint32_t applied = 0;
    for (int blk = 0; blk < 4; ++blk) {
        // Block 2 above has no transactions; these have enough to start the speculative workers.
        const auto txs = rig.txs(rng, 5 + rng() % 6);
        root = rig.learn({}, txs);
        reaper->wait_idle();  // on a slow machine the reaper may still be on the last block: it would then have no room
        out = rig.run({}, txs, root);
        REQUIRE(out.status == Status::kValid);
        ++expect;
        CHECK(out.reuse_used);  // the workers ran: there was a reuse table to free
        applied += out.reuse_applied;
        CHECK(out.us.reap_inline == 0);
    }
    CHECK(applied > 0);
    (void)rig.pipe->sync();
    reaper->wait_idle();
    auto s = reaper->stats();
    CHECK(s.queued == expect);  // one per VALID block, none for the INVALID probes
    CHECK(s.reaped == expect);
    CHECK(s.full == 0);
    CHECK(s.no_thread == 0);

    // A block that does not extend the head: SYNCING, and nothing handed over.
    auto lost = make_block(rig.header(rig.number), {}, {}, evmc::bytes32{});
    lost.header.number += 3;
    CHECK(rig.pipe->execute(std::move(lost)).status == Status::kSyncing);
    reaper->wait_idle();
    CHECK(reaper->stats().queued == expect);

    // The next block reports the time the reaper took for the one before (the last figure it had when this began).
    reaper->wait_idle();
    const uint32_t prev = reaper->last_us();
    CHECK(prev > 0);
    const auto txs = rig.txs(rng, 6);
    root = rig.learn({}, txs);
    out = rig.run({}, txs, root);
    REQUIRE(out.status == Status::kValid);
    CHECK(out.us.reap == prev);
}

TEST_CASE("BlockPipeline frees on the spot what the reaper has no room for, and the chain does not change",
          "[node][reaper][pipeline]") {
    Rig with{"full_with", /*reap=*/true, /*async_commit=*/true};
    Rig without{"full_without", /*reap=*/false, /*async_commit=*/true};
    CHECK(without.pipe->reaper_for_test() == nullptr);
    auto* reaper = with.pipe->reaper_for_test();
    REQUIRE(reaper != nullptr);
    using Status = BlockPipeline::Outcome::Status;
    std::mt19937_64 rng{11};

    // The same blocks, one pipeline with a reaper that holds two blocks' worth, one with none.
    reaper->pause_for_test();
    Probe::Log log;
    REQUIRE(reaper->submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);
    REQUIRE(reaper->submit(std::make_unique<Probe>(log)) == Reaper::Took::kQueued);

    const auto fund = with.funding();
    const auto root = with.learn(fund, {});
    CHECK(without.learn(fund, {}) == root);
    auto a = with.run(fund, {}, root);
    auto b = without.run(fund, {}, root);
    REQUIRE(a.status == Status::kValid);
    REQUIRE(b.status == Status::kValid);
    CHECK(a.us.reap_inline == 1);  // no room: the old cost
    CHECK(b.us.reap_inline == 0);
    CHECK(reaper->stats().full == 1);
    CHECK(reaper->stats().queued == 2);  // the two that hold its places
    CHECK(log.gone.load() == 0);

    for (int blk = 0; blk < 3; ++blk) {
        const auto txs = with.txs(rng, 6);  // the same transactions go to both
        const auto r = with.learn({}, txs);
        auto x = with.run({}, txs, r);
        REQUIRE(x.status == Status::kValid);
        auto y = without.run({}, txs, r);
        REQUIRE(y.status == Status::kValid);
        CHECK(x.state_root == y.state_root);
        CHECK(x.witness_bytes == y.witness_bytes);
    }
    CHECK(reaper->stats().full == 4);

    // The reaper frees its two, and takes the next block.
    reaper->resume_for_test();
    reaper->wait_idle();
    CHECK(log.gone.load() == 2);
    const auto txs = with.txs(rng, 6);
    const auto r = with.learn({}, txs);
    auto x = with.run({}, txs, r);
    REQUIRE(x.status == Status::kValid);
    CHECK(x.us.reap_inline == 0);
    reaper->wait_idle();
    CHECK(reaper->stats().queued == 3);

    // Nothing the blocks produced depends on where their objects were freed.
    CHECK(with.state().empty() == false);
    for (uint64_t n = 2; n <= with.number - 1; ++n) {
        CHECK(with.header(n) == without.header(n));
        CHECK(with.witness(n) == without.witness(n));
        CHECK_FALSE(with.witness(n).empty());
    }
}

TEST_CASE("BlockPipeline re-run after a failed reuse: the re-run's objects go to the reaper, the first run's do not",
          "[node][reaper][pipeline]") {
    Rig rig{"fallback", /*reap=*/true, /*async_commit=*/false, /*fallback_every=*/1};
    auto* reaper = rig.pipe->reaper_for_test();
    REQUIRE(reaper != nullptr);
    std::mt19937_64 rng{3};
    using Status = BlockPipeline::Outcome::Status;
    const auto fund = rig.funding();
    auto root = rig.learn(fund, {});
    auto out = rig.run(fund, {}, root);
    REQUIRE(out.status == Status::kValid);
    reaper->wait_idle();
    const uint64_t before = reaper->stats().queued;
    for (int blk = 0; blk < 3; ++blk) {
        const auto txs = rig.txs(rng, 6);
        root = rig.learn({}, txs);
        reaper->wait_idle();
        out = rig.run({}, txs, root);
        REQUIRE(out.status == Status::kValid);
        CHECK(out.reuse_fallback);  // forced: the block ran twice
    }
    reaper->wait_idle();
    // Once per block: the outer call, which waited for the re-run, freed its own where it stood.
    CHECK(reaper->stats().queued == before + 3);
    CHECK(reaper->stats().full == 0);
}

TEST_CASE("A BlockPipeline destroyed while its reaper holds blocks frees them", "[node][reaper][pipeline]") {
    Probe::Log log;
    {
        Rig rig{"shutdown", /*reap=*/true, /*async_commit=*/true};
        auto* reaper = rig.pipe->reaper_for_test();
        REQUIRE(reaper != nullptr);
        reaper->pause_for_test();
        std::mt19937_64 rng{9};
        const auto fund = rig.funding();
        auto root = rig.learn(fund, {});
        REQUIRE(rig.run(fund, {}, root).status == BlockPipeline::Outcome::Status::kValid);
        const auto txs = rig.txs(rng, 6);
        root = rig.learn({}, txs);
        REQUIRE(rig.run({}, txs, root).status == BlockPipeline::Outcome::Status::kValid);
        CHECK(reaper->submit(std::make_unique<Probe>(log)) == Reaper::Took::kFull);  // two blocks are waiting
        CHECK(reaper->stats().pending == 2);
        CHECK(reaper->stats().reaped == 0);
    }  // the pipeline goes: its commit is joined, then the reaper frees both blocks
    CHECK(log.gone.load() == 1);
}
